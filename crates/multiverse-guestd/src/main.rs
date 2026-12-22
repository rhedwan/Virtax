mod bpf;
mod netlink;
mod proc_net;

use std::collections::{BTreeSet, HashSet};
use std::env;
use std::fs;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use multiverse_ebpf::{ChaosKey, ChaosRule, DIR_EGRESS, DIR_INGRESS, MvConfig};
use multiverse_proto::multiverse::agent::v1::agent_server::{Agent, AgentServer};
use multiverse_proto::multiverse::agent::v1::{
    ClearChaosRequest, ClearChaosResponse, FlowStatsRequest, FlowStatsResponse, PeerFlowStat,
    QuiesceRequest, QuiesceResponse, SetChaosRequest, SetChaosResponse, StatusRequest,
    StatusResponse, UnquiesceRequest, UnquiesceResponse,
};
use multiverse_proto::virtax::init::guest_server::{Guest, GuestServer};
use multiverse_proto::virtax::init::{
    ConfigureAnswer, ConfigureRequest, Hook, HookAnswer, HookRequest,
};
use tokio::net::UnixListener;
use tokio::sync::Mutex;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};

use crate::bpf::BpfEngine;
use crate::proc_net::{be_u32_to_ipv4, ipv4_prefix_be, ipv4_to_be_u32, scan_proc_sockets};

const PRIMARY_IF: &str = "eth0";

struct DaemonState {
    machine_id: String,
    current_ip: Option<Ipv4Addr>,
    current_prefix_be: Option<u32>,
    self_host: u32,
    ancestral_prefixes_be: BTreeSet<u32>,
    fork_generation: u32,
    quiesced: bool,
    quiesce_epoch: u64,
    hooks_seen: Vec<String>,
    netem_spec: String,
    bpf: Option<BpfEngine>,
}

impl DaemonState {
    fn new() -> Self {
        Self {
            machine_id: String::new(),
            current_ip: None,
            current_prefix_be: None,
            self_host: 0,
            ancestral_prefixes_be: BTreeSet::new(),
            fork_generation: 0,
            quiesced: false,
            quiesce_epoch: 0,
            hooks_seen: Vec::new(),
            netem_spec: "none".to_string(),
            bpf: None,
        }
    }

    fn all_prefixes_set(&self) -> HashSet<u32> {
        let mut s: HashSet<u32> = self.ancestral_prefixes_be.iter().copied().collect();
        if let Some(cur) = self.current_prefix_be {
            s.insert(cur);
        }
        s
    }

    fn push_config(&mut self) -> Result<()> {
        let Some(ip) = self.current_ip else {
            return Ok(());
        };
        let prefix = ipv4_prefix_be(ip);
        let cfg = MvConfig {
            current_prefix: prefix,
            current_self_ip: ipv4_to_be_u32(ip),
            self_host: ip.octets()[3] as u32,
            quiesce: if self.quiesced { 1 } else { 0 },
            active: 1,
            pad: 0,
        };
        if let Some(bpf) = self.bpf.as_mut() {
            bpf.set_config(cfg)?;
        }
        Ok(())
    }

    fn ensure_initialized(&mut self) -> Result<()> {
        if self.bpf.is_none() {
            match BpfEngine::load_and_attach(PRIMARY_IF) {
                Ok(engine) => {
                    eprintln!("[multiverse-guestd] eBPF TC programs attached to {PRIMARY_IF}");
                    self.bpf = Some(engine);
                }
                Err(err) => {
                    eprintln!("[multiverse-guestd] ERROR attaching eBPF TC: {err:#}");
                    return Err(err);
                }
            }
        }

        if self.current_ip.is_none() {
            if let Some(ip) = netlink::get_primary_ipv4(PRIMARY_IF)? {
                self.current_ip = Some(ip);
                self.current_prefix_be = Some(ipv4_prefix_be(ip));
                self.self_host = ip.octets()[3] as u32;
                configure_arp_sysctls();
                let _ = netlink::ensure_loopback_ipv4(ip);
                self.push_config()?;
                eprintln!(
                    "[multiverse-guestd] initialized on {PRIMARY_IF} ip={ip} host={}",
                    self.self_host
                );
            }
        }
        Ok(())
    }

    fn prepare_for_capture(&mut self) -> Result<(u32, u32)> {
        self.ensure_initialized()?;
        if let Some(ip) = netlink::get_primary_ipv4(PRIMARY_IF)? {
            self.current_ip = Some(ip);
            self.current_prefix_be = Some(ipv4_prefix_be(ip));
            self.self_host = ip.octets()[3] as u32;
            netlink::ensure_loopback_ipv4(ip)?;
        }
        let prefixes = self.all_prefixes_set();
        let snap = scan_proc_sockets(&prefixes);
        let mut seeded_flows = 0u32;
        let mut seeded_listeners = 0u32;
        if let Some(bpf) = self.bpf.as_mut() {
            seeded_flows = bpf.seed_flows(&snap.flows)?;
            seeded_listeners = bpf.seed_listeners(&snap.listeners)?;
        }
        self.push_config()?;
        eprintln!(
            "[multiverse-guestd] prepared for capture: ip={:?} flows={} listeners={}",
            self.current_ip, seeded_flows, seeded_listeners
        );
        Ok((seeded_flows, seeded_listeners))
    }

    fn handle_after_start_from_point(&mut self) -> Result<()> {
        self.ensure_initialized()?;
        let prev_ip = self.current_ip;
        let prev_prefix = self.current_prefix_be;

        let new_ip = netlink::get_primary_ipv4(PRIMARY_IF)?
            .context("eth0 has no IPv4 address after start-from-point")?;
        let new_prefix = ipv4_prefix_be(new_ip);
        let new_host = new_ip.octets()[3] as u32;

        if let Some(old) = prev_ip {
            let _ = netlink::ensure_loopback_ipv4(old);
        }
        let _ = netlink::ensure_loopback_ipv4(new_ip);

        if let Some(old_pref) = prev_prefix {
            if old_pref != new_prefix {
                self.ancestral_prefixes_be.insert(old_pref);
                if let Some(bpf) = self.bpf.as_mut() {
                    bpf.add_ancestral_prefix(old_pref, self.fork_generation)?;
                }
                self.fork_generation += 1;
                eprintln!(
                    "[multiverse-guestd] BRANCH FORK gen={} old_ip={:?} -> new_ip={} (ancestral={})",
                    self.fork_generation,
                    prev_ip,
                    new_ip,
                    be_u32_to_ipv4(old_pref)
                );
            }
        }

        self.current_ip = Some(new_ip);
        self.current_prefix_be = Some(new_prefix);
        self.self_host = new_host;
        self.quiesced = false;
        self.quiesce_epoch = self.quiesce_epoch.wrapping_add(1);

        let prefixes = self.all_prefixes_set();
        let snap = scan_proc_sockets(&prefixes);
        if let Some(bpf) = self.bpf.as_mut() {
            let _ = bpf.seed_flows(&snap.flows);
            let _ = bpf.seed_listeners(&snap.listeners);
        }
        self.push_config()?;
        configure_arp_sysctls();
        warmup_gateway_arp(new_ip);

        rotate_machine_id();
        Ok(())
    }
}

/// Ensure Linux always uses eth0's current primary IP for ARP requests (never ancestral IPs on lo),
/// so Virtax's worker eBPF tap always answers ARP for gateway 10.64.0.1 across forks.
fn configure_arp_sysctls() {
    let _ = fs::write("/proc/sys/net/ipv4/conf/eth0/arp_announce", "2\n");
    let _ = fs::write("/proc/sys/net/ipv4/conf/all/arp_announce", "2\n");
    let _ = fs::write("/proc/sys/net/ipv4/conf/eth0/arp_ignore", "1\n");
}

/// Immediately resolve ARP for Virtax gateway (10.64.0.1) using eth0's new branch IP
/// right after Virtax init brings eth0 back up, eliminating post-fork neighbor-cache stalls.
fn warmup_gateway_arp(new_ip: Ipv4Addr) {
    if let Ok(sock) = std::net::UdpSocket::bind((new_ip, 0)) {
        let _ = sock.send_to(&[0u8; 1], (Ipv4Addr::new(10, 64, 0, 1), 53));
    }
}

fn rotate_machine_id() {
    let mut bytes = [0u8; 16];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_ok() {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            let _ = fs::write("/etc/machine-id", format!("{hex}\n"));
        }
    }
}

#[derive(Clone)]
struct MultiverseService {
    state: Arc<Mutex<DaemonState>>,
}

#[tonic::async_trait]
impl Guest for MultiverseService {
    async fn configure(
        &self,
        request: Request<ConfigureRequest>,
    ) -> Result<Response<ConfigureAnswer>, Status> {
        let req = request.into_inner();
        let mut st = self.state.lock().await;
        st.machine_id = req.machine.clone();
        eprintln!(
            "[multiverse-guestd] Configure(machine={}, why={})",
            req.machine, req.why
        );
        if let Err(err) = st.ensure_initialized() {
            eprintln!("[multiverse-guestd] Configure init error: {err:#}");
            return Ok(Response::new(ConfigureAnswer { configured: false }));
        }
        Ok(Response::new(ConfigureAnswer { configured: true }))
    }

    async fn hook(&self, request: Request<HookRequest>) -> Result<Response<HookAnswer>, Status> {
        let moment = Hook::try_from(request.into_inner().moment).unwrap_or(Hook::BeforeCapture);
        let mut st = self.state.lock().await;
        let label = format!("{moment:?}");
        eprintln!("[multiverse-guestd] Hook({label})");
        st.hooks_seen.push(label);

        let res = match moment {
            Hook::BeforeCapture => st.prepare_for_capture().map(|_| ()),
            Hook::AfterStartFromPoint => st.handle_after_start_from_point(),
            Hook::AfterWake => {
                st.quiesced = false;
                st.push_config()
            }
        };

        if let Err(err) = res {
            eprintln!("[multiverse-guestd] Hook({moment:?}) error: {err:#}");
            return Ok(Response::new(HookAnswer { done: false }));
        }
        Ok(Response::new(HookAnswer { done: true }))
    }
}

#[tonic::async_trait]
impl Agent for MultiverseService {
    async fn get_status(
        &self,
        _request: Request<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status> {
        let mut st = self.state.lock().await;
        let _ = st.ensure_initialized();
        let (flows, listeners) = st
            .bpf
            .as_ref()
            .map(|b| b.flow_and_listener_counts())
            .unwrap_or((0, 0));
        let lo_ips = netlink::list_pinned_loopback_ipv4s()
            .unwrap_or_default()
            .into_iter()
            .map(|ip| ip.to_string())
            .collect();
        let resp = StatusResponse {
            machine_id: st.machine_id.clone(),
            current_ip: st.current_ip.map(|i| i.to_string()).unwrap_or_default(),
            current_prefix: st
                .current_prefix_be
                .map(|p| format!("{}/24", be_u32_to_ipv4(p)))
                .unwrap_or_default(),
            self_host: st.self_host,
            ancestral_prefixes: st
                .ancestral_prefixes_be
                .iter()
                .map(|p| format!("{}/24", be_u32_to_ipv4(*p)))
                .collect(),
            loopback_ips: lo_ips,
            tracked_flows: flows,
            tracked_listeners: listeners,
            ebpf_attached: st.bpf.as_ref().is_some_and(|b| b.attached),
            quiesced: st.quiesced,
            fork_generation: st.fork_generation,
            hooks_seen: st.hooks_seen.clone(),
            netem_spec: st.netem_spec.clone(),
        };
        Ok(Response::new(resp))
    }

    async fn quiesce(
        &self,
        request: Request<QuiesceRequest>,
    ) -> Result<Response<QuiesceResponse>, Status> {
        let req = request.into_inner();
        let timeout_ms = if req.timeout_ms == 0 {
            2000
        } else {
            req.timeout_ms.min(10_000)
        };

        let mut st = self.state.lock().await;
        let (seeded_flows, seeded_listeners) = st
            .prepare_for_capture()
            .map_err(|e| Status::internal(format!("prepare_for_capture failed: {e:#}")))?;

        st.quiesced = true;
        st.quiesce_epoch = st.quiesce_epoch.wrapping_add(1);
        let epoch = st.quiesce_epoch;
        st.push_config()
            .map_err(|e| Status::internal(format!("push_config failed: {e:#}")))?;

        let state_bg = Arc::clone(&self.state);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(timeout_ms as u64)).await;
            let mut guard = state_bg.lock().await;
            if guard.quiesced && guard.quiesce_epoch == epoch {
                guard.quiesced = false;
                let _ = guard.push_config();
                eprintln!("[multiverse-guestd] auto-unquiesced after {timeout_ms}ms safety timeout");
            }
        });

        Ok(Response::new(QuiesceResponse {
            quiesced: true,
            seeded_flows,
            seeded_listeners,
        }))
    }

    async fn unquiesce(
        &self,
        _request: Request<UnquiesceRequest>,
    ) -> Result<Response<UnquiesceResponse>, Status> {
        let mut st = self.state.lock().await;
        st.quiesced = false;
        st.quiesce_epoch = st.quiesce_epoch.wrapping_add(1);
        st.push_config()
            .map_err(|e| Status::internal(format!("unquiesce push_config failed: {e:#}")))?;
        Ok(Response::new(UnquiesceResponse { quiesced: false }))
    }

    async fn set_chaos(
        &self,
        request: Request<SetChaosRequest>,
    ) -> Result<Response<SetChaosResponse>, Status> {
        let req = request.into_inner();
        let mut st = self.state.lock().await;
        st.ensure_initialized()
            .map_err(|e| Status::internal(format!("init failed: {e:#}")))?;

        let mut expanded = Vec::new();
        for r in &req.rules {
            let dirs: &[u8] = match r.direction {
                1 => &[DIR_EGRESS],
                2 => &[DIR_INGRESS],
                _ => &[DIR_EGRESS, DIR_INGRESS],
            };
            for &d in dirs {
                expanded.push((
                    ChaosKey {
                        peer_host: r.peer_host as u8,
                        direction: d,
                        port: (r.port as u16).to_be(),
                    },
                    ChaosRule {
                        drop_ppm: r.drop_ppm.min(1_000_000),
                        flags: 1,
                    },
                ));
            }
        }

        let active_rules = if let Some(bpf) = st.bpf.as_mut() {
            bpf.set_chaos_rules(&expanded, req.replace_existing)
                .map_err(|e| Status::internal(format!("set_chaos_rules failed: {e:#}")))?
        } else {
            0
        };

        let mut netem_applied = st.netem_spec.clone();
        if let Some(n) = req.netem {
            netem_applied = netlink::set_netem(PRIMARY_IF, n.delay_ms, n.jitter_ms, n.loss_ppm)
                .map_err(|e| Status::internal(format!("set_netem failed: {e:#}")))?;
            st.netem_spec = netem_applied.clone();
        }

        Ok(Response::new(SetChaosResponse {
            active_rules,
            netem_applied,
        }))
    }

    async fn clear_chaos(
        &self,
        _request: Request<ClearChaosRequest>,
    ) -> Result<Response<ClearChaosResponse>, Status> {
        let mut st = self.state.lock().await;
        if let Some(bpf) = st.bpf.as_mut() {
            bpf.clear_chaos()
                .map_err(|e| Status::internal(format!("clear_chaos failed: {e:#}")))?;
        }
        let _ = netlink::clear_netem(PRIMARY_IF);
        st.netem_spec = "none".to_string();
        Ok(Response::new(ClearChaosResponse { cleared: true }))
    }

    async fn get_flow_stats(
        &self,
        _request: Request<FlowStatsRequest>,
    ) -> Result<Response<FlowStatsResponse>, Status> {
        let st = self.state.lock().await;
        let mut peers = Vec::new();
        if let Some(bpf) = st.bpf.as_ref() {
            let stats = bpf
                .read_stats()
                .map_err(|e| Status::internal(format!("read_stats failed: {e:#}")))?;
            for (peer_host, s) in stats {
                peers.push(PeerFlowStat {
                    peer_host,
                    tx_pkts: s.tx_pkts,
                    rx_pkts: s.rx_pkts,
                    tx_rewritten: s.tx_rewritten,
                    rx_rewritten: s.rx_rewritten,
                    tx_dropped: s.tx_dropped,
                    rx_dropped: s.rx_dropped,
                    tx_bytes: s.tx_bytes,
                    rx_bytes: s.rx_bytes,
                });
            }
        }
        Ok(Response::new(FlowStatsResponse { peers }))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let socket_path = env::args()
        .last()
        .filter(|a| a.ends_with(".sock") || a.starts_with('/'))
        .unwrap_or_else(|| "/run/virtax/services/multiverse.sock".to_string());

    if let Some(parent) = Path::new(&socket_path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::remove_file(&socket_path);

    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("bind unix socket {socket_path}"))?;
    let incoming = UnixListenerStream::new(listener);

    let state = Arc::new(Mutex::new(DaemonState::new()));
    {
        let mut st = state.lock().await;
        if let Err(err) = st.ensure_initialized() {
            eprintln!("[multiverse-guestd] deferred init (will retry on Configure): {err:#}");
        }
    }

    let svc = MultiverseService { state };
    eprintln!(
        "[multiverse-guestd] serving virtax.init.Guest + multiverse.agent.v1.Agent on {socket_path}"
    );

    tonic::transport::Server::builder()
        .add_service(GuestServer::new(svc.clone()))
        .add_service(AgentServer::new(svc))
        .serve_with_incoming(incoming)
        .await
        .context("gRPC server exited")?;

    Ok(())
}
