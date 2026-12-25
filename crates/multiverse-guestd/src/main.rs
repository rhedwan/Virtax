mod bpf;
mod conntrack;
mod launch;
mod lease;
mod netlink;
mod proc_net;
mod resumes;

use std::collections::{BTreeSet, HashSet};
use std::env;
use std::fs;
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use crate::lease::{Barrier, check_capacity};
use anyhow::{Context, Result, ensure};
use multiverse_ebpf::{
    CHAOS_FLAG_AFTER_N, CHAOS_FLAG_ENABLED, CHAOS_FLAG_FLAP, CHAOS_FLAG_TCP_RST,
    CHAOS_FLAGS_VALID_MASK, ChaosKey, ChaosRule, DIR_EGRESS, DIR_INGRESS, FLOW_CAPACITY,
    LISTENER_CAPACITY, MvConfig, PREFIX_CAPACITY,
};
use multiverse_proto::multiverse::agent::v1::agent_server::{Agent, AgentServer};
use multiverse_proto::multiverse::agent::v1::{
    ClearChaosRequest, ClearChaosResponse, FlowStatsRequest, FlowStatsResponse, LedgerEntry,
    LedgerRequest, LedgerResponse, PeerFlowStat, QuiesceRequest, QuiesceResponse, SetChaosRequest,
    SetChaosResponse, StatusRequest, StatusResponse, UnquiesceRequest, UnquiesceResponse,
};
use multiverse_proto::virtax::init::guest_server::{Guest, GuestServer};
use multiverse_proto::virtax::init::{
    ConfigureAnswer, ConfigureRequest, Hook, HookAnswer, HookRequest,
};
use tokio::net::UnixListener;
use tokio::sync::Mutex;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};

use crate::bpf::{BpfEngine, ledger_digest};
use crate::proc_net::{
    be_u32_to_ipv4, ipv4_prefix_be, ipv4_to_be_u32, live_tcp_keys, scan_proc_sockets,
};
use crate::resumes::Resumes;

const PRIMARY_IF: &str = "eth0";

struct DaemonState {
    machine_id: String,
    current_ip: Option<Ipv4Addr>,
    current_prefix_be: Option<u32>,
    self_host: u32,
    ancestral_prefixes_be: BTreeSet<u32>,
    fork_generation: u32,
    barrier: Barrier,
    restore_failed: bool,
    hooks_seen: Vec<String>,
    netem_spec: String,
    bpf: Option<BpfEngine>,
    /// The ledger as the Point held it, read before this fork's gate opened.
    restored: Option<(String, u32, u32)>,
    pruned: u64,
    /// Set by each Quiesce: false only for the negative-control capture.
    nat_carry: bool,
    /// What the last capture saved from conntrack, for its forks.
    carry: conntrack::Carry,
    nat_restored: u32,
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
            barrier: Barrier::default(),
            restore_failed: false,
            hooks_seen: Vec::new(),
            netem_spec: "none".to_string(),
            bpf: None,
            restored: None,
            pruned: 0,
            nat_carry: true,
            carry: conntrack::Carry::default(),
            nat_restored: 0,
        }
    }

    fn all_prefixes_set(&self) -> HashSet<u32> {
        let mut s: HashSet<u32> = self.ancestral_prefixes_be.iter().copied().collect();
        if let Some(cur) = self.current_prefix_be {
            s.insert(cur);
        }
        s
    }

    fn config(ip: Ipv4Addr, gated: bool) -> MvConfig {
        MvConfig {
            current_prefix: ipv4_prefix_be(ip),
            current_self_ip: ipv4_to_be_u32(ip),
            self_host: ip.octets()[3] as u32,
            quiesce: u32::from(gated),
            active: 1,
            pad: 0,
        }
    }

    fn dataplane(&mut self) -> Result<&mut BpfEngine> {
        self.bpf.as_mut().context("eBPF unavailable")
    }

    fn ensure_initialized(&mut self) -> Result<()> {
        if self.bpf.is_none() {
            self.bpf = Some(BpfEngine::load_and_attach(PRIMARY_IF)?);
        }
        if self.current_ip.is_none() {
            let ip = netlink::get_primary_ipv4(PRIMARY_IF)?.context("eth0 missing IPv4 address")?;
            configure_arp_sysctls()?;
            netlink::ensure_loopback_ipv4(ip)?;
            self.dataplane()?.set_config(Self::config(ip, false))?;
            self.current_ip = Some(ip);
            self.current_prefix_be = Some(ipv4_prefix_be(ip));
            self.self_host = ip.octets()[3].into();
        }
        Ok(())
    }

    fn verified_ip(&self) -> Result<Ipv4Addr> {
        ensure!(!self.restore_failed, "incomplete restore");
        let ip = self.current_ip.context("agent has no current IP")?;
        ensure!(
            netlink::get_primary_ipv4(PRIMARY_IF)? == Some(ip),
            "eth0 changed before restore hook"
        );
        Ok(ip)
    }

    fn verify_gate(&self) -> Result<()> {
        let ip = self.verified_ip()?;
        let bpf = self.bpf.as_ref().context("eBPF missing")?;
        bpf.verify_attachments()?;
        bpf.verify_config(Self::config(ip, self.barrier.epoch().is_some()))?;
        bpf.verify_prefixes(&self.ancestral_prefixes_be)
    }

    fn prepare_for_capture(&mut self) -> Result<((u32, u32), u32)> {
        ensure!(
            self.barrier.epoch().is_some(),
            "prepare requires a snapshot epoch"
        );
        let ip = self.verified_ip()?;
        // Close both directions BEFORE flushing disks and discovering sockets.
        // Management RPCs travel out-of-band over vsock/UDS.
        self.dataplane()?.set_config(Self::config(ip, true))?;
        let sync_start = Instant::now();
        sync_guest_filesystems();
        let fs_sync_ms = sync_start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
        netlink::ensure_loopback_ipv4(ip)?;
        let prefixes = self.all_prefixes_set();
        let snapshot = scan_proc_sockets(&prefixes, ip.octets()[3])?;
        // Pod connections NAT'd by this node have no socket here. Their eth0
        // tuples and bindings are only in conntrack.
        self.carry = if self.nat_carry {
            let view = conntrack::View {
                prefixes: &prefixes,
                host: ip.octets()[3],
            };
            conntrack::Carry::from_entries(&conntrack::dump()?, &view)?
        } else {
            conntrack::Carry::default()
        };
        let seed = snapshot.with_flows(&self.carry.flows)?;
        let counts = self.dataplane()?.seed_sockets(&seed)?;
        ensure!(
            snapshot == scan_proc_sockets(&prefixes, ip.octets()[3])?,
            "socket mappings changed during capture preparation"
        );
        // The gate is closed, so the ledger is frozen from here until release.
        let live = live_tcp_keys()?;
        self.pruned += u64::from(self.dataplane()?.prune_ledger(&live)?);
        self.verify_gate()?;
        self.barrier
            .acknowledge(counts, Instant::now())
            .map_err(anyhow::Error::msg)?;
        Ok((counts, fs_sync_ms))
    }

    fn handle_after_wake(&mut self) -> Result<()> {
        self.verify_gate()?;
        configure_arp_sysctls()?;
        Ok(())
    }

    fn release(&mut self, invalid: bool) -> Result<()> {
        let ip = self.verified_ip()?;
        self.dataplane()?.set_config(Self::config(ip, false))?;
        self.barrier.close(invalid);
        warmup_gateway_arp(ip);
        Ok(())
    }

    fn handle_after_start_from_point(&mut self) -> Result<()> {
        let prev_ip = self
            .current_ip
            .context("Point lacks parent IPv4 identity")?;
        let old_prefix = ipv4_prefix_be(prev_ip);
        let new_ip = netlink::get_primary_ipv4(PRIMARY_IF)?
            .context("eth0 has no IPv4 address after start-from-point")?;
        let new_prefix = ipv4_prefix_be(new_ip);
        if self.barrier.epoch().is_none() && prev_ip == new_ip && self.fork_generation > 0 {
            return self.verify_gate(); // duplicate hook
        }
        ensure!(
            self.barrier.prepared(),
            "Point lacks an acknowledged snapshot barrier"
        );
        ensure!(
            new_ip.octets()[3] == prev_ip.octets()[3],
            "host octet changed on fork"
        );
        ensure!(
            old_prefix != new_prefix && !self.ancestral_prefixes_be.contains(&new_prefix),
            "fork requires a fresh, non-ancestral subnet"
        );
        check_capacity(
            "ANCESTRAL_PREFIXES",
            self.ancestral_prefixes_be.len() + 1,
            PREFIX_CAPACITY,
        )
        .map_err(anyhow::Error::msg)?;

        let mut prefixes = self.all_prefixes_set();
        prefixes.insert(new_prefix);
        let generation = self.fork_generation;
        self.dataplane()?
            .verify_config(Self::config(prev_ip, true))?;
        // The Point captured a closed gate, so nothing has touched the ledger
        // since. Record it before any packet can pass.
        let ledger = self.dataplane()?.read_ledger()?;
        let restored = (ledger_digest(&ledger), ledger.len() as u32, generation + 1);
        netlink::ensure_loopback_ipv4(prev_ip)?;
        netlink::ensure_loopback_ipv4(new_ip)?;
        configure_arp_sysctls()?;
        let snapshot = scan_proc_sockets(&prefixes, new_ip.octets()[3])?;
        self.dataplane()?
            .add_ancestral_prefix(old_prefix, generation)?;
        // Linux deleted the bindings masqueraded to the parent's address when
        // eth0 got this one. Create them again while the gate is closed.
        let nat_restored = conntrack::restore(&self.carry.bindings)?;
        let seed = snapshot.with_flows(&self.carry.flows)?;
        self.dataplane()?.seed_sockets(&seed)?;
        self.dataplane()?.verify_attachments()?;
        // Keep the gate closed while replacing addresses in the config array.
        // The final update changes just the gate bit.
        self.dataplane()?.set_config(Self::config(new_ip, true))?;
        // This is the only successful restore path that opens the data plane.
        self.dataplane()?.set_config(Self::config(new_ip, false))?;
        self.ancestral_prefixes_be.insert(old_prefix);
        self.restored = Some(restored);
        self.nat_restored = nat_restored;
        self.fork_generation += 1;
        self.current_ip = Some(new_ip);
        self.current_prefix_be = Some(new_prefix);
        self.barrier.close(false);
        self.restore_failed = false;
        warmup_gateway_arp(new_ip);
        Ok(())
    }
}

/// Ensure Linux always uses eth0's current primary IP for ARP requests (never ancestral IPs on lo),
/// so Virtax's worker eBPF tap always answers ARP for gateway 10.64.0.1 across forks.
fn configure_arp_sysctls() -> Result<()> {
    fs::write("/proc/sys/net/ipv4/conf/eth0/arp_announce", "2\n")
        .context("configure eth0/arp_announce")?;
    fs::write("/proc/sys/net/ipv4/conf/all/arp_announce", "2\n")
        .context("configure all/arp_announce")?;
    fs::write("/proc/sys/net/ipv4/conf/eth0/arp_ignore", "1\n")
        .context("configure eth0/arp_ignore")?;
    Ok(())
}

/// Flush dirty guest filesystem buffers to Virtax block storage while the eBPF
/// eth0 gate is closed, tightening disk-to-memory consistency before pause/capture
/// or hibernation (mitigates boxd-sh/virtax#1987).
fn sync_guest_filesystems() {
    #[cfg(not(test))]
    unsafe {
        libc::sync();
    }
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
    if let Ok(mut f) = fs::File::open("/dev/urandom")
        && f.read_exact(&mut bytes).is_ok()
    {
        let hex = u128::from_be_bytes(bytes);
        if let Err(error) = fs::write("/etc/machine-id", format!("{hex:032x}\n")) {
            eprintln!("optional machine-id rotation failed: {error}");
        }
    }
}

#[derive(Clone)]
struct MultiverseService {
    state: Arc<Mutex<DaemonState>>,
    resumes: Arc<Resumes>,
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
            // Virtax init counts any OK response as configured, regardless
            // of the boolean payload. Report failures at the RPC boundary.
            return Err(internal(err));
        }
        Ok(Response::new(ConfigureAnswer { configured: true }))
    }

    async fn hook(&self, request: Request<HookRequest>) -> Result<Response<HookAnswer>, Status> {
        let moment = Hook::try_from(request.into_inner().moment)
            .map_err(|_| Status::invalid_argument("unknown hook"))?;
        let mut st = self.state.lock().await;
        let label = format!("{moment:?}");
        eprintln!("[multiverse-guestd] Hook({label})");
        if st.hooks_seen.len() == 64 {
            st.hooks_seen.remove(0);
        }
        st.hooks_seen.push(label);

        let res = match moment {
            Hook::BeforeCapture => {
                // Paused captures may skip this hook completely. The explicit
                // Quiesce RPC owns preparation even when the hook is called.
                if !st.barrier.ready(Instant::now()) {
                    return Err(Status::failed_precondition(
                        "before-capture requires an acknowledged, unexpired lease",
                    ));
                }
                st.verify_gate()
            }
            Hook::AfterStartFromPoint => {
                let previous_generation = st.fork_generation;
                let result = st.handle_after_start_from_point();
                st.restore_failed = result.is_err();
                if result.is_ok() && st.fork_generation != previous_generation {
                    rotate_machine_id();
                }
                result
            }
            Hook::AfterWake => st.handle_after_wake(),
        };

        if let Err(err) = res {
            eprintln!("[multiverse-guestd] Hook({moment:?}) error: {err:#}");
            // As with Configure, done=false is still an answered hook in init.
            return Err(internal(err));
        }
        Ok(Response::new(HookAnswer { done: true }))
    }
}

fn expand_chaos_rules(
    rules: &[multiverse_proto::multiverse::agent::v1::ChaosRuleSpec],
) -> Result<Vec<(ChaosKey, ChaosRule)>, Status> {
    let mut expanded = Vec::new();
    for r in rules {
        if !(1..=3).contains(&r.direction)
            || r.peer_host > 254
            || r.port > u32::from(u16::MAX)
            || r.drop_ppm > 1_000_000
            || (r.flags & !CHAOS_FLAGS_VALID_MASK) != 0
        {
            return Err(Status::invalid_argument("invalid chaos rule"));
        }
        let flags = r.flags | CHAOS_FLAG_ENABLED;
        let is_flap = (flags & CHAOS_FLAG_FLAP) != 0;
        let is_after_n = (flags & CHAOS_FLAG_AFTER_N) != 0;
        let is_rst = (flags & CHAOS_FLAG_TCP_RST) != 0;
        if is_flap {
            if r.flap_period_ms == 0 || r.flap_down_ms == 0 || r.flap_down_ms > r.flap_period_ms {
                return Err(Status::invalid_argument("invalid flap schedule"));
            }
        } else if r.flap_period_ms != 0 || r.flap_down_ms != 0 {
            return Err(Status::invalid_argument(
                "flap timing requires CHAOS_FLAG_FLAP",
            ));
        }
        if is_after_n {
            if r.trigger_after_pkts == 0 {
                return Err(Status::invalid_argument(
                    "trigger_after_pkts must be > 0 when CHAOS_FLAG_AFTER_N is set",
                ));
            }
        } else if r.trigger_after_pkts != 0 {
            return Err(Status::invalid_argument(
                "trigger_after_pkts requires CHAOS_FLAG_AFTER_N",
            ));
        }
        if is_rst && r.drop_ppm == 0 {
            return Err(Status::invalid_argument("tcp_rst requires drop_ppm > 0"));
        }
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
                    flags,
                    flap_period_ms: r.flap_period_ms,
                    flap_down_ms: r.flap_down_ms,
                    trigger_after_pkts: r.trigger_after_pkts,
                    seen_pkts: 0,
                },
            ));
        }
    }
    Ok(expanded)
}

fn internal(error: anyhow::Error) -> Status {
    Status::internal(format!("{error:#}"))
}

#[tonic::async_trait]
impl Agent for MultiverseService {
    async fn get_status(
        &self,
        _request: Request<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status> {
        let mut st = self.state.lock().await;
        st.ensure_initialized().map_err(internal)?;
        st.verify_gate().map_err(internal)?;
        let bpf = st
            .bpf
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("eBPF missing"))?;
        let (flows, listeners) = bpf.flow_and_listener_counts().map_err(internal)?;
        let (translation_errors, parse_errors) = bpf.error_counts().map_err(internal)?;
        let lo_ips = netlink::list_pinned_loopback_ipv4s().map_err(internal)?;
        let ip = st
            .current_ip
            .ok_or_else(|| Status::failed_precondition("missing eth0 address"))?;
        if !lo_ips.contains(&ip)
            || st.ancestral_prefixes_be.iter().any(|p| {
                let mut addr = p.to_ne_bytes();
                addr[3] = ip.octets()[3];
                !lo_ips.contains(&Ipv4Addr::from(addr))
            })
        {
            return Err(Status::failed_precondition("missing loopback pin"));
        }
        let resp = StatusResponse {
            machine_id: st.machine_id.clone(),
            current_ip: ip.to_string(),
            current_prefix: format!("{}/24", be_u32_to_ipv4(ipv4_prefix_be(ip))),
            self_host: st.self_host,
            ancestral_prefixes: st
                .ancestral_prefixes_be
                .iter()
                .map(|p| format!("{}/24", be_u32_to_ipv4(*p)))
                .collect(),
            loopback_ips: lo_ips.iter().map(Ipv4Addr::to_string).collect(),
            tracked_flows: flows,
            tracked_listeners: listeners,
            ebpf_attached: true, // verify_gate queried both live TCX hooks above.
            quiesced: st.barrier.epoch().is_some(),
            epoch: st.barrier.epoch().unwrap_or("").to_owned(),
            lease_remaining_ms: st.barrier.remaining_ms(Instant::now()),
            prefix_capacity: PREFIX_CAPACITY,
            flow_capacity: FLOW_CAPACITY,
            listener_capacity: LISTENER_CAPACITY,
            translation_errors,
            parse_errors,
            nat_saved: st.carry.bindings.len() as u32,
            ct_flows: st.carry.flows.len() as u32,
            nat_restored: st.nat_restored,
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
        let mut st = self.state.lock().await;
        st.ensure_initialized().map_err(internal)?;
        st.verify_gate().map_err(internal)?;
        let retry = st
            .barrier
            .begin(&req.epoch, req.timeout_ms, Instant::now())
            .map_err(Status::failed_precondition)?;
        if retry.is_none() {
            st.nat_carry = !req.skip_nat_carry;
            if req.skip_nat_carry {
                eprintln!(
                    "[multiverse-guestd] Quiesce({}) saves no NAT bindings (test only)",
                    req.epoch
                );
            }
        }
        let ((seeded_flows, seeded_listeners), fs_sync_ms) = match retry {
            Some(counts) => (counts, 0),
            None => match st.prepare_for_capture() {
                Ok(res) => res,
                Err(error) => {
                    let cleanup = st.release(true);
                    return Err(Status::internal(format!(
                        "prepare failed: {error:#}, barrier rollback: {cleanup:?}"
                    )));
                }
            },
        };
        Ok(Response::new(QuiesceResponse {
            quiesced: true,
            seeded_flows,
            seeded_listeners,
            epoch: req.epoch,
            lease_remaining_ms: st.barrier.remaining_ms(Instant::now()),
            fs_sync_ms,
            nat_bindings: st.carry.bindings.len() as u32,
            ct_flows: st.carry.flows.len() as u32,
        }))
    }

    async fn unquiesce(
        &self,
        request: Request<UnquiesceRequest>,
    ) -> Result<Response<UnquiesceResponse>, Status> {
        let epoch = request.into_inner().epoch;
        let mut st = self.state.lock().await;
        let mut sealed = String::new();
        let expired = match st
            .barrier
            .release_request(&epoch)
            .map_err(Status::failed_precondition)?
        {
            Some(invalid) => invalid,
            None => {
                // The last reading of the ledger behind the closed gate seals
                // the cut: the coordinator compares it with its first reading.
                // A failed reading must not keep the gate shut; an empty
                // digest fails the comparison instead.
                sealed = st
                    .bpf
                    .as_ref()
                    .and_then(|b| b.read_ledger().ok())
                    .map(|l| ledger_digest(&l))
                    .unwrap_or_default();
                let invalid = !st.barrier.ready(Instant::now());
                st.release(invalid).map_err(internal)?;
                invalid
            }
        };
        Ok(Response::new(UnquiesceResponse {
            quiesced: false,
            epoch,
            expired,
            ledger_digest: sealed,
        }))
    }

    async fn set_chaos(
        &self,
        request: Request<SetChaosRequest>,
    ) -> Result<Response<SetChaosResponse>, Status> {
        let req = request.into_inner();
        let mut st = self.state.lock().await;
        st.ensure_initialized()
            .map_err(|e| Status::internal(format!("init failed: {e:#}")))?;

        if st.barrier.epoch().is_some() {
            return Err(Status::failed_precondition("snapshot in progress"));
        }
        if req.netem.as_ref().is_some_and(|n| n.loss_ppm > 1_000_000) {
            return Err(Status::invalid_argument("invalid netem loss rate"));
        }
        let expanded = expand_chaos_rules(&req.rules)?;

        let active_rules = st
            .dataplane()
            .map_err(internal)?
            .set_chaos_rules(&expanded, req.replace_existing)
            .map_err(internal)?;

        let mut netem_applied = st.netem_spec.clone();
        if let Some(n) = req.netem
            && (n.delay_ms > 0 || n.jitter_ms > 0 || n.loss_ppm > 0 || st.netem_spec != "none")
        {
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
        if st.barrier.epoch().is_some() {
            return Err(Status::failed_precondition("snapshot in progress"));
        }
        st.dataplane()
            .map_err(internal)?
            .clear_chaos()
            .map_err(internal)?;
        if st.netem_spec != "none" {
            netlink::clear_netem(PRIMARY_IF).map_err(internal)?;
        }
        st.netem_spec = "none".to_string();
        Ok(Response::new(ClearChaosResponse { cleared: true }))
    }

    async fn get_flow_stats(
        &self,
        _request: Request<FlowStatsRequest>,
    ) -> Result<Response<FlowStatsResponse>, Status> {
        let st = self.state.lock().await;
        let mut peers = Vec::new();
        {
            let bpf = st
                .bpf
                .as_ref()
                .ok_or_else(|| Status::failed_precondition("missing eBPF maps"))?;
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

    async fn get_ledger(
        &self,
        request: Request<LedgerRequest>,
    ) -> Result<Response<LedgerResponse>, Status> {
        let with_entries = request.into_inner().entries;
        // Read the counter before the map: a resume counted here happened
        // before the ledger below was read.
        let resumes = self.resumes.count();
        let resumes_seen = self.resumes.open();
        let st = self.state.lock().await;
        let bpf = st
            .bpf
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("missing eBPF maps"))?;
        let ledger = bpf.read_ledger().map_err(internal)?;
        let errors = bpf.ledger_errors().map_err(internal)?;
        let entries = if with_entries {
            ledger
                .iter()
                .map(|(k, v)| LedgerEntry {
                    peer_host: k.peer_host.into(),
                    local_port: u16::from_be(k.local_port).into(),
                    remote_port: u16::from_be(k.remote_port).into(),
                    snd_hi: v.snd_hi,
                    rcv_hi: v.rcv_hi,
                    ack_out: v.ack_out,
                    ack_in: v.ack_in,
                    tx_segs: v.tx_segs,
                    rx_segs: v.rx_segs,
                    flags: v.flags,
                    syn_seq: v.syn_seq,
                })
                .collect()
        } else {
            Vec::new()
        };
        let (restored_digest, restored_count, restored_generation) =
            st.restored.clone().unwrap_or_default();
        Ok(Response::new(LedgerResponse {
            digest: ledger_digest(&ledger),
            count: ledger.len() as u32,
            errors,
            resumes,
            entries,
            restored_digest,
            restored_count,
            restored_generation,
            pruned: st.pruned,
            resumes_seen,
        }))
    }
}

fn main() -> Result<()> {
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--wait-for-network")) {
        return launch::run(env::args_os().skip(2));
    }
    serve()
}

#[tokio::main]
async fn serve() -> Result<()> {
    let socket_path = env::args()
        .skip(1)
        .next_back()
        .filter(|a| a.ends_with(".sock") || a.starts_with('/'))
        .unwrap_or_else(|| "/run/virtax/services/multiverse.sock".to_string());

    if let Some(parent) = Path::new(&socket_path).parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(&socket_path) {
        use std::os::unix::fs::FileTypeExt;
        ensure!(
            meta.file_type().is_socket(),
            "refusing to replace a non-socket"
        );
        fs::remove_file(&socket_path)?;
    }

    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("bind unix socket {socket_path}"))?;
    let incoming = UnixListenerStream::new(listener);

    let state = Arc::new(Mutex::new(DaemonState::new()));
    let resumes = Arc::new(Resumes::default());
    resumes::spawn(resumes.clone());
    {
        let mut st = state.lock().await;
        if let Err(err) = st.ensure_initialized() {
            eprintln!("[multiverse-guestd] deferred init (will retry on Configure): {err:#}");
        }
    }

    // A single watchdog observes only the current lease. Old timers cannot
    // release a later operation. Retry failed writes rather than claim success.
    let watchdog = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(lease::WATCHDOG_POLL).await;
            let mut st = watchdog.lock().await;
            if !st.restore_failed
                && st.barrier.watchdog_due(Instant::now())
                && let Err(error) = st.release(true)
            {
                // A changed eth0 means a restored Point must wait for its hook.
                eprintln!("[multiverse-guestd] cannot release expired lease yet: {error:#}");
            }
        }
    });
    let svc = MultiverseService { state, resumes };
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

#[cfg(test)]
mod netns_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failed_hooks_return_rpc_errors() {
        let service = MultiverseService {
            state: Arc::new(Mutex::new(DaemonState::new())),
            resumes: Arc::new(Resumes::default()),
        };
        for moment in [
            Hook::BeforeCapture,
            Hook::AfterStartFromPoint,
            Hook::AfterWake,
        ] {
            let result = service
                .hook(Request::new(HookRequest {
                    moment: moment.into(),
                }))
                .await;
            assert!(result.is_err(), "init would count {moment:?} as answered");
        }
    }

    #[test]
    fn chaos_rule_validation_rejects_bad_grey_failure_fields() {
        use multiverse_proto::multiverse::agent::v1::ChaosRuleSpec;
        // Valid legacy rule (flags=0 -> implicit enabled, direction=3 -> 2 entries)
        let ok = expand_chaos_rules(&[ChaosRuleSpec {
            peer_host: 11,
            direction: 3,
            port: 5432,
            drop_ppm: 1_000_000,
            flags: 0,
            flap_period_ms: 0,
            flap_down_ms: 0,
            trigger_after_pkts: 0,
        }])
        .unwrap();
        assert_eq!(ok.len(), 2);
        assert_eq!(ok[0].1.flags, CHAOS_FLAG_ENABLED);

        // Valid flap rule
        assert!(
            expand_chaos_rules(&[ChaosRuleSpec {
                peer_host: 11,
                direction: 1,
                port: 2380,
                drop_ppm: 1_000_000,
                flags: CHAOS_FLAG_FLAP,
                flap_period_ms: 2000,
                flap_down_ms: 800,
                trigger_after_pkts: 0,
            }])
            .is_ok()
        );

        // Invalid combinations
        for bad in [
            ChaosRuleSpec {
                peer_host: 11,
                direction: 1,
                port: 2380,
                drop_ppm: 1_000_000,
                flags: CHAOS_FLAG_FLAP,
                flap_period_ms: 500,
                flap_down_ms: 600,
                trigger_after_pkts: 0,
            },
            ChaosRuleSpec {
                peer_host: 11,
                direction: 1,
                port: 0,
                drop_ppm: 1_000_000,
                flags: 1 << 9,
                flap_period_ms: 0,
                flap_down_ms: 0,
                trigger_after_pkts: 0,
            },
            ChaosRuleSpec {
                peer_host: 11,
                direction: 1,
                port: 5432,
                drop_ppm: 0,
                flags: CHAOS_FLAG_TCP_RST,
                flap_period_ms: 0,
                flap_down_ms: 0,
                trigger_after_pkts: 0,
            },
            ChaosRuleSpec {
                peer_host: 11,
                direction: 1,
                port: 5432,
                drop_ppm: 1_000_000,
                flags: CHAOS_FLAG_AFTER_N,
                flap_period_ms: 0,
                flap_down_ms: 0,
                trigger_after_pkts: 0,
            },
            ChaosRuleSpec {
                peer_host: 11,
                direction: 1,
                port: 5432,
                drop_ppm: 1_000_000,
                flags: 0,
                flap_period_ms: 1000,
                flap_down_ms: 500,
                trigger_after_pkts: 0,
            },
        ] {
            assert!(expand_chaos_rules(&[bad]).is_err());
        }
    }
}
