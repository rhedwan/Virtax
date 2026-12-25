use crate::agent;
use crate::checkpoint::verify_machine;
use crate::protocol;
use crate::resources::{check_node, settle};
use crate::state::{ClusterBranch, ClusterSnapshot, StateStore};
use crate::storage;
use anyhow::{Context, Result, anyhow, bail, ensure};
use chrono::Utc;
use multiverse_proto::multiverse::agent::v1::{
    ChaosRuleSpec, FlowStatsResponse, NetemSpec, SetChaosRequest, StatusResponse,
};
use std::time::{Duration, Instant};
use tokio::time::timeout;
use virtax::{Arrival, Client, MachineId, Member, Phase};

pub const CHAOS_FLAG_ENABLED: u32 = 1 << 0;
pub const CHAOS_FLAG_TCP_RST: u32 = 1 << 1;
pub const CHAOS_FLAG_FLAP: u32 = 1 << 2;
pub const CHAOS_FLAG_AFTER_N: u32 = 1 << 3;

#[derive(Debug, Clone)]
pub struct CowMemorySummary {
    pub worker_name: String,
    pub total_mib: u64,
    pub allocated_mib: u64,
    pub physical_in_use_mib: u64,
    pub put_away_mib: u64,
}

#[derive(Debug, Clone)]
pub struct NodeLiveReport {
    pub name: String,
    pub machine_id: String,
    pub ip: String,
    pub host_octet: u8,
    pub killed: bool,
    pub hibernated: bool,
    pub status: Option<StatusResponse>,
    pub flow_stats: Option<FlowStatsResponse>,
    pub probe_exit: Option<i32>,
    pub probe_stdout: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HibernateReport {
    pub branch: String,
    pub epoch: String,
    pub nodes: usize,
    pub quiesce_ms: u64,
    pub fs_sync_max_ms: u64,
    pub hibernate_ms: u64,
    pub total_ms: u64,
}

#[derive(Debug, Clone)]
pub struct WakeReport {
    pub branch: String,
    pub nodes: usize,
    pub wake_ms: u64,
    pub unquiesce_ms: u64,
    pub health_ms: u64,
    pub total_ms: u64,
}

#[derive(Debug, Clone)]
pub struct BranchLiveReport {
    pub branch: ClusterBranch,
    pub nodes: Vec<NodeLiveReport>,
}

#[derive(Debug, Clone)]
pub struct ForkReport {
    pub snapshot: ClusterSnapshot,
    pub branches: Vec<ClusterBranch>,
    pub total_ms: u64,
}

pub struct MultiverseEngine {
    pub client: Client,
    pub store: StateStore,
    /// How checkpoints capture their members. $MULTIVERSE_CAPTURE, else running.
    pub capture: protocol::CaptureMode,
    /// Fork snapshots whose cut check failed, such as the apart control.
    pub allow_inconsistent: bool,
    /// Pause between members for the apart control.
    pub apart_gap: Duration,
}

impl MultiverseEngine {
    pub async fn connect(store: StateStore) -> Result<Self> {
        let client = Client::from_env()
            .await
            .context("connect to Virtax Control API (check VIRTAX_API and VIRTAX_API_KEY)")?;
        let capture = match std::env::var("MULTIVERSE_CAPTURE") {
            Ok(v) if !v.is_empty() => v.parse().map_err(anyhow::Error::msg)?,
            _ => protocol::CaptureMode::default(),
        };
        Ok(Self {
            client,
            store,
            capture,
            allow_inconsistent: false,
            apart_gap: Duration::from_millis(250),
        })
    }

    /// Coordinated multi-VM cluster hibernation: gates eth0 via eBPF TCX, flushes guest
    /// filesystems (`sync()`), hibernates every VM in the branch to Virtax's shared pool
    /// in parallel (freeing 100% of worker RAM & vCPU), and records the hibernate barrier
    /// epoch for coordinated TCP-preserving wake.
    pub async fn hibernate(&self, branch_name: &str) -> Result<HibernateReport> {
        let started = Instant::now();
        let _guards = self.store.begin(&[branch_name])?;
        let state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        ensure!(
            !branch.hibernated,
            "branch '{branch_name}' is already hibernated"
        );
        ensure!(
            !branch.nodes.is_empty() && branch.nodes.values().all(|n| !n.killed),
            "hibernate requires all nodes in branch '{branch_name}' to be running (found killed node)"
        );

        let epoch = storage::operation_id()?;

        // Preflight ownership & running state on every node in parallel.
        settle(branch.nodes.values().map(|n| async {
            let mid: MachineId = n.machine_id.parse()?;
            verify_machine(&self.client, &mid, &branch.owner, &n.name).await?;
            let vm = self.client.machine(&mid).get().await?;
            ensure!(
                vm.phase == Phase::Running && vm.wanted == Phase::Running,
                "node '{}' is in phase {}, expected running",
                n.name,
                vm.phase
            );
            Ok(())
        }))
        .await?;

        // Step 1: Coordinated eBPF traffic gate + guest sync() across all nodes.
        let q_start = Instant::now();
        let q_res = settle(branch.nodes.values().map(|n| {
            let epoch = epoch.clone();
            async move {
                let mid: MachineId = n.machine_id.parse()?;
                let ack = agent::quiesce(&self.client, &mid, protocol::LEASE_MS, &epoch).await?;
                ensure!(
                    protocol::valid_ack(&epoch, &ack.epoch, ack.quiesced, ack.lease_remaining_ms),
                    "invalid quiesce lease on {}",
                    n.name
                );
                Ok(ack.fs_sync_ms)
            }
        }))
        .await;
        let sync_times = match q_res {
            Ok(times) => times,
            Err(err) => {
                // Best-effort unquiesce on any node that acknowledged before bailing.
                for n in branch.nodes.values() {
                    let mid = MachineId::from(n.machine_id.as_str());
                    let _ = agent::unquiesce(&self.client, &mid, &epoch).await;
                }
                return Err(err).context("coordinated quiesce failed before hibernate");
            }
        };
        let quiesce_ms = q_start.elapsed().as_millis() as u64;
        let fs_sync_max_ms = sync_times.into_iter().map(u64::from).max().unwrap_or(0);

        // Step 2: Hibernate every VM in parallel (Virtax invokes Hook::BeforeCapture).
        let h_start = Instant::now();
        let h_res = timeout(
            Duration::from_secs(90),
            settle(branch.nodes.values().map(|n| async {
                let mid: MachineId = n.machine_id.parse()?;
                let arr = self.client.machine(&mid).hibernate().wait().await?;
                let vm = unwrap_arrival(arr, &n.name)?;
                ensure!(
                    vm.phase == Phase::Hibernated,
                    "node '{}' ended in phase {} instead of hibernated",
                    n.name,
                    vm.phase
                );
                Ok(())
            })),
        )
        .await
        .context("coordinated hibernate timed out")
        .and_then(|r| r);

        if let Err(err) = h_res {
            // Compensate: wake any already-hibernated nodes and release the eBPF barrier.
            for n in branch.nodes.values() {
                let mid = MachineId::from(n.machine_id.as_str());
                if let Ok(vm) = self.client.machine(&mid).get().await
                    && vm.phase == Phase::Hibernated
                {
                    let _ = self.client.machine(&mid).wake().wait().await;
                }
                let _ = agent::unquiesce(&self.client, &mid, &epoch).await;
            }
            return Err(err).context("hibernating branch VMs failed (compensated)");
        }
        let hibernate_ms = h_start.elapsed().as_millis() as u64;

        self.store.update(|s| {
            let b = s.branch_mut(branch_name)?;
            b.hibernated = true;
            b.hibernated_epoch = Some(epoch.clone());
            b.hibernated_at = Some(Utc::now());
            Ok(())
        })?;

        Ok(HibernateReport {
            branch: branch_name.to_string(),
            epoch,
            nodes: branch.nodes.len(),
            quiesce_ms,
            fs_sync_max_ms,
            hibernate_ms,
            total_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// Coordinated multi-VM cluster wake: wakes every hibernated VM in parallel while the
    /// eBPF gate holds eth0 silent until all peers are online, then opens the gate
    /// simultaneously across the cluster and verifies live application health.
    pub async fn wake(&self, branch_name: &str) -> Result<WakeReport> {
        let started = Instant::now();
        let _guards = self.store.begin(&[branch_name])?;
        let state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        let spec = state.topology.clone();
        ensure!(
            branch.hibernated,
            "branch '{branch_name}' is not hibernated"
        );

        // Step 1: Wake all VMs in parallel (Hook::AfterWake verifies gate + restores ARP).
        let w_start = Instant::now();
        timeout(
            Duration::from_secs(90),
            settle(branch.nodes.values().map(|n| async {
                let mid: MachineId = n.machine_id.parse()?;
                verify_machine(&self.client, &mid, &branch.owner, &n.name).await?;
                let vm = self.client.machine(&mid).get().await?;
                if vm.phase != Phase::Running {
                    let arr = self.client.machine(&mid).wake().wait().await?;
                    let woke = unwrap_arrival(arr, &n.name)?;
                    ensure!(
                        woke.phase == Phase::Running,
                        "node '{}' ended in phase {} after wake",
                        n.name,
                        woke.phase
                    );
                }
                Ok(())
            })),
        )
        .await
        .context("coordinated wake timed out")??;
        let wake_ms = w_start.elapsed().as_millis() as u64;

        // Step 2: Release the eBPF traffic gate across every node simultaneously.
        let u_start = Instant::now();
        if let Some(epoch) = &branch.hibernated_epoch {
            settle(branch.nodes.values().map(|n| {
                let epoch = epoch.clone();
                async move {
                    let mid: MachineId = n.machine_id.parse()?;
                    let ack = agent::unquiesce(&self.client, &mid, &epoch).await?;
                    ensure!(
                        !ack.quiesced && ack.epoch == epoch,
                        "unquiesce failed on {} after wake",
                        n.name
                    );
                    Ok(())
                }
            }))
            .await?;
        }
        let unquiesce_ms = u_start.elapsed().as_millis() as u64;

        // Step 3: Verify live eBPF attachment and application readiness on all nodes.
        let h_start = Instant::now();
        settle(
            branch
                .nodes
                .values()
                .map(|n| check_node(&self.client, n, branch.generation, &spec, true, None)),
        )
        .await?;
        let health_ms = h_start.elapsed().as_millis() as u64;

        self.store.update(|s| {
            let b = s.branch_mut(branch_name)?;
            b.hibernated = false;
            b.hibernated_epoch = None;
            b.hibernated_at = None;
            b.last_active_at = Some(Utc::now());
            Ok(())
        })?;

        Ok(WakeReport {
            branch: branch_name.to_string(),
            nodes: branch.nodes.len(),
            wake_ms,
            unquiesce_ms,
            health_ms,
            total_ms: started.elapsed().as_millis() as u64,
        })
    }

    pub async fn chaos_partition(
        &self,
        branch_name: &str,
        node_a: &str,
        node_b: &str,
        asymmetric: bool,
        port: Option<u16>,
        after_pkts: Option<u32>,
    ) -> Result<()> {
        let _guards = self.store.begin(&[branch_name])?;
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        ensure!(
            !branch.hibernated,
            "branch '{branch_name}' is hibernated; wake it first"
        );
        let na = branch
            .nodes
            .get(node_a)
            .ok_or_else(|| anyhow!("no node '{node_a}' in branch '{branch_name}'"))?;
        let nb = branch
            .nodes
            .get(node_b)
            .ok_or_else(|| anyhow!("no node '{node_b}' in branch '{branch_name}'"))?;

        let flags = CHAOS_FLAG_ENABLED
            | if after_pkts.is_some_and(|n| n > 0) {
                CHAOS_FLAG_AFTER_N
            } else {
                0
            };
        let trigger_after_pkts = after_pkts.unwrap_or(0);
        let port_num = port.unwrap_or(0) as u32;

        let intent = format!(
            "unconfirmed chaos_partition {}",
            crate::storage::operation_id()?
        );
        state
            .branch_mut(branch_name)?
            .active_chaos
            .push(intent.clone());
        self.store.save_branch(state.branch(branch_name)?)?;
        let mid_a: MachineId = na.machine_id.parse()?;
        verify_machine(&self.client, &mid_a, &branch.owner, node_a).await?;
        agent::set_chaos(
            &self.client,
            &mid_a,
            SetChaosRequest {
                rules: vec![ChaosRuleSpec {
                    peer_host: nb.host_octet as u32,
                    direction: if asymmetric { 1 } else { 3 }, // 1=egress only, 3=both
                    port: port_num,
                    drop_ppm: 1_000_000,
                    flags,
                    flap_period_ms: 0,
                    flap_down_ms: 0,
                    trigger_after_pkts,
                }],
                replace_existing: false,
                netem: None,
            },
        )
        .await?;

        if !asymmetric {
            let mid_b: MachineId = nb.machine_id.parse()?;
            verify_machine(&self.client, &mid_b, &branch.owner, node_b).await?;
            agent::set_chaos(
                &self.client,
                &mid_b,
                SetChaosRequest {
                    rules: vec![ChaosRuleSpec {
                        peer_host: na.host_octet as u32,
                        direction: 3,
                        port: port_num,
                        drop_ppm: 1_000_000,
                        flags,
                        flap_period_ms: 0,
                        flap_down_ms: 0,
                        trigger_after_pkts,
                    }],
                    replace_existing: false,
                    netem: None,
                },
            )
            .await?;
        }

        let port_suffix = port.map(|p| format!(":{p}")).unwrap_or_default();
        let after_suffix = if trigger_after_pkts > 0 {
            format!(" after={trigger_after_pkts}")
        } else {
            String::new()
        };
        let desc = if asymmetric {
            format!("partition({node_a} -> {node_b}{port_suffix} asymmetric{after_suffix})")
        } else {
            format!("partition({node_a} <-> {node_b}{port_suffix}{after_suffix})")
        };
        state.branch_mut(branch_name)?.active_chaos.push(desc);
        state
            .branch_mut(branch_name)?
            .active_chaos
            .retain(|v| v != &intent);
        self.store.save_branch(state.branch(branch_name)?)?;
        Ok(())
    }

    /// Inject periodic kernel link flapping (alternating down/up windows) via eBPF TC.
    #[allow(clippy::too_many_arguments)]
    pub async fn chaos_flap(
        &self,
        branch_name: &str,
        node_a: &str,
        node_b: Option<&str>,
        port: Option<u16>,
        period_ms: u32,
        down_ms: u32,
        asymmetric: bool,
    ) -> Result<()> {
        anyhow::ensure!(
            period_ms > 0 && down_ms > 0 && down_ms <= period_ms,
            "invalid flap window: require 0 < down_ms ({down_ms}) <= period_ms ({period_ms})"
        );
        let _guards = self.store.begin(&[branch_name])?;
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        ensure!(
            !branch.hibernated,
            "branch '{branch_name}' is hibernated; wake it first"
        );
        let na = branch
            .nodes
            .get(node_a)
            .ok_or_else(|| anyhow!("no node '{node_a}' in branch '{branch_name}'"))?;
        let nb = match node_b {
            Some(p) => Some(
                branch
                    .nodes
                    .get(p)
                    .ok_or_else(|| anyhow!("no peer '{p}' in branch '{branch_name}'"))?,
            ),
            None => None,
        };
        let peer_host = nb.map_or(0, |n| n.host_octet as u32);
        let port_num = port.unwrap_or(0) as u32;

        let intent = format!("unconfirmed chaos_flap {}", crate::storage::operation_id()?);
        state
            .branch_mut(branch_name)?
            .active_chaos
            .push(intent.clone());
        self.store.save_branch(state.branch(branch_name)?)?;

        let mid_a: MachineId = na.machine_id.parse()?;
        verify_machine(&self.client, &mid_a, &branch.owner, node_a).await?;
        agent::set_chaos(
            &self.client,
            &mid_a,
            SetChaosRequest {
                rules: vec![ChaosRuleSpec {
                    peer_host,
                    direction: if asymmetric { 1 } else { 3 },
                    port: port_num,
                    drop_ppm: 1_000_000,
                    flags: CHAOS_FLAG_ENABLED | CHAOS_FLAG_FLAP,
                    flap_period_ms: period_ms,
                    flap_down_ms: down_ms,
                    trigger_after_pkts: 0,
                }],
                replace_existing: false,
                netem: None,
            },
        )
        .await?;

        if !asymmetric && let Some(peer_node) = nb {
            let mid_b: MachineId = peer_node.machine_id.parse()?;
            verify_machine(&self.client, &mid_b, &branch.owner, &peer_node.name).await?;
            agent::set_chaos(
                &self.client,
                &mid_b,
                SetChaosRequest {
                    rules: vec![ChaosRuleSpec {
                        peer_host: na.host_octet as u32,
                        direction: 3,
                        port: port_num,
                        drop_ppm: 1_000_000,
                        flags: CHAOS_FLAG_ENABLED | CHAOS_FLAG_FLAP,
                        flap_period_ms: period_ms,
                        flap_down_ms: down_ms,
                        trigger_after_pkts: 0,
                    }],
                    replace_existing: false,
                    netem: None,
                },
            )
            .await?;
        }

        let port_suffix = port.map(|p| format!(":{p}")).unwrap_or_default();
        let desc = format!(
            "flap({node_a} {} {}{port_suffix} {down_ms}/{period_ms}ms)",
            if asymmetric { "->" } else { "<->" },
            node_b.unwrap_or("*")
        );
        state.branch_mut(branch_name)?.active_chaos.push(desc);
        state
            .branch_mut(branch_name)?
            .active_chaos
            .retain(|v| v != &intent);
        self.store.save_branch(state.branch(branch_name)?)?;
        Ok(())
    }

    /// Inject surgical in-kernel TCP RST packets on matching flows via eBPF TC.
    pub async fn chaos_reset(
        &self,
        branch_name: &str,
        node_name: &str,
        peer_name: Option<&str>,
        port: Option<u16>,
        after_pkts: Option<u32>,
        asymmetric: bool,
    ) -> Result<()> {
        let _guards = self.store.begin(&[branch_name])?;
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        ensure!(
            !branch.hibernated,
            "branch '{branch_name}' is hibernated; wake it first"
        );
        let node = branch
            .nodes
            .get(node_name)
            .ok_or_else(|| anyhow!("no node '{node_name}' in branch '{branch_name}'"))?;
        let peer_host = match peer_name {
            Some(p) => {
                branch
                    .nodes
                    .get(p)
                    .ok_or_else(|| anyhow!("no peer '{p}' in branch '{branch_name}'"))?
                    .host_octet as u32
            }
            None => 0,
        };
        let trigger_after_pkts = after_pkts.unwrap_or(0);
        let flags = CHAOS_FLAG_ENABLED
            | CHAOS_FLAG_TCP_RST
            | if trigger_after_pkts > 0 {
                CHAOS_FLAG_AFTER_N
            } else {
                0
            };

        let intent = format!(
            "unconfirmed chaos_reset {}",
            crate::storage::operation_id()?
        );
        state
            .branch_mut(branch_name)?
            .active_chaos
            .push(intent.clone());
        self.store.save_branch(state.branch(branch_name)?)?;

        let mid: MachineId = node.machine_id.parse()?;
        verify_machine(&self.client, &mid, &branch.owner, node_name).await?;
        agent::set_chaos(
            &self.client,
            &mid,
            SetChaosRequest {
                rules: vec![ChaosRuleSpec {
                    peer_host,
                    direction: if asymmetric { 1 } else { 3 },
                    port: port.unwrap_or(0) as u32,
                    drop_ppm: 1_000_000,
                    flags,
                    flap_period_ms: 0,
                    flap_down_ms: 0,
                    trigger_after_pkts,
                }],
                replace_existing: false,
                netem: None,
            },
        )
        .await?;

        let port_suffix = port.map(|p| format!(":{p}")).unwrap_or_default();
        let after_suffix = if trigger_after_pkts > 0 {
            format!(" after={trigger_after_pkts}")
        } else {
            String::new()
        };
        let desc = format!(
            "tcp-rst({node_name} peer={}{port_suffix}{after_suffix})",
            peer_name.unwrap_or("*")
        );
        state.branch_mut(branch_name)?.active_chaos.push(desc);
        state
            .branch_mut(branch_name)?
            .active_chaos
            .retain(|v| v != &intent);
        self.store.save_branch(state.branch(branch_name)?)?;
        Ok(())
    }

    /// Isolate `node` from ALL other peers in `branch_name` (true split-brain!).
    pub async fn chaos_isolate(&self, branch_name: &str, node_name: &str) -> Result<()> {
        let _guards = self.store.begin(&[branch_name])?;
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        ensure!(
            !branch.hibernated,
            "branch '{branch_name}' is hibernated; wake it first"
        );
        let target = branch
            .nodes
            .get(node_name)
            .ok_or_else(|| anyhow!("no node '{node_name}' in branch '{branch_name}'"))?;

        let intent = format!(
            "unconfirmed chaos_isolate {}",
            crate::storage::operation_id()?
        );
        state
            .branch_mut(branch_name)?
            .active_chaos
            .push(intent.clone());
        self.store.save_branch(state.branch(branch_name)?)?;
        let target_mid: MachineId = target.machine_id.parse()?;
        verify_machine(&self.client, &target_mid, &branch.owner, node_name).await?;
        // Drop all peer egress & ingress on target (peer_host = 0 wildcard!)
        agent::set_chaos(
            &self.client,
            &target_mid,
            SetChaosRequest {
                rules: vec![ChaosRuleSpec {
                    peer_host: 0,
                    direction: 3,
                    port: 0,
                    drop_ppm: 1_000_000,
                    flags: CHAOS_FLAG_ENABLED,
                    flap_period_ms: 0,
                    flap_down_ms: 0,
                    trigger_after_pkts: 0,
                }],
                replace_existing: false,
                netem: None,
            },
        )
        .await?;

        // Also drop traffic to/from target on every other live peer for instant bidirectional isolation
        for peer in branch.nodes.values() {
            if peer.name == node_name || peer.killed {
                continue;
            }
            let pmid: MachineId = peer.machine_id.parse()?;
            verify_machine(&self.client, &pmid, &branch.owner, &peer.name).await?;
            agent::set_chaos(
                &self.client,
                &pmid,
                SetChaosRequest {
                    rules: vec![ChaosRuleSpec {
                        peer_host: target.host_octet as u32,
                        direction: 3,
                        port: 0,
                        drop_ppm: 1_000_000,
                        flags: CHAOS_FLAG_ENABLED,
                        flap_period_ms: 0,
                        flap_down_ms: 0,
                        trigger_after_pkts: 0,
                    }],
                    replace_existing: false,
                    netem: None,
                },
            )
            .await?;
        }

        state
            .branch_mut(branch_name)?
            .active_chaos
            .push(format!("isolate({node_name})"));
        state
            .branch_mut(branch_name)?
            .active_chaos
            .retain(|v| v != &intent);
        self.store.save_branch(state.branch(branch_name)?)?;
        Ok(())
    }

    /// Inject probabilistic packet loss (eBPF TC) on a node in `branch_name`.
    pub async fn chaos_loss(
        &self,
        branch_name: &str,
        node_name: &str,
        peer_name: Option<&str>,
        percent: f64,
        port: Option<u16>,
    ) -> Result<()> {
        let _guards = self.store.begin(&[branch_name])?;
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        ensure!(
            !branch.hibernated,
            "branch '{branch_name}' is hibernated; wake it first"
        );
        let node = branch
            .nodes
            .get(node_name)
            .ok_or_else(|| anyhow!("no node '{node_name}' in branch '{branch_name}'"))?;
        let peer_host = match peer_name {
            Some(p) => {
                branch
                    .nodes
                    .get(p)
                    .ok_or_else(|| anyhow!("no peer '{p}' in branch '{branch_name}'"))?
                    .host_octet as u32
            }
            None => 0,
        };
        let intent = format!("unconfirmed chaos_loss {}", crate::storage::operation_id()?);
        state
            .branch_mut(branch_name)?
            .active_chaos
            .push(intent.clone());
        self.store.save_branch(state.branch(branch_name)?)?;
        let drop_ppm = ((percent.clamp(0.0, 100.0)) * 10_000.0).round() as u32;
        let mid: MachineId = node.machine_id.parse()?;

        verify_machine(&self.client, &mid, &branch.owner, node_name).await?;
        agent::set_chaos(
            &self.client,
            &mid,
            SetChaosRequest {
                rules: vec![ChaosRuleSpec {
                    peer_host,
                    direction: 3,
                    port: port.unwrap_or(0) as u32,
                    drop_ppm,
                    flags: CHAOS_FLAG_ENABLED,
                    flap_period_ms: 0,
                    flap_down_ms: 0,
                    trigger_after_pkts: 0,
                }],
                replace_existing: false,
                netem: None,
            },
        )
        .await?;

        let desc = format!(
            "loss({node_name} peer={} {percent:.1}%)",
            peer_name.unwrap_or("*")
        );
        state.branch_mut(branch_name)?.active_chaos.push(desc);
        state
            .branch_mut(branch_name)?
            .active_chaos
            .retain(|v| v != &intent);
        self.store.save_branch(state.branch(branch_name)?)?;
        Ok(())
    }

    /// Inject `tc netem` latency/jitter/loss on `eth0` of a node via raw netlink inside guest.
    pub async fn chaos_latency(
        &self,
        branch_name: &str,
        node_name: &str,
        delay_ms: u32,
        jitter_ms: u32,
        loss_percent: f64,
    ) -> Result<String> {
        let _guards = self.store.begin(&[branch_name])?;
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        ensure!(
            !branch.hibernated,
            "branch '{branch_name}' is hibernated; wake it first"
        );
        let node = branch
            .nodes
            .get(node_name)
            .ok_or_else(|| anyhow!("no node '{node_name}' in branch '{branch_name}'"))?;
        let intent = format!(
            "unconfirmed chaos_latency {}",
            crate::storage::operation_id()?
        );
        state
            .branch_mut(branch_name)?
            .active_chaos
            .push(intent.clone());
        self.store.save_branch(state.branch(branch_name)?)?;
        let mid: MachineId = node.machine_id.parse()?;
        let loss_ppm = ((loss_percent.clamp(0.0, 100.0)) * 10_000.0).round() as u32;

        verify_machine(&self.client, &mid, &branch.owner, node_name).await?;
        let resp = agent::set_chaos(
            &self.client,
            &mid,
            SetChaosRequest {
                rules: vec![],
                replace_existing: false,
                netem: Some(NetemSpec {
                    delay_ms,
                    jitter_ms,
                    loss_ppm,
                }),
            },
        )
        .await?;

        let desc = format!("netem({node_name}: {})", resp.netem_applied);
        state.branch_mut(branch_name)?.active_chaos.push(desc);
        state
            .branch_mut(branch_name)?
            .active_chaos
            .retain(|v| v != &intent);
        self.store.save_branch(state.branch(branch_name)?)?;
        Ok(resp.netem_applied)
    }

    /// Force-stop a node inside `branch_name` (simulates crash / power cut).
    pub async fn chaos_kill(&self, branch_name: &str, node_name: &str) -> Result<()> {
        let _guards = self.store.begin(&[branch_name])?;
        let mut state = self.store.load()?;
        ensure!(
            !state.branch(branch_name)?.hibernated,
            "branch '{branch_name}' is hibernated; wake it first"
        );
        let node = state
            .branch(branch_name)?
            .nodes
            .get(node_name)
            .ok_or_else(|| anyhow!("no node '{node_name}' in branch '{branch_name}'"))?
            .clone();
        let mid: MachineId = node.machine_id.parse()?;
        verify_machine(
            &self.client,
            &mid,
            &state.branch(branch_name)?.owner,
            node_name,
        )
        .await?;
        let arr = self.client.machine(&mid).stop().force().wait().await?;
        unwrap_arrival(arr, node_name)?;

        let b = state.branch_mut(branch_name)?;
        if let Some(n) = b.nodes.get_mut(node_name) {
            n.killed = true;
        }
        b.active_chaos.push(format!("killed({node_name})"));
        self.store.save_branch(state.branch(branch_name)?)?;
        Ok(())
    }

    /// Clear all eBPF + netem chaos rules across every live node in `branch_name`.
    pub async fn chaos_heal(&self, branch_name: &str) -> Result<()> {
        let _guards = self.store.begin(&[branch_name])?;
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        ensure!(
            !branch.hibernated,
            "branch '{branch_name}' is hibernated; wake it first"
        );
        settle(
            branch
                .nodes
                .values()
                .filter(|n| !n.killed)
                .map(|node| async {
                    let mid: MachineId = node.machine_id.parse()?;
                    verify_machine(&self.client, &mid, &branch.owner, &node.name).await?;
                    anyhow::ensure!(
                        agent::clear_chaos(&self.client, &mid).await?.cleared,
                        "failed to clear chaos on {}",
                        node.name
                    );
                    Ok(())
                }),
        )
        .await?;
        state
            .branch_mut(branch_name)?
            .active_chaos
            .retain(|c| c.starts_with("killed("));
        self.store.save_branch(state.branch(branch_name)?)?;
        Ok(())
    }

    /// Query live status, eBPF stats, and optional probe command across one or more branches.
    pub async fn inspect_branches(
        &self,
        branch_names: Vec<String>,
        probe_cmd: Option<String>,
    ) -> Result<Vec<BranchLiveReport>> {
        let state = self.store.load()?;
        let names = if branch_names.is_empty() {
            state.branches.keys().cloned().collect()
        } else {
            branch_names
        };

        let mut branches = Vec::new();
        for name in names {
            branches.push(state.branch(&name)?.clone());
        }

        let reports = settle(branches.into_iter().map(|branch| {
            let client = self.client.clone();
            let probe = probe_cmd.clone();
            async move {
                let node_reports = settle(branch.nodes.values().cloned().map(|node| {
                    let client = client.clone();
                    let probe = probe.clone();
                    async move {
                        if branch.hibernated {
                            return Ok::<NodeLiveReport, anyhow::Error>(NodeLiveReport {
                                name: node.name,
                                machine_id: node.machine_id,
                                ip: node.ip,
                                host_octet: node.host_octet,
                                killed: node.killed,
                                hibernated: true,
                                status: None,
                                flow_stats: None,
                                probe_exit: None,
                                probe_stdout: None,
                                error: None,
                            });
                        }
                        if node.killed {
                            return Ok::<NodeLiveReport, anyhow::Error>(NodeLiveReport {
                                name: node.name,
                                machine_id: node.machine_id,
                                ip: node.ip,
                                host_octet: node.host_octet,
                                killed: true,
                                hibernated: false,
                                status: None,
                                flow_stats: None,
                                probe_exit: None,
                                probe_stdout: None,
                                error: Some("killed".to_string()),
                            });
                        }
                        let mid: MachineId = node.machine_id.parse()?;
                        let status = agent::get_status(&client, &mid).await;
                        let flow_stats = agent::get_flow_stats(&client, &mid).await;
                        let (probe_exit, probe_stdout, error) = if let Some(cmd_str) = probe {
                            match tokio::time::timeout(
                                Duration::from_secs(5),
                                agent::exec_capture(&client, &mid, agent::probe_args(&cmd_str)),
                            )
                            .await
                            .context("probe deadline exceeded")
                            .and_then(|v| v)
                            {
                                Ok((code, out, err)) => (
                                    Some(code),
                                    Some(out.trim().to_string()),
                                    if err.trim().is_empty() {
                                        None
                                    } else {
                                        Some(err.trim().to_string())
                                    },
                                ),
                                Err(e) => (None, None, Some(e.to_string())),
                            }
                        } else {
                            (None, None, None)
                        };
                        let mut errors = Vec::new();
                        if let Err(e) = &status {
                            errors.push(format!("status: {e:#}"));
                        }
                        if let Err(e) = &flow_stats {
                            errors.push(format!("flow stats: {e:#}"));
                        }
                        errors.extend(error);
                        let error = (!errors.is_empty()).then(|| errors.join(" | "));
                        Ok(NodeLiveReport {
                            name: node.name,
                            machine_id: node.machine_id,
                            ip: node.ip,
                            host_octet: node.host_octet,
                            killed: false,
                            hibernated: false,
                            status: status.ok(),
                            flow_stats: flow_stats.ok(),
                            probe_exit,
                            probe_stdout,
                            error,
                        })
                    }
                }))
                .await?;

                Ok::<BranchLiveReport, anyhow::Error>(BranchLiveReport {
                    branch,
                    nodes: node_reports,
                })
            }
        }))
        .await?;

        Ok(reports)
    }

    /// Read worker-wide allocation and memory counters from the Control API.
    pub async fn cow_memory_summary(&self) -> Result<Vec<CowMemorySummary>> {
        let nodes = self.client.nodes().await?;
        let mut out = Vec::new();
        for member in nodes.members {
            if let Member::Worker(w) = member {
                let total_mib =
                    w.memory_total.context("missing worker memory_total")?.get() / (1024 * 1024);
                let allocated_mib =
                    w.memory_given.context("missing worker memory_given")?.get() / (1024 * 1024);
                let physical_in_use_mib = w
                    .memory_in_use
                    .context("missing worker memory_in_use")?
                    .get()
                    / (1024 * 1024);
                let put_away_mib = w
                    .memory_put_away
                    .context("missing worker memory_put_away")?
                    .get()
                    / (1024 * 1024);
                out.push(CowMemorySummary {
                    worker_name: w.name.to_string(),
                    total_mib,
                    allocated_mib,
                    physical_in_use_mib,
                    put_away_mib,
                });
            }
        }
        Ok(out)
    }
}

pub(crate) fn unwrap_arrival(arrival: Arrival, label: &str) -> Result<virtax::Machine> {
    match arrival {
        Arrival::Arrived(m) => Ok(m),
        Arrival::CalledOff { why, .. } => bail!("{label}: operation called off: {why}"),
        Arrival::Overtaken(m) => bail!("{label}: overtaken (wanted={})", m.wanted),
    }
}
