use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use chrono::Utc;
use futures::future::try_join_all;
use multiverse_proto::multiverse::agent::v1::{
    ChaosRuleSpec, FlowStatsResponse, NetemSpec, SetChaosRequest, StatusResponse,
};
use virtax::{
    Arrival, Bytes, Client, DiskId, MachineId, Member, Net, NetworkId, PointId, RemoveDisks, Size,
    UsesService,
};

use crate::agent;
use crate::state::{
    BranchNode, ClusterBranch, ClusterSnapshot, ClusterState, SnapshotPoint, StateStore,
};
use crate::topology::TopologySpec;

#[derive(Debug, Clone)]
pub struct CowMemorySummary {
    pub worker_name: String,
    pub total_mib: u64,
    pub allocated_mib: u64,
    pub physical_in_use_mib: u64,
    pub put_away_mib: u64,
    pub sharing_ratio: f64,
}

#[derive(Debug, Clone)]
pub struct NodeLiveReport {
    pub name: String,
    pub machine_id: String,
    pub ip: String,
    pub host_octet: u8,
    pub killed: bool,
    pub status: Option<StatusResponse>,
    pub flow_stats: Option<FlowStatsResponse>,
    pub probe_exit: Option<i32>,
    pub probe_stdout: Option<String>,
    pub error: Option<String>,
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
}

impl MultiverseEngine {
    pub async fn connect(store: StateStore) -> Result<Self> {
        let client = Client::from_env()
            .await
            .context("connect to Virtax Control API (check VIRTAX_API and VIRTAX_API_KEY)")?;
        Ok(Self { client, store })
    }

    /// Boot the root Gen-0 cluster from a `TopologySpec`.
    pub async fn up(&self, topology: TopologySpec, root_branch: &str) -> Result<ClusterBranch> {
        topology.validate()?;

        let mut state = if self.store.exists() {
            let existing = self.store.load()?;
            if existing.branches.contains_key(root_branch) {
                bail!(
                    "branch '{root_branch}' already exists in {}. Run `multiverse destroy --all` first.",
                    self.store.path().display()
                );
            }
            existing
        } else {
            ClusterState::new(topology.clone())
        };

        let (subnet_prefix, subnet_cidr) = state.allocate_subnet()?;
        let net_name = format!("mv-{}-{}", state.name, root_branch);
        let network = self
            .client
            .networks()
            .create()
            .name(&net_name)
            .range(&subnet_cidr)
            .await
            .with_context(|| format!("create Virtax network {net_name} ({subnet_cidr})"))?;

        // Pull / resolve unique OCI base images in parallel
        let unique_images: Vec<String> = {
            let set: HashSet<String> = topology.nodes.iter().map(|n| n.image.clone()).collect();
            set.into_iter().collect()
        };

        let mut image_to_base_disk: BTreeMap<String, DiskId> = BTreeMap::new();
        let mut to_fetch = Vec::new();
        for img in unique_images {
            if let Some(existing_id) = state.base_disks.get(&img) {
                let parsed = DiskId::from(existing_id.as_str());
                if self.client.disk(&parsed).get().await.is_ok() {
                    image_to_base_disk.insert(img, parsed);
                    continue;
                }
            }
            to_fetch.push(img);
        }

        let fetched = try_join_all(to_fetch.into_iter().map(|img| {
            let client = self.client.clone();
            let cluster_name = state.name.clone();
            async move {
                let short = img
                    .rsplit('/')
                    .next()
                    .unwrap_or(&img)
                    .replace([':', '.'], "-");
                let disk = client
                    .disks()
                    .from_image(&img)
                    .name(format!("mv-{cluster_name}-base-{short}"))
                    .wait()
                    .await
                    .with_context(|| format!("import OCI image {img}"))?;
                Ok::<(String, DiskId), anyhow::Error>((img, disk.id))
            }
        }))
        .await?;

        for (img, did) in fetched {
            state.base_disks.insert(img.clone(), did.to_string());
            image_to_base_disk.insert(img, did);
        }

        // Copy per-node writable boot disks in parallel
        let node_disks: Vec<(usize, DiskId)> =
            try_join_all(topology.nodes.iter().enumerate().map(|(idx, node)| {
                let client = self.client.clone();
                let base_id = image_to_base_disk[&node.image].clone();
                let disk_name = format!("mv-{}-{}-{}", state.name, root_branch, node.name);
                async move {
                    let copy = client
                        .disk(&base_id)
                        .copy()
                        .name(disk_name)
                        .wait()
                        .await
                        .with_context(|| format!("copy boot disk for {}", node.name))?;
                    Ok::<(usize, DiskId), anyhow::Error>((idx, copy.id))
                }
            }))
            .await?;

        // Boot all N VMs concurrently with deterministic IPs and multiverse guest service
        let t0 = Instant::now();
        let created_nodes: Vec<BranchNode> = try_join_all(node_disks.into_iter().map(|(idx, disk_id)| {
            let client = self.client.clone();
            let topology = topology.clone();
            let node = topology.nodes[idx].clone();
            let net_id = network.id.clone();
            let subnet_prefix = subnet_prefix.clone();
            let branch_name = root_branch.to_string();
            let cluster_name = state.name.clone();

            async move {
                let ip = format!("{subnet_prefix}.{}", node.host_octet);
                let size = Size::new(
                    topology.node_cpus(&node),
                    Bytes::mib(topology.node_memory_mib(&node)),
                );

                let mut net_dev = Net::new("eth0", &net_id).address(&ip);
                let mut known_as = node.known_as.clone();
                if !known_as.contains(&node.name) {
                    known_as.push(node.name.clone());
                }
                for alias in &known_as {
                    net_dev = net_dev.found_as(alias);
                }

                let vm_name = format!("mv-{cluster_name}-{branch_name}-{}", node.name);
                let mut req = client
                    .machines()
                    .create_oci(&disk_id, size)
                    .name(&vm_name)
                    .net(net_dev)
                    .service(UsesService::new(&topology.defaults.guest_service));

                if !node.command.is_empty() {
                    let rendered: Vec<String> = node
                        .command
                        .iter()
                        .map(|c| topology.render_template(c, &node, &subnet_prefix))
                        .collect();
                    req = req.command(rendered);
                }
                if !node.args.is_empty() {
                    let rendered: Vec<String> = node
                        .args
                        .iter()
                        .map(|a| topology.render_template(a, &node, &subnet_prefix))
                        .collect();
                    req = req.args(rendered);
                }
                for (k, v) in &node.env {
                    let rendered = topology.render_template(v, &node, &subnet_prefix);
                    req = req.env(k, rendered);
                }
                req = req.env("MV_NODE_NAME", node.name.clone());
                req = req.env("MV_BRANCH", branch_name.clone());
                req = req.env("MV_SELF_IP", ip.clone());

                let arrival = req
                    .wait()
                    .await
                    .with_context(|| format!("create VM {vm_name}"))?;
                let machine = unwrap_arrival(arrival, &vm_name)?;

                // Wait briefly for multiverse-guestd to attach eBPF TC
                wait_for_agent_ready(&client, &machine.id, Duration::from_secs(10)).await?;

                Ok::<BranchNode, anyhow::Error>(BranchNode {
                    name: node.name,
                    machine_id: machine.id.to_string(),
                    host_octet: node.host_octet,
                    ip,
                    known_as,
                    killed: false,
                })
            }
        }))
        .await?;

        let mut nodes_map = BTreeMap::new();
        for n in created_nodes {
            nodes_map.insert(n.name.clone(), n);
        }

        let branch = ClusterBranch {
            name: root_branch.to_string(),
            parent_branch: None,
            parent_snapshot: None,
            generation: 0,
            network_id: network.id.to_string(),
            subnet_cidr,
            subnet_prefix,
            created_at: Utc::now(),
            fork_duration_ms: Some(t0.elapsed().as_millis() as u64),
            active_chaos: Vec::new(),
            nodes: nodes_map,
        };

        state.branches.insert(root_branch.to_string(), branch.clone());
        self.store.save(&state)?;
        Ok(branch)
    }

    /// Take a coordinated consistent global cut across all live VMs in `branch_name`.
    pub async fn snapshot(
        &self,
        branch_name: &str,
        snap_name: Option<String>,
    ) -> Result<ClusterSnapshot> {
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        let snap_name = snap_name.unwrap_or_else(|| {
            format!(
                "snap-{}-{}",
                branch_name,
                Utc::now().format("%H%M%S")
            )
        });
        if state.snapshots.contains_key(&snap_name) {
            bail!("snapshot '{snap_name}' already exists");
        }

        let live_nodes: Vec<BranchNode> = branch
            .nodes
            .values()
            .filter(|n| !n.killed)
            .cloned()
            .collect();
        if live_nodes.is_empty() {
            bail!("branch '{branch_name}' has no live nodes to snapshot");
        }

        let cut_start = Instant::now();

        // Phase 1: Parallel Quiesce (seeds FLOW_MAP/LISTEN_MAP, pins lo, sets eBPF quiesce barrier)
        let _ = try_join_all(live_nodes.iter().map(|n| {
            let client = self.client.clone();
            let mid: MachineId = n.machine_id.parse().expect("valid MachineId");
            async move {
                // Best-effort quiesce; even if a node agent is slow, before-capture + pause still protects us
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    agent::quiesce(&client, &mid, 4000),
                )
                .await;
                Ok::<(), anyhow::Error>(())
            }
        }))
        .await;

        // Phase 2: Simultaneous Pause across all N VMs
        try_join_all(live_nodes.iter().map(|n| {
            let client = self.client.clone();
            let mid: MachineId = n.machine_id.parse().expect("valid MachineId");
            let name = n.name.clone();
            async move {
                let arr = client
                    .machine(&mid)
                    .pause()
                    .wait()
                    .await
                    .with_context(|| format!("pause {name} ({mid})"))?;
                unwrap_arrival(arr, &name)?;
                Ok::<(), anyhow::Error>(())
            }
        }))
        .await?;

        // Phase 3: Simultaneous Capture of all N Virtax Points while paused at the exact same cut
        let captured: Vec<(BranchNode, PointId)> = try_join_all(live_nodes.iter().map(|n| {
            let client = self.client.clone();
            let mid: MachineId = n.machine_id.parse().expect("valid MachineId");
            let node = n.clone();
            let pname = format!("mv-{}-{}-{}", state.name, snap_name, n.name);
            async move {
                let point = client
                    .machine(&mid)
                    .capture()
                    .name(&pname)
                    .await
                    .with_context(|| format!("capture point for {}", node.name))?;
                Ok::<(BranchNode, PointId), anyhow::Error>((node, point.id))
            }
        }))
        .await?;

        // Phase 4: Simultaneous Resume of all N parent VMs
        try_join_all(live_nodes.iter().map(|n| {
            let client = self.client.clone();
            let mid: MachineId = n.machine_id.parse().expect("valid MachineId");
            let name = n.name.clone();
            async move {
                let arr = client
                    .machine(&mid)
                    .resume()
                    .wait()
                    .await
                    .with_context(|| format!("resume {name} ({mid})"))?;
                unwrap_arrival(arr, &name)?;
                Ok::<(), anyhow::Error>(())
            }
        }))
        .await?;

        // Phase 5: Parallel Unquiesce on parent VMs
        let _ = try_join_all(live_nodes.iter().map(|n| {
            let client = self.client.clone();
            let mid: MachineId = n.machine_id.parse().expect("valid MachineId");
            async move {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    agent::unquiesce(&client, &mid),
                )
                .await;
                Ok::<(), anyhow::Error>(())
            }
        }))
        .await;

        let cut_duration_ms = cut_start.elapsed().as_millis() as u64;

        // Phase 6: Wait for all Points to reach ready in pool (parent is already running!)
        try_join_all(captured.iter().map(|(n, pid)| {
            let client = self.client.clone();
            let pid = pid.clone();
            let name = n.name.clone();
            async move {
                client
                    .point(&pid)
                    .ready()
                    .await
                    .with_context(|| format!("wait for point {pid} ({name}) ready"))?;
                Ok::<(), anyhow::Error>(())
            }
        }))
        .await?;

        let mut points_map = BTreeMap::new();
        for (n, pid) in captured {
            points_map.insert(
                n.name.clone(),
                SnapshotPoint {
                    node_name: n.name,
                    point_id: pid.to_string(),
                    host_octet: n.host_octet,
                    known_as: n.known_as,
                },
            );
        }

        let snap = ClusterSnapshot {
            name: snap_name.clone(),
            source_branch: branch_name.to_string(),
            generation: branch.generation,
            created_at: Utc::now(),
            cut_duration_ms,
            points: points_map,
        };

        state.snapshots.insert(snap_name, snap.clone());
        self.store.save(&state)?;
        Ok(snap)
    }

    /// Fork `source_branch` (or an existing `from_snapshot`) into 1 or N parallel isolated branches!
    pub async fn fork(
        &self,
        source_branch: &str,
        target_names: Vec<String>,
        from_snapshot: Option<String>,
    ) -> Result<ForkReport> {
        if target_names.is_empty() {
            bail!("must specify at least one target branch name");
        }
        let total_start = Instant::now();

        let state_check = self.store.load()?;
        for name in &target_names {
            if state_check.branches.contains_key(name) {
                bail!("branch '{name}' already exists");
            }
        }

        let snap = match from_snapshot {
            Some(sname) => state_check.snapshot(&sname)?.clone(),
            None => {
                let auto_snap = format!(
                    "cut-{}-{}",
                    source_branch,
                    Utc::now().format("%H%M%S%3f")
                );
                self.snapshot(source_branch, Some(auto_snap)).await?
            }
        };

        let mut state = self.store.load()?;
        let mut branch_allocs = Vec::new();
        for bname in target_names {
            let (subnet_prefix, subnet_cidr) = state.allocate_subnet()?;
            branch_allocs.push((bname, subnet_prefix, subnet_cidr));
        }
        // Persist updated next_subnet_index immediately
        self.store.save(&state)?;

        let cluster_name = state.name.clone();
        let snap_clone = snap.clone();

        // Spawn ALL K branches in parallel!
        let spawned_branches: Vec<ClusterBranch> =
            try_join_all(branch_allocs.into_iter().map(|(bname, subnet_prefix, subnet_cidr)| {
                let client = self.client.clone();
                let cluster_name = cluster_name.clone();
                let snap = snap_clone.clone();
                async move {
                    spawn_branch_from_snapshot(
                        &client,
                        &cluster_name,
                        &bname,
                        &subnet_prefix,
                        &subnet_cidr,
                        &snap,
                    )
                    .await
                }
            }))
            .await?;

        let mut state = self.store.load()?;
        for b in &spawned_branches {
            state.branches.insert(b.name.clone(), b.clone());
        }
        self.store.save(&state)?;

        Ok(ForkReport {
            snapshot: snap,
            branches: spawned_branches,
            total_ms: total_start.elapsed().as_millis() as u64,
        })
    }

    /// Time-travel rewind `branch_name` back to `snapshot_name`!
    pub async fn rewind(&self, branch_name: &str, snapshot_name: &str) -> Result<ClusterBranch> {
        let state = self.store.load()?;
        let old_branch = state.branch(branch_name)?.clone();
        let snap = state.snapshot(snapshot_name)?.clone();

        // Stop and remove old machines in parallel
        try_join_all(old_branch.nodes.values().map(|n| {
            let client = self.client.clone();
            let mid: MachineId = n.machine_id.parse().expect("valid MachineId");
            async move {
                let _ = client.machine(&mid).stop().force().wait().await;
                let _ = client
                    .machine(&mid)
                    .remove()
                    .disks(RemoveDisks::All)
                    .await;
                Ok::<(), anyhow::Error>(())
            }
        }))
        .await?;

        // Remove old network cleanly
        let old_net = NetworkId::from(old_branch.network_id.as_str());
        let _ = self.client.network(&old_net).remove().await;

        // Allocate a fresh /24 subnet for the rewound branch (keeps network history clean & zero IP conflict)
        let mut state = self.store.load()?;
        let (subnet_prefix, subnet_cidr) = state.allocate_subnet()?;
        self.store.save(&state)?;

        let rewound = spawn_branch_from_snapshot(
            &self.client,
            &state.name,
            branch_name,
            &subnet_prefix,
            &subnet_cidr,
            &snap,
        )
        .await?;

        let mut state = self.store.load()?;
        state.branches.insert(branch_name.to_string(), rewound.clone());
        self.store.save(&state)?;
        Ok(rewound)
    }

    /// Inject a symmetric or asymmetric network partition between `node_a` and `node_b` in `branch_name`.
    pub async fn chaos_partition(
        &self,
        branch_name: &str,
        node_a: &str,
        node_b: &str,
        asymmetric: bool,
    ) -> Result<()> {
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        let na = branch
            .nodes
            .get(node_a)
            .ok_or_else(|| anyhow!("no node '{node_a}' in branch '{branch_name}'"))?;
        let nb = branch
            .nodes
            .get(node_b)
            .ok_or_else(|| anyhow!("no node '{node_b}' in branch '{branch_name}'"))?;

        let mid_a: MachineId = na.machine_id.parse()?;
        agent::set_chaos(
            &self.client,
            &mid_a,
            SetChaosRequest {
                rules: vec![ChaosRuleSpec {
                    peer_host: nb.host_octet as u32,
                    direction: if asymmetric { 1 } else { 3 }, // 1=egress only, 3=both
                    port: 0,
                    drop_ppm: 1_000_000,
                }],
                replace_existing: false,
                netem: None,
            },
        )
        .await?;

        if !asymmetric {
            let mid_b: MachineId = nb.machine_id.parse()?;
            agent::set_chaos(
                &self.client,
                &mid_b,
                SetChaosRequest {
                    rules: vec![ChaosRuleSpec {
                        peer_host: na.host_octet as u32,
                        direction: 3,
                        port: 0,
                        drop_ppm: 1_000_000,
                    }],
                    replace_existing: false,
                    netem: None,
                },
            )
            .await?;
        }

        let desc = if asymmetric {
            format!("partition({node_a} -> {node_b} asymmetric)")
        } else {
            format!("partition({node_a} <-> {node_b})")
        };
        state.branch_mut(branch_name)?.active_chaos.push(desc);
        self.store.save(&state)?;
        Ok(())
    }

    /// Isolate `node` from ALL other peers in `branch_name` (true split-brain!).
    pub async fn chaos_isolate(&self, branch_name: &str, node_name: &str) -> Result<()> {
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        let target = branch
            .nodes
            .get(node_name)
            .ok_or_else(|| anyhow!("no node '{node_name}' in branch '{branch_name}'"))?;

        let target_mid: MachineId = target.machine_id.parse()?;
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
            agent::set_chaos(
                &self.client,
                &pmid,
                SetChaosRequest {
                    rules: vec![ChaosRuleSpec {
                        peer_host: target.host_octet as u32,
                        direction: 3,
                        port: 0,
                        drop_ppm: 1_000_000,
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
        self.store.save(&state)?;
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
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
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
        let drop_ppm = ((percent.clamp(0.0, 100.0)) * 10_000.0).round() as u32;
        let mid: MachineId = node.machine_id.parse()?;

        agent::set_chaos(
            &self.client,
            &mid,
            SetChaosRequest {
                rules: vec![ChaosRuleSpec {
                    peer_host,
                    direction: 3,
                    port: port.unwrap_or(0) as u32,
                    drop_ppm,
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
        self.store.save(&state)?;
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
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        let node = branch
            .nodes
            .get(node_name)
            .ok_or_else(|| anyhow!("no node '{node_name}' in branch '{branch_name}'"))?;
        let mid: MachineId = node.machine_id.parse()?;
        let loss_ppm = ((loss_percent.clamp(0.0, 100.0)) * 10_000.0).round() as u32;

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
        self.store.save(&state)?;
        Ok(resp.netem_applied)
    }

    /// Force-stop a node inside `branch_name` (simulates crash / power cut).
    pub async fn chaos_kill(&self, branch_name: &str, node_name: &str) -> Result<()> {
        let mut state = self.store.load()?;
        let node = state
            .branch(branch_name)?
            .nodes
            .get(node_name)
            .ok_or_else(|| anyhow!("no node '{node_name}' in branch '{branch_name}'"))?
            .clone();
        let mid: MachineId = node.machine_id.parse()?;
        let arr = self.client.machine(&mid).stop().force().wait().await?;
        unwrap_arrival(arr, node_name)?;

        let b = state.branch_mut(branch_name)?;
        if let Some(n) = b.nodes.get_mut(node_name) {
            n.killed = true;
        }
        b.active_chaos.push(format!("killed({node_name})"));
        self.store.save(&state)?;
        Ok(())
    }

    /// Clear all eBPF + netem chaos rules across every live node in `branch_name`.
    pub async fn chaos_heal(&self, branch_name: &str) -> Result<()> {
        let mut state = self.store.load()?;
        let branch = state.branch(branch_name)?.clone();
        for node in branch.nodes.values() {
            if node.killed {
                continue;
            }
            let mid: MachineId = node.machine_id.parse()?;
            let _ = agent::clear_chaos(&self.client, &mid).await;
        }
        state.branch_mut(branch_name)?.active_chaos.retain(|c| c.starts_with("killed("));
        self.store.save(&state)?;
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

        let reports = try_join_all(branches.into_iter().map(|branch| {
            let client = self.client.clone();
            let probe = probe_cmd.clone();
            async move {
                let node_reports = try_join_all(branch.nodes.values().cloned().map(|node| {
                    let client = client.clone();
                    let probe = probe.clone();
                    async move {
                        if node.killed {
                            return Ok::<NodeLiveReport, anyhow::Error>(NodeLiveReport {
                                name: node.name,
                                machine_id: node.machine_id,
                                ip: node.ip,
                                host_octet: node.host_octet,
                                killed: true,
                                status: None,
                                flow_stats: None,
                                probe_exit: None,
                                probe_stdout: None,
                                error: Some("killed".to_string()),
                            });
                        }
                        let mid: MachineId = node.machine_id.parse()?;
                        let status = agent::get_status(&client, &mid).await.ok();
                        let flow_stats = agent::get_flow_stats(&client, &mid).await.ok();
                        let (probe_exit, probe_stdout, error) = if let Some(cmd_str) = probe {
                            match agent::exec_capture(
                                &client,
                                &mid,
                                vec!["sh".to_string(), "-c".to_string(), cmd_str],
                            )
                            .await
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
                        Ok(NodeLiveReport {
                            name: node.name,
                            machine_id: node.machine_id,
                            ip: node.ip,
                            host_octet: node.host_octet,
                            killed: false,
                            status,
                            flow_stats,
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

    /// Read real Virtax worker CoW memory sharing metrics from the Control API.
    pub async fn cow_memory_summary(&self) -> Result<Vec<CowMemorySummary>> {
        let nodes = self.client.nodes().await?;
        let mut out = Vec::new();
        for member in nodes.members {
            if let Member::Worker(w) = member {
                let total_mib = w.memory_total.map(|b| b.get() / (1024 * 1024)).unwrap_or(0);
                let allocated_mib = w.memory_given.map(|b| b.get() / (1024 * 1024)).unwrap_or(0);
                let physical_in_use_mib = w.memory_in_use.map(|b| b.get() / (1024 * 1024)).unwrap_or(0);
                let put_away_mib = w.memory_put_away.map(|b| b.get() / (1024 * 1024)).unwrap_or(0);
                let sharing_ratio = if physical_in_use_mib > 0 {
                    allocated_mib as f64 / physical_in_use_mib as f64
                } else {
                    1.0
                };
                out.push(CowMemorySummary {
                    worker_name: w.name.to_string(),
                    total_mib,
                    allocated_mib,
                    physical_in_use_mib,
                    put_away_mib,
                    sharing_ratio,
                });
            }
        }
        Ok(out)
    }

    /// Destroy one branch cleanly (stopping/removing its VMs, disks, and network).
    pub async fn destroy_branch(&self, branch_name: &str) -> Result<()> {
        let mut state = self.store.load()?;
        let branch = state
            .branches
            .remove(branch_name)
            .ok_or_else(|| anyhow!("no such branch '{branch_name}'"))?;

        try_join_all(branch.nodes.values().map(|n| {
            let client = self.client.clone();
            let mid: MachineId = n.machine_id.parse().expect("valid MachineId");
            async move {
                let _ = client.machine(&mid).stop().force().wait().await;
                let _ = client
                    .machine(&mid)
                    .remove()
                    .disks(RemoveDisks::All)
                    .await;
                Ok::<(), anyhow::Error>(())
            }
        }))
        .await?;

        let net_id = NetworkId::from(branch.network_id.as_str());
        let _ = self.client.network(&net_id).remove().await;

        self.store.save(&state)?;
        Ok(())
    }

    /// Destroy every branch, snapshot point, cached base disk, and network tracked in state.
    pub async fn destroy_all(&self, keep_base_disks: bool) -> Result<()> {
        if !self.store.exists() {
            return Ok(());
        }
        let state = self.store.load()?;

        // Stop & remove all machines across all branches in parallel
        let all_machines: Vec<MachineId> = state
            .branches
            .values()
            .flat_map(|b| b.nodes.values())
            .filter_map(|n| n.machine_id.parse().ok())
            .collect();

        let _ = try_join_all(all_machines.into_iter().map(|mid| {
            let client = self.client.clone();
            async move {
                let _ = client.machine(&mid).stop().force().wait().await;
                let _ = client
                    .machine(&mid)
                    .remove()
                    .disks(RemoveDisks::All)
                    .await;
                Ok::<(), anyhow::Error>(())
            }
        }))
        .await;

        // Remove all points
        let all_points: Vec<PointId> = state
            .snapshots
            .values()
            .flat_map(|s| s.points.values())
            .filter_map(|p| p.point_id.parse().ok())
            .collect();
        let _ = try_join_all(all_points.into_iter().map(|pid| {
            let client = self.client.clone();
            async move {
                let _ = client.point(&pid).remove().await;
                Ok::<(), anyhow::Error>(())
            }
        }))
        .await;

        // Remove all networks
        let all_nets: Vec<NetworkId> = state
            .branches
            .values()
            .filter_map(|b| b.network_id.parse().ok())
            .collect();
        let _ = try_join_all(all_nets.into_iter().map(|nid| {
            let client = self.client.clone();
            async move {
                let _ = client.network(&nid).remove().await;
                Ok::<(), anyhow::Error>(())
            }
        }))
        .await;

        if !keep_base_disks {
            for did_str in state.base_disks.values() {
                let did = DiskId::from(did_str.as_str());
                let _ = self.client.disk(&did).remove().await;
            }
        }

        self.store.delete()?;
        Ok(())
    }
}

async fn spawn_branch_from_snapshot(
    client: &Client,
    cluster_name: &str,
    branch_name: &str,
    subnet_prefix: &str,
    subnet_cidr: &str,
    snap: &ClusterSnapshot,
) -> Result<ClusterBranch> {
    let t0 = Instant::now();
    let net_name = format!("mv-{cluster_name}-{branch_name}");
    let network = client
        .networks()
        .create()
        .name(&net_name)
        .range(subnet_cidr)
        .await
        .with_context(|| format!("create branch network {net_name} ({subnet_cidr})"))?;

    let target_gen = snap.generation + 1;

    // Copy boot disks from Points AND start forked VMs in parallel!
    let nodes: Vec<BranchNode> = try_join_all(snap.points.values().cloned().map(|sp| {
        let client = client.clone();
        let net_id = network.id.clone();
        let subnet_prefix = subnet_prefix.to_string();
        let cluster_name = cluster_name.to_string();
        let branch_name = branch_name.to_string();
        async move {
            let pid: PointId = sp.point_id.parse()?;
            let boot_copy = client
                .point(&pid)
                .boot_disk()
                .await
                .with_context(|| format!("copy boot disk from point {pid} ({})", sp.node_name))?;

            let ip = format!("{subnet_prefix}.{}", sp.host_octet);
            let mut net_dev = Net::new("eth0", &net_id).address(&ip);
            for alias in &sp.known_as {
                net_dev = net_dev.found_as(alias);
            }

            let vm_name = format!("mv-{cluster_name}-{branch_name}-{}", sp.node_name);
            let arr = client
                .machines()
                .create_from_point(&pid, &boot_copy.id)
                .name(&vm_name)
                .net(net_dev)
                .wait()
                .await
                .with_context(|| format!("start forked VM {vm_name} from point {pid}"))?;
            let machine = unwrap_arrival(arr, &vm_name)?;

            // Confirm guest agent updated to the new branch IP & cleared quiesce
            wait_for_branch_ip(&client, &machine.id, &ip, Duration::from_secs(10)).await?;

            Ok::<BranchNode, anyhow::Error>(BranchNode {
                name: sp.node_name,
                machine_id: machine.id.to_string(),
                host_octet: sp.host_octet,
                ip,
                known_as: sp.known_as,
                killed: false,
            })
        }
    }))
    .await?;

    let mut nodes_map = BTreeMap::new();
    for n in nodes {
        nodes_map.insert(n.name.clone(), n);
    }

    Ok(ClusterBranch {
        name: branch_name.to_string(),
        parent_branch: Some(snap.source_branch.clone()),
        parent_snapshot: Some(snap.name.clone()),
        generation: target_gen,
        network_id: network.id.to_string(),
        subnet_cidr: subnet_cidr.to_string(),
        subnet_prefix: subnet_prefix.to_string(),
        created_at: Utc::now(),
        fork_duration_ms: Some(t0.elapsed().as_millis() as u64),
        active_chaos: Vec::new(),
        nodes: nodes_map,
    })
}

fn unwrap_arrival(arrival: Arrival, label: &str) -> Result<virtax::Machine> {
    match arrival {
        Arrival::Arrived(m) => Ok(m),
        Arrival::CalledOff { why, .. } => bail!("{label}: operation called off: {why}"),
        Arrival::Overtaken(m) => bail!("{label}: overtaken (wanted={})", m.wanted),
    }
}

async fn wait_for_agent_ready(
    client: &Client,
    machine_id: &MachineId,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(st) = agent::get_status(client, machine_id).await {
            if st.ebpf_attached && !st.current_ip.is_empty() {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for multiverse-guestd eBPF readiness on {machine_id}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_branch_ip(
    client: &Client,
    machine_id: &MachineId,
    expected_ip: &str,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(st) = agent::get_status(client, machine_id).await {
            if st.ebpf_attached && st.current_ip == expected_ip && !st.quiesced {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out waiting for {machine_id} multiverse-guestd to flip to {expected_ip}"
            );
        }
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
}
