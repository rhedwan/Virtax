//! Operation-labelled provisioning. Both exact labels and the generated name
//! must match for cleanup. Never infer ownership from a subnet or display name.
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use futures::future::join_all;
use tokio::time::{sleep, timeout};
use virtax::{
    Bytes, Client, DiskId, DiskState, MachineId, Net, NetworkId, Phase, PointId, PointState, Size,
    UsesService,
};

use crate::ClusterState;
use crate::engine::ForkReport;
use crate::session::Session;
use crate::state::{Pending, Work};
use crate::{
    BranchNode, ClusterBranch, ClusterSnapshot, MultiverseEngine, NodeSpec, TopologySpec, agent,
    protocol, storage,
};

pub(crate) const OWNER: &str = "multiverse-op";

pub(crate) async fn settle<T>(
    requests: impl IntoIterator<Item = impl Future<Output = Result<T>>>,
) -> Result<Vec<T>> {
    let mut errors = vec![];
    let mut success = vec![];
    for result in join_all(requests).await {
        match result {
            Ok(value) => success.push(value),
            Err(error) => errors.push(format!("{error:#}")),
        }
    }
    if !errors.is_empty() {
        bail!("{}", errors.join(" | "));
    }
    Ok(success)
}

fn session_probe(command: &[String]) -> bool {
    matches!(
        command.first().map(String::as_str),
        Some("/bin/mv-kv" | "/bin/mv-webapp")
    ) && command[1..] == ["probe", "--json"]
}

pub(crate) async fn check_node(
    client: &Client,
    n: &BranchNode,
    generation: u32,
    spec: &TopologySpec,
    application: bool,
    previous: Option<&Session>,
) -> Result<Option<Session>> {
    let mid: MachineId = n.machine_id.parse()?;
    let node_spec = spec
        .nodes
        .iter()
        .find(|s| s.name == n.name)
        .context("unknown node")?;
    let command = &node_spec.readiness_command;
    let deadline = spec.readiness_timeout(node_spec, generation);
    let start = Instant::now();
    let mut first: Option<Session> = None;
    loop {
        let result = async {
            let st = agent::get_status(client, &mid).await?;
            ensure!(
                st.translation_errors == 0
                    && st.parse_errors == 0
                    && st.ebpf_attached
                    && st.current_ip == n.ip
                    && !st.quiesced
                    && st.epoch.is_empty()
                    && st.fork_generation == generation
                    && st.ancestral_prefixes.len() == generation as usize
                    && st.prefix_capacity > 0
                    && st.loopback_ips.contains(&n.ip),
                "guest IP, eBPF, generation, pins or barrier mismatch at {}",
                n.ip
            );
            if application && !command.is_empty() {
                let (code, out, _) = timeout(
                    Duration::from_secs(4),
                    agent::exec_capture(client, &mid, command.clone()),
                )
                .await??;
                ensure!(code == 0, "readiness command exit {code}");
                if session_probe(command) {
                    let sample: Session = serde_json::from_str(&out)?;
                    sample.validate(&n.name, spec)?;
                    if let Some(saved) = previous {
                        sample.compare(saved, false)?;
                    }
                    if let Some(initial) = &first {
                        sample.compare(initial, true)?;
                    } else {
                        first = Some(sample);
                        bail!("waiting for fresh application traffic");
                    }
                    if command[0] == "/bin/mv-kv" {
                        let stats = agent::get_flow_stats(client, &mid).await?;
                        for peer in spec.nodes.iter().filter(|v| v.name != n.name) {
                            ensure!(
                                stats
                                    .peers
                                    .iter()
                                    .any(|row| row.peer_host == u32::from(peer.host_octet)
                                        && row.tx_pkts > 0
                                        && row.rx_pkts > 0),
                                "missing bidirectional eBPF statistics for {}",
                                peer.name
                            );
                        }
                    }
                    return Ok(Some(sample));
                }
                if command.iter().any(|a| a == "--json") {
                    let probe: serde_json::Value = serde_json::from_str(&out)?;
                    ensure!(
                        probe["ready"].as_bool() == Some(true)
                            && probe["node"].as_str() == Some(n.name.as_str()),
                        "probe identity or readiness mismatch"
                    );
                }
            }
            Ok::<_, anyhow::Error>(None)
        }
        .await;
        if result.is_ok() || start.elapsed() >= deadline {
            return result.with_context(|| format!("{} ({mid}) readiness", n.name));
        }
        sleep(Duration::from_millis(150)).await;
    }
}

pub(crate) fn verified_owner(id: &str) -> Result<()> {
    ensure!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "missing operation ownership, refusing legacy or ambiguous resource"
    );
    Ok(())
}

pub(crate) fn owned(id: &str, name: &str, labels: &BTreeMap<String, String>) -> bool {
    verified_owner(id).is_ok()
        && name.starts_with(&format!("mv-{id}-"))
        && labels.get(OWNER).is_some_and(|v| v == id)
}

async fn ready_disk(client: &Client, disk: &DiskId) -> Result<()> {
    let d = client.disk(disk).ready().await?;
    ensure!(
        d.state == DiskState::Ready && d.doubtful.is_none(),
        "disk {disk} unusable: {:?}",
        d.state
    );
    Ok(())
}

struct Build<'a> {
    store: &'a crate::StateStore,
    client: &'a Client,
    id: &'a str,
    name: &'a str,
    spec: &'a TopologySpec,
    prefix: &'a str,
    net: &'a NetworkId,
    bases: &'a BTreeMap<String, String>,
    snapshot: Option<&'a ClusterSnapshot>,
}

// Test installations can stage these two binaries without publishing images.
fn local_demo(image: &str) -> Option<&str> {
    image
        .strip_prefix("local:")
        .filter(|v| matches!(*v, "mv-kv" | "mv-webapp" | "mv-mesh" | "mv-netbench"))
}

impl Build<'_> {
    async fn node(&self, n: &NodeSpec) -> Result<BranchNode> {
        let client = self.client;
        let vm_name = format!("mv-{}-{}", self.id, n.name);
        let (source, point) = if let Some(snap) = self.snapshot {
            let sp = snap.points.get(&n.name).context("missing Point")?;
            let pid = PointId::from(sp.point_id.as_str());
            let p = client.point(&pid).get().await?;
            ensure!(
                p.state == PointState::Ready
                    && p.doubtful.is_none()
                    && owned(&snap.epoch, &p.name, &p.labels),
                "unusable or foreign Point {pid}"
            );
            (
                p.disk("boot").context("missing boot image")?.clone(),
                Some(pid),
            )
        } else {
            (
                DiskId::from(
                    self.bases
                        .get(&n.image)
                        .context("base disk missing")?
                        .as_str(),
                ),
                None,
            )
        };
        let disk = client
            .disk(&source)
            .copy()
            .name(format!("{vm_name}-boot"))
            .label(OWNER, self.id)
            .await
            .context("copy boot disk")?;
        self.store.record_id(self.id, &disk.id)?;
        #[cfg(feature = "fault-injection")]
        crate::faults::at("disk", &n.name, "after").await?;
        ready_disk(client, &disk.id).await?;
        let ip = format!("{}.{}", self.prefix, n.host_octet);
        let mut aliases = n.known_as.clone();
        if !aliases.contains(&n.name) {
            aliases.push(n.name.clone());
        }
        let mut net = Net::new("eth0", self.net).address(&ip);
        for alias in &aliases {
            net = net.found_as(alias);
        }
        let vm = if let Some(pid) = point {
            client
                .machines()
                .create_from_point(&pid, &disk.id)
                .name(&vm_name)
                .label(OWNER, self.id)
                .net(net)
                .await?
        } else {
            let size = Size::new(
                self.spec.node_cpus(n),
                Bytes::mib(self.spec.node_memory_mib(n)),
            );
            let mut req = client
                .machines()
                .create_oci(&disk.id, size)
                .name(&vm_name)
                .label(OWNER, self.id)
                .net(net)
                .service(UsesService::new(&self.spec.defaults.guest_service));
            let render = |s: &String| self.spec.render_template(s, n, self.prefix);
            if !n.command.is_empty() {
                if let Some(program) = local_demo(&n.image) {
                    ensure!(
                        n.command[0] == format!("/bin/{program}"),
                        "unexpected local demo entrypoint"
                    );
                    req = req.command(
                        vec![
                            "/bin/sh".into(),
                            "-ec".into(),
                            format!(
                                "until [ -x /bin/{program} ]; do sleep 0.05; done; exec \"$@\""
                            ),
                            "stage".into(),
                        ]
                        .into_iter()
                        .chain(n.command.iter().map(render))
                        .collect::<Vec<_>>(),
                    );
                } else if self.spec.defaults.wait_for_network {
                    // Virtax starts the OCI command alongside guest services.
                    // Use the service's static binary even in shell-less images.
                    req = req.command(vec![
                        "/virtax/services/multiverse/bin/multiverse-guestd".to_owned(),
                        "--wait-for-network".to_owned(),
                        self.id.to_owned(),
                    ]);
                } else {
                    req = req.command(n.command.iter().map(render).collect::<Vec<_>>());
                }
            }
            if self.spec.defaults.wait_for_network {
                // Legacy guestd interprets its final argument as a socket path.
                // An existing executable makes it refuse startup without
                // replacing the service socket on a worker with a stale image.
                let (program, args) = n.command.split_first().context("missing entrypoint")?;
                req = req.args(
                    args.iter()
                        .chain(&n.args)
                        .chain(std::iter::once(program))
                        .map(render)
                        .collect::<Vec<_>>(),
                );
            } else if !n.args.is_empty() {
                req = req.args(n.args.iter().map(render).collect::<Vec<_>>());
            }
            for (key, value) in &n.env {
                req = req.env(key, render(value));
            }
            req.env("MV_NODE_NAME", n.name.clone())
                .env("MV_BRANCH", self.name.to_string())
                .env("MV_SELF_IP", ip.clone())
                .await?
        };
        self.store.record_id(self.id, &vm.id)?;
        ensure!(
            owned(self.id, &vm.name, &vm.labels),
            "unexpected machine owner"
        );
        #[cfg(feature = "fault-injection")]
        crate::faults::at("machine", &n.name, "after").await?;
        client
            .machine(&vm.id)
            .until(Phase::Running)
            .await
            .context("start VM")?;
        if self.snapshot.is_none()
            && let Some(program) = local_demo(&n.image)
        {
            let root = std::env::var("MULTIVERSE_LOCAL_BIN_DIR")
                .context("local demo requires MULTIVERSE_LOCAL_BIN_DIR")?;
            let bytes = tokio::fs::read(std::path::Path::new(&root).join(program)).await?;
            let chunks = bytes.chunks(64 * 1024).map(Vec::from).collect::<Vec<_>>();
            client
                .machine(&vm.id)
                .fs()
                .write(
                    format!("/bin/{program}"),
                    tokio_stream::iter(chunks),
                    Some(0o755),
                    Some(Bytes::new(bytes.len() as u64)),
                )
                .await
                .context("stage static demo in disposable root VM")?;
        }
        #[cfg(feature = "fault-injection")]
        crate::faults::at("restore", &n.name, "after").await?;
        Ok(BranchNode {
            name: n.name.clone(),
            machine_id: vm.id.to_string(),
            boot_disk_id: disk.id.to_string(),
            host_octet: n.host_octet,
            ip,
            known_as: aliases,
            killed: false,
        })
    }
}

impl MultiverseEngine {
    pub async fn up(&self, spec: TopologySpec, branch: &str) -> Result<ClusterBranch> {
        spec.validate()?;
        let _guards = self.store.lock(true, &[branch])?;
        if self.store.exists()? {
            let s = self.store.load()?;
            ensure!(
                s.pending.is_empty() && s.snapshots.is_empty() && s.branches.is_empty(),
                "state already in use, use a fresh --state or recover"
            );
            ensure!(
                s.name == spec.name,
                "cannot reuse a different cluster's disk cache"
            );
            self.store.update(|s| {
                s.topology = spec;
                Ok(())
            })?;
        } else {
            let mut s = ClusterState::new(spec);
            if let Ok(raw) = std::env::var("MULTIVERSE_SUBNET_START") {
                let idx = raw.parse::<u16>()?;
                ensure!((1..16000).contains(&idx), "invalid MULTIVERSE_SUBNET_START");
                s.next_subnet_index = idx;
            }
            self.store.save(&s)?;
        }
        self.provision(branch, None, false).await
    }

    pub async fn fork(
        &self,
        source: &str,
        targets: Vec<String>,
        from: Option<String>,
    ) -> Result<ForkReport> {
        ensure!(
            !targets.is_empty() && targets.iter().collect::<BTreeSet<_>>().len() == targets.len(),
            "empty or duplicate targets"
        );
        let started = Instant::now();
        let mut names: Vec<_> = targets.iter().map(String::as_str).collect();
        names.push(source);
        let _guards = self.store.begin(&names)?;
        let state = self.store.load()?;
        for name in &targets {
            ensure!(!state.branches.contains_key(name), "branch {name} exists");
        }
        let snap = match from {
            Some(name) => {
                let snap = state.snapshot(&name)?;
                ensure!(
                    snap.source_branch == source,
                    "checkpoint {name} is from {} instead of {source}",
                    snap.source_branch
                );
                snap.clone()
            }
            None => self.checkpoint(source, None).await?,
        };
        let branches = settle(
            targets
                .iter()
                .map(|name| self.provision(name, Some(&snap), false)),
        )
        .await?;
        Ok(ForkReport {
            snapshot: snap,
            branches,
            total_ms: started.elapsed().as_millis() as u64,
        })
    }

    pub async fn rewind(&self, branch: &str, name: &str) -> Result<ClusterBranch> {
        let _guards = self.store.begin(&[branch])?;
        let state = self.store.load()?;
        verified_owner(&state.branch(branch)?.owner)?;
        self.provision(branch, Some(state.snapshot(name)?), true)
            .await
    }

    async fn provision(
        &self,
        branch: &str,
        snapshot: Option<&ClusterSnapshot>,
        replace: bool,
    ) -> Result<ClusterBranch> {
        let start = Instant::now();
        let id = storage::operation_id()?;
        let state = self.store.load()?;
        if let Some(s) = snapshot {
            verified_owner(&s.epoch)?;
            for node in &state.topology.nodes {
                if session_probe(&node.readiness_command) {
                    s.sessions
                        .get(&node.name)
                        .with_context(|| format!("missing saved session for {}", node.name))?
                        .validate(&node.name, &state.topology)?;
                }
            }
            protocol::capacity(s.generation as usize, s.prefix_capacity)
                .map_err(anyhow::Error::msg)?;
            if let Some(proof) = &s.cut {
                ensure!(
                    proof.consistent || self.allow_inconsistent,
                    "snapshot {} is not one consistent instant ({}); pass --allow-inconsistent-cut to fork it anyway",
                    s.name,
                    proof.summary()
                );
            }
            ensure!(
                s.points.len() == state.topology.nodes.len()
                    && state.topology.nodes.iter().all(|n| s
                        .points
                        .get(&n.name)
                        .is_some_and(|p| p.host_octet == n.host_octet && p.node_name == n.name)),
                "snapshot topology mismatch"
            );
        }
        let occupied = timeout(Duration::from_secs(8), async {
            self.client.networks().list().await
        })
        .await??
        .into_iter()
        .filter_map(|n| n.range)
        .collect::<BTreeSet<_>>();
        let (prefix, cidr) = self.store.update(|s| {
            ensure!(
                s.branches.contains_key(branch) == replace,
                "branch reservation changed"
            );
            let pair = loop {
                let pair = s.allocate_subnet()?;
                if !occupied.contains(&pair.1) {
                    break pair;
                }
            };
            let mut op = Pending::new(
                branch,
                Work::Provision {
                    subnet: pair.1.clone(),
                },
            );
            op.uncertain = true;
            s.pending.insert(id.clone(), op);
            Ok(pair)
        })?;
        let result =
            timeout(state.topology.provision_budget(), async {
                let mut bases = state.base_disks.clone();
                if snapshot.is_none() {
                    self.store.journal(&id, |p| p.phase = "images".into())?;
                    let images = state
                        .topology
                        .nodes
                        .iter()
                        .map(|n| &n.image)
                        .collect::<BTreeSet<_>>();
                    let imported = settle(images.into_iter().enumerate().map(|(i, image)| {
                        let cached = bases.get(image);
                        let owner = &id;
                        async move {
                            if let Some(cached) = cached {
                                ready_disk(&self.client, &DiskId::from(cached.as_str())).await?;
                                return Ok((image.clone(), cached.clone()));
                            }
                            let base = if local_demo(image).is_some() {
                                "docker.io/library/busybox:1.37"
                            } else {
                                image.as_str()
                            };
                            let d = self
                                .client
                                .disks()
                                .from_image(base)
                                .name(format!("mv-{owner}-base-{i}"))
                                .label(OWNER, owner)
                                .label("multiverse-role", "base")
                                .await
                                .with_context(|| format!("import {image}"))?;
                            self.store.record_id(owner, &d.id)?;
                            ready_disk(&self.client, &d.id).await?;
                            Ok((image.clone(), d.id.to_string()))
                        }
                    }))
                    .await?;
                    bases.extend(imported);
                }
                self.store.journal(&id, |p| p.phase = "network".into())?;
                let net = self
                    .client
                    .networks()
                    .create()
                    .name(format!("mv-{id}-network"))
                    .label(OWNER, &id)
                    .range(&cidr)
                    .await
                    .context("create network")?;
                self.store.record_id(&id, &net.id)?;
                ensure!(
                    owned(&id, &net.name, &net.labels) && net.range.as_deref() == Some(&cidr),
                    "network identity or range mismatch"
                );
                #[cfg(feature = "fault-injection")]
                crate::faults::at("network", branch, "after").await?;
                self.store.journal(&id, |p| p.phase = "machines".into())?;
                let build = Build {
                    store: &self.store,
                    client: &self.client,
                    id: &id,
                    name: branch,
                    spec: &state.topology,
                    prefix: &prefix,
                    net: &net.id,
                    bases: &bases,
                    snapshot,
                };
                let nodes = settle(state.topology.nodes.iter().map(|n| async {
                    build
                        .node(n)
                        .await
                        .with_context(|| format!("provision node {}", n.name))
                }))
                .await?;
                let generation = snapshot.map_or(0, |s| s.generation + 1);
                self.store.journal(&id, |p| {
                    p.uncertain = false;
                    p.phase = "network-readiness".into();
                })?;
                settle(nodes.iter().map(|n| {
                    check_node(&self.client, n, generation, &state.topology, false, None)
                }))
                .await?;
                // Each guest read its ledger before its gate first opened. It
                // must be the ledger the cut was checked with.
                let restored_cut = match snapshot.and_then(|s| s.cut.as_ref()) {
                    Some(proof) => {
                        settle(nodes.iter().map(|n| async {
                            let id: MachineId = n.machine_id.parse()?;
                            let l = agent::get_ledger(&self.client, &id, false).await?;
                            let want = proof
                                .digests
                                .get(&n.name)
                                .with_context(|| format!("no cut digest for {}", n.name))?;
                            ensure!(
                                l.restored_generation == generation && &l.restored_digest == want,
                                "{} restored ledger {} (generation {}), the cut was checked with {} (generation {generation})",
                                n.name,
                                l.restored_digest,
                                l.restored_generation,
                                want
                            );
                            Ok(())
                        }))
                        .await?;
                        Some(true)
                    }
                    None => None,
                };
                #[cfg(feature = "fault-injection")]
                crate::faults::at("ebpf", branch, "after").await?;
                let network_ready_ms = Some(start.elapsed().as_millis() as u64);
                self.store
                    .journal(&id, |p| p.phase = "application-readiness".into())?;
                if snapshot.is_none() && state.topology.defaults.wait_for_network {
                    // All nodes have passed check_node(false), including both
                    // live TCX attachments. A fork resumes the existing process.
                    settle(nodes.iter().map(|n| async {
                        let machine: MachineId = n.machine_id.parse()?;
                        self.client.machine(&machine).fs().write(
                            format!("/run/multiverse-ready-{id}"),
                            tokio_stream::once(vec![1u8]),
                            Some(0o644),
                            Some(Bytes::new(1)),
                        ).await.with_context(|| format!("release {} at startup", n.name))?;
                        Ok(())
                    })).await?;
                }
                settle(nodes.iter().map(|n| {
                    check_node(
                        &self.client,
                        n,
                        generation,
                        &state.topology,
                        true,
                        snapshot.and_then(|s| s.sessions.get(&n.name)),
                    )
                }))
                .await?;
                #[cfg(feature = "fault-injection")]
                crate::faults::at("readiness", branch, "after").await?;
                let b = ClusterBranch {
                    name: branch.into(),
                    owner: id.clone(),
                    parent_branch: if replace {
                        state.branch(branch)?.parent_branch.clone()
                    } else {
                        snapshot.map(|s| s.source_branch.clone())
                    },
                    parent_snapshot: snapshot.map(|s| s.name.clone()),
                    generation,
                    network_id: net.id.to_string(),
                    subnet_cidr: cidr,
                    subnet_prefix: prefix,
                    created_at: Utc::now(),
                    network_ready_ms,
                    fork_duration_ms: Some(start.elapsed().as_millis() as u64),
                    active_chaos: snapshot.map(|s| s.active_chaos.clone()).unwrap_or_default(),
                    hibernated: false,
                    hibernated_epoch: None,
                    hibernated_at: None,
                    last_active_at: Some(Utc::now()),
                    capture_depth: snapshot.map_or(0, |s| s.capture_depth),
                    restored_cut,
                    nodes: nodes.into_iter().map(|n| (n.name.clone(), n)).collect(),
                };
                #[cfg(feature = "fault-injection")]
                crate::faults::at("publish", branch, "after").await?;
                let old = self.store.update(|s| {
                    ensure!(s.pending.remove(&id).is_some(), "lost branch reservation");
                    for (img, disk) in bases {
                        if !s.base_disks.contains_key(&img) {
                            s.base_owners.insert(disk.clone(), id.clone());
                            s.base_disks.insert(img, disk);
                        }
                    }
                    let old = s.branches.insert(branch.into(), b.clone());
                    if let Some(old) = &old {
                        ensure!(replace && old.owner != id, "refusing branch collision");
                        s.pending
                            .insert(old.owner.clone(), Pending::retire_branch(old));
                    }
                    Ok(old)
                })?;
                Ok::<_, anyhow::Error>((b, old))
            })
            .await
            .context("provision timed out, reconciliation required")
            .and_then(|v| v);
        let (b, old) = self
            .finish(&id, result)
            .await
            .with_context(|| format!("cluster {} branch {branch} operation {id}", state.name))?;
        if let Some(old) = old {
            self.reconcile(&old.owner, true)
                .await
                .context("replacement committed, previous branch retirement pending")?;
        }
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn failed_sibling_does_not_cancel_pending_remote_work() {
        let finished = std::sync::atomic::AtomicUsize::new(0);
        let finished = &finished;
        let results = settle((0..3).map(|i| async move {
            if i == 0 {
                bail!("first");
            }
            tokio::task::yield_now().await;
            finished.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if i == 2 {
                bail!("last");
            }
            Ok(())
        }))
        .await
        .unwrap_err();
        assert_eq!(finished.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(results.to_string(), "first | last");
    }
    #[test]
    fn ownership_requires_name_label_and_epoch() {
        let id = "0123456789abcdef0123456789abcdef";
        let name = format!("mv-{id}-boot");
        let labels = BTreeMap::from([(OWNER.into(), id.into())]);
        assert!(owned(id, &name, &labels));
        assert!(!owned(id, "unrelated", &labels));
        assert!(!owned(id, &name, &BTreeMap::new()));
        assert!(!owned(
            "",
            "mv--boot",
            &BTreeMap::from([(OWNER.into(), String::new())])
        ));
    }
}
