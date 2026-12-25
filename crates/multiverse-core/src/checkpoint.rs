//! All mutating fan-outs settle before the next phase or compensating action.
use crate::cut::{self, NodeLedger};
use crate::engine::unwrap_arrival;
use crate::protocol::{self, CaptureMode, Coordinator, Step};
use crate::resources::{OWNER, check_node, settle};
use crate::session::Session;
use crate::state::{Pending, SnapshotPoint, Work};
use crate::{
    BranchNode, ClusterBranch, ClusterSnapshot, MultiverseEngine, TopologySpec, agent, storage,
};
use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use futures::future::join_all;
use multiverse_proto::multiverse::agent::v1::LedgerResponse;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use tokio::time::timeout;
use virtax::{Client, MachineId, Phase, PointId, PointState};

struct Cut<'a> {
    store: &'a crate::StateStore,
    sessions: BTreeMap<String, Session>,
    branch: &'a ClusterBranch,
    spec: &'a TopologySpec,
    epoch: &'a str,
    points: BTreeMap<String, SnapshotPoint>,
    seeds: BTreeMap<String, (u32, u32)>,
    capacity: u32,
    fs_sync_max_ms: u64,
    /// The members this pass of the plan covers: all of them, or one at a
    /// time for the apart control.
    members: Vec<BranchNode>,
    /// Each member's ledger, read behind its closed gate before its capture.
    ledgers: BTreeMap<String, LedgerResponse>,
    /// Members whose ledger was unchanged when read again after the capture.
    sealed: BTreeSet<String>,
    /// Members whose guest service predates the ledger. Their cut is not
    /// checked, and the snapshot carries no proof.
    unchecked: BTreeSet<String>,
    timing: BTreeMap<String, u64>,
    started: Instant,
}

enum Evidence {
    Done,
    Maps(u32, u32, u32),
    Capacity(u32, Option<Session>),
    Point(String),
    Ledger(Box<LedgerResponse>),
    NoLedger,
    Sealed,
}

/// Virtax refuses guest calls while it holds a machine paused for a capture.
fn held_by_capture(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        matches!(
            e.downcast_ref::<virtax::Error>(),
            Some(virtax::Error::Conflict(virtax::Conflict::WrongPhase {
                phase: Phase::Paused,
                ..
            }))
        )
    })
}

async fn phase(client: &Client, id: &MachineId, expected: Phase) -> Result<()> {
    let vm = client.machine(id).get().await?;
    ensure!(
        vm.phase == expected
            && vm.wanted == expected
            && vm.moving.is_none()
            && vm.arriving.is_none(),
        "expected stable {expected}, observed {} wanted {}",
        vm.phase,
        vm.wanted
    );
    Ok(())
}

pub(crate) async fn verify_machine(
    client: &Client,
    id: &MachineId,
    owner: &str,
    node: &str,
) -> Result<()> {
    let vm = client.machine(id).get().await?;
    ensure!(
        crate::resources::owned(owner, &vm.name, &vm.labels)
            && vm.name == format!("mv-{owner}-{node}"),
        "VM {id} does not match branch ownership"
    );
    Ok(())
}

async fn resume(client: &Client, id: &MachineId, name: &str) -> Result<()> {
    // Pause and resume change wanted first. Virtax rejects a conflicting
    // request while the previous target is unsettled. The caller bounds this loop.
    loop {
        let vm = client.machine(id).get().await?;
        ensure!(
            matches!(vm.wanted, Phase::Paused | Phase::Running)
                && matches!(vm.phase, Phase::Paused | Phase::Running)
                && vm.moving.is_none()
                && vm.arriving.is_none(),
            "conflicting lifecycle request on {name}"
        );
        if vm.phase == vm.wanted {
            if vm.phase == Phase::Paused {
                unwrap_arrival(client.machine(id).resume().wait().await?, name)?;
            }
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    phase(client, id, Phase::Running).await
}

impl Cut<'_> {
    async fn ready_point(
        &self,
        client: &Client,
        id: &MachineId,
        n: &BranchNode,
        expected: Phase,
    ) -> Result<()> {
        let pid = PointId::from(
            self.points
                .get(&n.name)
                .context("missing captured Point")?
                .point_id
                .as_str(),
        );
        let point = client.point(&pid).ready().await?;
        ensure!(
            point.id == pid
                && point.of == *id
                && point.state == PointState::Ready
                && point.doubtful.is_none()
                && point.disk("boot").is_some(),
            "Point {pid} not usable: {:?}",
            point.state
        );
        phase(client, id, expected).await
    }

    async fn participant(&self, client: &Client, step: Step, n: &BranchNode) -> Result<Evidence> {
        #[cfg(feature = "fault-injection")]
        crate::faults::at(step.name(), &n.name, "before").await?;
        let at = Instant::now();
        let evidence = self.rpc(client, step, n).await;
        if std::env::var_os("MULTIVERSE_TRACE").is_some() {
            eprintln!(
                "[trace] {:>8} ms {:<12} {:<10} {} ms{}",
                self.started.elapsed().as_millis(),
                step.name(),
                n.name,
                at.elapsed().as_millis(),
                if evidence.is_err() { " error" } else { "" }
            );
        }
        let evidence = evidence?;
        #[cfg(feature = "fault-injection")]
        crate::faults::at(step.name(), &n.name, "after").await?;
        Ok(evidence)
    }
    async fn rpc(&self, client: &Client, step: Step, n: &BranchNode) -> Result<Evidence> {
        let id: MachineId = n.machine_id.parse()?;
        let epoch = self.epoch;
        match step {
            Step::Preflight => {
                verify_machine(client, &id, &self.branch.owner, &n.name).await?;
                phase(client, &id, Phase::Running).await?;
                let st = agent::get_status(client, &id).await?;
                ensure!(
                    st.ebpf_attached
                        && st.translation_errors == 0
                        && st.parse_errors == 0
                        && !st.quiesced
                        && st.epoch.is_empty()
                        && st.current_ip == n.ip
                        && st.fork_generation == self.branch.generation
                        && st.ancestral_prefixes.len() == self.branch.generation as usize,
                    "guest identity, generation, or barrier mismatch"
                );
                protocol::capacity(st.ancestral_prefixes.len(), st.prefix_capacity)
                    .map_err(anyhow::Error::msg)?;
                let sample =
                    check_node(client, n, self.branch.generation, self.spec, true, None).await?;
                return Ok(Evidence::Capacity(st.prefix_capacity, sample));
            }
            Step::Quiesce => {
                let ack = agent::quiesce(client, &id, protocol::LEASE_MS, epoch).await?;
                ensure!(
                    protocol::valid_ack(epoch, &ack.epoch, ack.quiesced, ack.lease_remaining_ms),
                    "invalid or expiring lease"
                );
                return Ok(Evidence::Maps(
                    ack.seeded_flows,
                    ack.seeded_listeners,
                    ack.fs_sync_ms,
                ));
            }
            Step::Verify => {
                let st = agent::get_status(client, &id).await?;
                ensure!(
                    protocol::valid_ack(epoch, &st.epoch, st.quiesced, st.lease_remaining_ms)
                        && st.current_ip == n.ip
                        && st.ebpf_attached
                        && st.translation_errors == 0
                        && st.parse_errors == 0
                        && st.loopback_ips.contains(&n.ip)
                        && self.seeds.get(&n.name)
                            == Some(&(st.tracked_flows, st.tracked_listeners))
                        && st.flow_capacity > 0
                        && st.listener_capacity > 0
                        && st.tracked_flows <= st.flow_capacity
                        && st.tracked_listeners <= st.listener_capacity,
                    "guest epoch, lease, address or seeded map count mismatch"
                );
                // The gate is closed, so this is the ledger the Point will hold.
                return match agent::get_ledger(client, &id, true).await {
                    Ok(ledger) => Ok(Evidence::Ledger(Box::new(ledger))),
                    Err(err) if agent::lacks_rpc(&err) => Ok(Evidence::NoLedger),
                    Err(err) => Err(err),
                };
            }
            Step::Pause => {
                unwrap_arrival(client.machine(&id).pause().wait().await?, &n.name)?;
            }
            Step::Paused => phase(client, &id, Phase::Paused).await?,
            Step::Capture | Step::LiveCapture => {
                let point = client
                    .machine(&id)
                    .capture()
                    .name(format!("mv-{epoch}-{}", n.name))
                    .label(OWNER, epoch)
                    .await?;
                self.store.record_id(epoch, &point.id)?;
                ensure!(
                    point.of == id && point.labels.get(OWNER).is_some_and(|o| o == epoch),
                    "unexpected Point owner"
                );
                return Ok(Evidence::Point(point.id.to_string()));
            }
            Step::Ready => self.ready_point(client, &id, n, Phase::Paused).await?,
            Step::Taken => {
                let before = self.ledgers.get(&n.name);
                if !before.is_some_and(|b| b.resumes_seen) {
                    // Without the kernel log only the pool can tell, and the
                    // machine must be running again before its gate opens.
                    let pid = PointId::from(
                        self.points
                            .get(&n.name)
                            .context("missing captured Point")?
                            .point_id
                            .as_str(),
                    );
                    let point = client.point(&pid).ready().await?;
                    ensure!(
                        point.state == PointState::Ready && point.doubtful.is_none(),
                        "Point {pid} not usable: {:?}",
                        point.state
                    );
                    client.machine(&id).until(Phase::Running).await?;
                    return Ok(Evidence::Done);
                }
                // The guest logs a resume right after the freeze. Its counter
                // moving past the reading behind the gate is the guest's own
                // word that the Point was taken. Virtax refuses guest calls
                // while it holds the machine for the capture.
                let before = before.context("missing ledger")?;
                loop {
                    match agent::get_ledger(client, &id, false).await {
                        Ok(now) if now.resumes > before.resumes => break,
                        Ok(_) => {}
                        Err(err) if held_by_capture(&err) => {}
                        Err(err) => return Err(err),
                    }
                    // Every poll is a call through the control plane, which
                    // is also doing the captures.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            Step::Settle => self.ready_point(client, &id, n, Phase::Running).await?,
            Step::Resume => resume(client, &id, &n.name).await?,
            Step::Release => {
                let ack = agent::unquiesce(client, &id, epoch).await?;
                ensure!(
                    ack.epoch == epoch && !ack.quiesced && !ack.expired,
                    "release was stale or lease expired"
                );
                // The guest read its ledger once more just before it opened
                // the gate. Unchanged since Verify: nothing crossed the gate
                // while the Point was taken.
                if self.unchecked.contains(&n.name) {
                    return Ok(Evidence::Done);
                }
                let before = self.ledgers.get(&n.name).context("missing ledger")?;
                ensure!(
                    ack.ledger_digest == before.digest,
                    "ledger changed behind the closed gate ({} -> {})",
                    before.digest,
                    ack.ledger_digest
                );
                return Ok(Evidence::Sealed);
            }
            Step::Health => {
                check_node(
                    client,
                    n,
                    self.branch.generation,
                    self.spec,
                    true,
                    self.sessions.get(&n.name),
                )
                .await?;
            }
        }
        Ok(Evidence::Done)
    }

    async fn run(&mut self, engine: &MultiverseEngine, plan: &'static [Step]) -> Result<()> {
        let mut timing = BTreeMap::new();
        let mut controller = Coordinator::new(plan);
        let mut barrier_start = None;
        let mut running_since = Instant::now();
        while let Some(step) = controller.current() {
            if matches!(step, Step::Quiesce | Step::Resume) {
                running_since = Instant::now();
            }
            if step == Step::Quiesce {
                barrier_start = Some(Instant::now());
            }
            let start = Instant::now();
            let label = step.name();
            engine.store.journal(self.epoch, |p| {
                if step == Step::Quiesce {
                    p.sessions.clone_from(&self.sessions);
                }
                p.phase = label.into();
                p.uncertain = matches!(step, Step::Pause | Step::Capture | Step::LiveCapture);
            })?;
            let remaining = match barrier_start {
                Some(t) if step != Step::Health => Duration::from_secs(48)
                    .checked_sub(t.elapsed())
                    .context("checkpoint deadline exceeded")?,
                _ => Duration::from_secs(35),
            };
            let phase_ms = protocol::rpc_budget(step, running_since.elapsed().as_millis() as u64)
                .with_context(|| {
                format!("{label} exceeded running guest traffic gate deadline")
            })?;
            let budget = remaining.min(Duration::from_millis(phase_ms));
            let results = join_all(
                self.members
                    .iter()
                    .map(|n| timeout(budget, self.participant(&engine.client, step, n))),
            )
            .await;
            let mut successful = Vec::new();
            let mut errors = Vec::new();
            let members = self.members.clone();
            for (n, r) in members.iter().zip(results) {
                let e = match r.context("RPC deadline exceeded").and_then(|r| r) {
                    Ok(e) => e,
                    Err(err) => {
                        errors.push(format!("{}: {err:#}", n.name));
                        continue;
                    }
                };
                successful.push(n.name.clone());
                match e {
                    Evidence::Point(point_id) => {
                        self.points.insert(
                            n.name.clone(),
                            SnapshotPoint {
                                node_name: n.name.clone(),
                                host_octet: n.host_octet,
                                known_as: n.known_as.clone(),
                                point_id,
                            },
                        );
                    }
                    Evidence::Maps(flows, listeners, sync_ms) => {
                        self.seeds.insert(n.name.clone(), (flows, listeners));
                        self.fs_sync_max_ms = self.fs_sync_max_ms.max(u64::from(sync_ms));
                    }
                    Evidence::Capacity(c, session) => {
                        self.capacity = self.capacity.min(c);
                        if let Some(session) = session {
                            self.sessions.insert(n.name.clone(), session);
                        }
                    }
                    Evidence::Ledger(ledger) => {
                        self.ledgers.insert(n.name.clone(), *ledger);
                    }
                    Evidence::NoLedger => {
                        self.unchecked.insert(n.name.clone());
                    }
                    Evidence::Sealed => {
                        self.sealed.insert(n.name.clone());
                    }
                    Evidence::Done => {}
                }
            }
            let complete = controller.complete(step, self.members.len(), successful.len());
            engine.store.journal(self.epoch, |p| {
                p.completed.insert(label.into(), successful);
                if complete {
                    p.uncertain = false;
                }
            })?;
            ensure!(complete, "{label} failed on {}", errors.join(", "));
            timing.insert(label.to_string(), start.elapsed().as_millis() as u64);
            if step == Step::Release {
                let blocked = barrier_start
                    .context("missing barrier timestamp")?
                    .elapsed();
                ensure!(
                    blocked < Duration::from_secs(48),
                    "checkpoint exceeded lease safety budget"
                );
                timing.insert("barrier_window".into(), blocked.as_millis() as u64);
            }
        }
        ensure!(controller.commit_allowed(), "incomplete checkpoint");
        // Passes of the apart control add up; the barrier is the longest one.
        for (k, v) in timing {
            let slot = self.timing.entry(k.clone()).or_default();
            *slot = if k == "barrier_window" {
                (*slot).max(v)
            } else {
                *slot + v
            };
        }
        Ok(())
    }

    async fn publish(&mut self, name: &str, mode: CaptureMode) -> Result<ClusterSnapshot> {
        ensure!(
            self.points.len() == self.spec.nodes.len(),
            "incomplete checkpoint"
        );
        let proof = if self.unchecked.is_empty() {
            Some(self.prove(name, mode)?)
        } else {
            eprintln!(
                "[multiverse] WARNING: the guest service on {} predates the cut ledger; snapshot {name} is not checked",
                self.unchecked
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            None
        };
        #[cfg(feature = "fault-injection")]
        crate::faults::at("commit", &self.branch.name, "before").await?;
        Ok(ClusterSnapshot {
            name: name.into(),
            source_branch: self.branch.name.clone(),
            generation: self.branch.generation,
            created_at: Utc::now(),
            cut_duration_ms: self.started.elapsed().as_millis() as u64,
            cut: proof,
            capture_mode: mode.name().into(),
            points: std::mem::take(&mut self.points),
            sessions: std::mem::take(&mut self.sessions),
            active_chaos: self.branch.active_chaos.clone(),
            epoch: self.epoch.into(),
            phase_ms: std::mem::take(&mut self.timing),
            prefix_capacity: self.capacity,
            capture_depth: self.branch.capture_depth + 1,
            fs_sync_max_ms: self.fs_sync_max_ms,
        })
    }

    fn prove(&self, name: &str, mode: CaptureMode) -> Result<cut::CutProof> {
        let nodes = self
            .branch
            .nodes
            .values()
            .map(|n| {
                let l = self
                    .ledgers
                    .get(&n.name)
                    .with_context(|| format!("missing ledger of {}", n.name))?;
                Ok(NodeLedger {
                    name: n.name.clone(),
                    host: n.host_octet,
                    digest: l.digest.clone(),
                    errors: l.errors,
                    entries: agent::ledger_entries(l),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut proof = cut::check(mode.name(), &nodes);
        proof.sealed = self.sealed.len() == self.points.len();
        ensure!(proof.sealed, "a ledger was not sealed when its gate opened");
        if mode != CaptureMode::Apart {
            ensure!(
                proof.consistent,
                "refusing to publish {}: {}",
                name,
                proof.summary()
            );
        }
        Ok(proof)
    }
}

impl MultiverseEngine {
    pub async fn snapshot(&self, branch: &str, name: Option<String>) -> Result<ClusterSnapshot> {
        let _locks = self.store.begin(&[branch])?;
        self.checkpoint(branch, name).await
    }
    pub(crate) async fn checkpoint(
        &self,
        branch: &str,
        name: Option<String>,
    ) -> Result<ClusterSnapshot> {
        self.checkpoint_checked(branch, name, None, std::future::ready(Ok(())))
            .await
    }

    /// Poll outside the lock so other operations can trigger the breakpoint.
    /// Under the lock, pin the observed machines and run a bounded read-only
    /// check after release, before any fork can see the new snapshot.
    pub async fn snapshot_guarded(
        &self,
        observed: &ClusterBranch,
        name: String,
        verify: impl Future<Output = Result<()>>,
    ) -> Result<ClusterSnapshot> {
        let _locks = self.store.begin(&[&observed.name])?;
        self.checkpoint_checked(&observed.name, Some(name), Some(observed), verify)
            .await
    }

    async fn checkpoint_checked(
        &self,
        branch: &str,
        name: Option<String>,
        observed: Option<&ClusterBranch>,
        verify: impl Future<Output = Result<()>>,
    ) -> Result<ClusterSnapshot> {
        let epoch = storage::operation_id()?;
        let name = name.unwrap_or_else(|| format!("cut-{branch}-{epoch}"));
        let (parent, spec) = self.store.update(|state| {
            ensure!(
                !name.trim().is_empty()
                    && !state.snapshots.contains_key(&name)
                    && !state
                        .pending
                        .values()
                        .any(|p| matches!(&p.work,Work::Checkpoint{name:n,..} if n==&name)),
                "empty or duplicate checkpoint {name}"
            );
            let b = state.branch(branch)?.clone();
            if let Some(old) = observed {
                ensure!(
                    b.owner == old.owner
                        && b.generation == old.generation
                        && b.network_id == old.network_id
                        && b.nodes.len() == old.nodes.len()
                        && old.nodes.iter().all(|(key, n)| b
                            .nodes
                            .get(key)
                            .is_some_and(|v| v.machine_id == n.machine_id)),
                    "branch changed while waiting for breakpoint"
                );
            }
            ensure!(
                !b.hibernated,
                "branch '{branch}' is hibernated; wake it with `multiverse wake {branch}` before snapshotting"
            );
            if let Some(warning) = crate::ClusterState::check_capture_budget(b.capture_depth)? {
                eprintln!("[multiverse] WARNING: branch '{branch}': {warning}");
            }
            ensure!(
                !b.nodes.is_empty()
                    && b.nodes.len() == state.topology.nodes.len()
                    && b.nodes
                        .values()
                        .map(|n| &n.machine_id)
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        == b.nodes.len()
                    && state
                        .topology
                        .nodes
                        .iter()
                        .all(|n| b.nodes.get(&n.name).is_some_and(|v| !v.killed
                            && v.name == n.name
                            && v.host_octet == n.host_octet)),
                "checkpoint requires the full live topology on {branch}"
            );
            state.pending.insert(
                epoch.clone(),
                Pending::new(
                    branch,
                    Work::Checkpoint {
                        name: name.clone(),
                        members: b.nodes.clone(),
                    },
                ),
            );
            Ok((b, state.topology.clone()))
        })?;
        let mode = self.capture;
        let mut cut = Cut {
            store: &self.store,
            sessions: BTreeMap::new(),
            branch: &parent,
            spec: &spec,
            epoch: &epoch,
            points: BTreeMap::new(),
            seeds: BTreeMap::new(),
            capacity: u32::MAX,
            fs_sync_max_ms: 0,
            members: parent.nodes.values().cloned().collect(),
            ledgers: BTreeMap::new(),
            sealed: BTreeSet::new(),
            unchecked: BTreeSet::new(),
            timing: BTreeMap::new(),
            started: Instant::now(),
        };
        let result = async {
            if mode == CaptureMode::Apart {
                // One member at a time, each behind its own gate, with the
                // others talking in between: the cut check must catch it.
                let all = std::mem::take(&mut cut.members);
                for (i, member) in all.into_iter().enumerate() {
                    if i != 0 {
                        tokio::time::sleep(self.apart_gap).await;
                    }
                    cut.members = vec![member];
                    cut.run(self, mode.plan()).await?;
                }
            } else {
                cut.run(self, mode.plan()).await?;
            }
            let snap = cut.publish(&name, mode).await?;
            if let Err(err) = verify.await {
                // Discarding a point does not undo its capture on the parent.
                self.store.update(|state| {
                    state.branch_mut(branch)?.capture_depth = snap.capture_depth;
                    Ok(())
                })?;
                return Err(err);
            }
            self.store.update(|state| {
                ensure!(
                    !state.snapshots.contains_key(&name) && state.pending.remove(&epoch).is_some(),
                    "lost snapshot reservation"
                );
                if let Ok(b) = state.branch_mut(branch) {
                    b.capture_depth = snap.capture_depth;
                    b.last_active_at = Some(Utc::now());
                }
                state.snapshots.insert(name, snap.clone());
                Ok(snap)
            })
        }
        .await;
        self.finish(&epoch, result)
            .await
            .with_context(|| format!("cluster {} branch {branch} checkpoint {epoch}", spec.name))
    }

    pub(crate) async fn recover_parent(
        &self,
        epoch: &str,
        p: &Pending,
        members: &BTreeMap<String, BranchNode>,
    ) -> Result<()> {
        if matches!(p.phase.as_str(), "reserved" | "preflight") {
            return Ok(());
        }
        let (was_paused, was_gated) = protocol::recovery_steps(&p.phase);
        let state = self.store.load()?;
        let parent = state.branch(&p.branch)?;
        ensure!(
            members.iter().all(|(key, n)| parent
                .nodes
                .get(key)
                .is_some_and(|v| v.machine_id == n.machine_id)),
            "parent identity changed"
        );
        let mut errors = Vec::new();
        for step in [Step::Resume, Step::Release, Step::Health] {
            if (step == Step::Resume && !was_paused) || (step == Step::Release && !was_gated) {
                continue;
            }
            let result = settle(members.values().map(|n| async {
                let id: MachineId = n.machine_id.parse()?;
                timeout(Duration::from_secs(3), async {
                    verify_machine(&self.client, &id, &parent.owner, &n.name).await?;
                    match step {
                        Step::Resume => resume(&self.client, &id, &n.name).await?,
                        Step::Release => {
                            let ack = agent::unquiesce(&self.client, &id, epoch).await?;
                            ensure!(
                                ack.epoch == epoch && !ack.quiesced,
                                "release not acknowledged"
                            );
                        }
                        Step::Health => {
                            phase(&self.client, &id, Phase::Running).await?;
                            // Cumulative parse errors cannot be undone by another release.
                            // Check those separately after clearing mechanical recovery.
                            let st = agent::get_status(&self.client, &id).await?;
                            ensure!(
                                !st.quiesced
                                    && st.epoch.is_empty()
                                    && st.current_ip == n.ip
                                    && st.fork_generation == parent.generation,
                                "parent still gated or identity changed"
                            );
                        }
                        _ => unreachable!(),
                    }
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .context("recovery RPC deadline")?
                .with_context(|| format!("{} {}", step.name(), n.name))
            }))
            .await;
            if let Err(err) = result {
                errors.push(format!("{err:#}"));
            }
        }
        if !errors.is_empty() {
            bail!("parent recovery: {}", errors.join(", "));
        }
        Ok(())
    }

    pub(crate) async fn verify_parent_workload(
        &self,
        p: &Pending,
        members: &BTreeMap<String, BranchNode>,
    ) -> Result<()> {
        let state = self.store.load()?;
        let parent = state.branch(&p.branch)?;
        timeout(
            Duration::from_secs(25),
            settle(members.values().map(|n| {
                check_node(
                    &self.client,
                    n,
                    parent.generation,
                    &state.topology,
                    true,
                    p.sessions.get(&n.name),
                )
            })),
        )
        .await
        .context("parent application recovery timed out")??;
        Ok(())
    }
}
