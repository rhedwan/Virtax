use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::storage;
use crate::topology::TopologySpec;
use std::fs::File;

/// Virtax currently caps sequential captures on a machine lineage at 63 (boxd-sh/virtax#1935).
pub const VIRTAX_MAX_CAPTURE_DEPTH: u32 = 63;
/// Warn operators before hitting Virtax's 63-capture lineage ceiling.
pub const VIRTAX_WARN_CAPTURE_DEPTH: u32 = 50;
/// Virtax retains at least 64 MiB per disk capture layer in the pool (boxd-sh/virtax#1936).
pub const VIRTAX_LAYER_OVERHEAD_MIB: u64 = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Work {
    Checkpoint {
        name: String,
        members: BTreeMap<String, BranchNode>,
    },
    Provision {
        subnet: String,
    },
    RetireBranch,
    RetirePoint,
    RetireBase {
        disk: String,
        owner: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pending {
    pub branch: String,
    pub phase: String,
    #[serde(default)]
    pub sessions: BTreeMap<String, crate::session::Session>,
    pub work: Work,
    #[serde(default)]
    pub completed: BTreeMap<String, Vec<String>>,
    /// Resource IDs acknowledged by Virtax. Preserve these even if an owner
    /// label is subsequently removed and a filtered listing goes empty.
    #[serde(default)]
    pub expected: BTreeSet<String>,
    #[serde(default)]
    pub uncertain: bool,
}

impl Pending {
    pub fn new(branch: &str, work: Work) -> Self {
        let mut expected = BTreeSet::new();
        if let Work::RetireBase { disk, .. } = &work {
            expected.insert(disk.clone());
        }
        Self {
            branch: branch.into(),
            phase: "reserved".into(),
            sessions: BTreeMap::new(),
            work,
            completed: BTreeMap::new(),
            expected,
            uncertain: false,
        }
    }

    pub fn retire_branch(branch: &ClusterBranch) -> Self {
        let mut item = Self::new(&branch.name, Work::RetireBranch);
        item.expected.insert(branch.network_id.clone());
        for node in branch.nodes.values() {
            item.expected.insert(node.machine_id.clone());
            if !node.boot_disk_id.is_empty() {
                item.expected.insert(node.boot_disk_id.clone());
            }
        }
        item
    }

    pub fn retire_snapshot(snapshot: &ClusterSnapshot) -> Self {
        let mut item = Self::new(&snapshot.source_branch, Work::RetirePoint);
        item.expected
            .extend(snapshot.points.values().map(|pt| pt.point_id.clone()));
        item
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterState {
    pub name: String,
    pub topology: TopologySpec,
    /// Next subnet index (>= 1) mapping to `10.<64 + idx/256>.<idx%256>.0/24`.
    pub next_subnet_index: u16,
    #[serde(default)]
    pub released: std::collections::BTreeSet<String>,
    /// Cached OCI image -> base DiskId (so repeated deployments reuse the unpacked image).
    #[serde(default)]
    pub base_disks: BTreeMap<String, String>,
    #[serde(default)]
    pub pending: BTreeMap<String, Pending>,
    #[serde(default)]
    pub base_owners: BTreeMap<String, String>,
    pub branches: BTreeMap<String, ClusterBranch>,
    pub snapshots: BTreeMap<String, ClusterSnapshot>,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterBranch {
    pub name: String,
    pub parent_branch: Option<String>,
    pub parent_snapshot: Option<String>,
    pub generation: u32,
    pub network_id: String,
    pub subnet_cidr: String,
    pub subnet_prefix: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub network_ready_ms: Option<u64>,
    pub fork_duration_ms: Option<u64>,
    #[serde(default)]
    pub active_chaos: Vec<String>,
    #[serde(default)]
    pub hibernated: bool,
    #[serde(default)]
    pub hibernated_epoch: Option<String>,
    #[serde(default)]
    pub hibernated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_active_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub capture_depth: u32,
    /// For a fork: every member restored exactly the ledger its Point was
    /// checked with. None for a root branch or a snapshot without a proof.
    #[serde(default)]
    pub restored_cut: Option<bool>,
    pub nodes: BTreeMap<String, BranchNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchNode {
    pub name: String,
    pub machine_id: String,
    #[serde(default)]
    pub boot_disk_id: String,
    pub host_octet: u8,
    pub ip: String,
    pub known_as: Vec<String>,
    #[serde(default)]
    pub killed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterSnapshot {
    pub name: String,
    pub source_branch: String,
    pub generation: u32,
    pub created_at: DateTime<Utc>,
    pub cut_duration_ms: u64,
    #[serde(default)]
    pub epoch: String,
    #[serde(default)]
    pub phase_ms: BTreeMap<String, u64>,
    #[serde(default)]
    pub prefix_capacity: u32,
    #[serde(default)]
    pub capture_depth: u32,
    #[serde(default)]
    pub fs_sync_max_ms: u64,
    pub points: BTreeMap<String, SnapshotPoint>,
    #[serde(default)]
    pub sessions: BTreeMap<String, crate::session::Session>,
    #[serde(default)]
    pub active_chaos: Vec<String>,
    /// paused, running or apart. Empty for snapshots taken by earlier versions.
    #[serde(default)]
    pub capture_mode: String,
    /// Whether the Points form one consistent instant, checked connection
    /// by connection. None for snapshots taken by earlier versions.
    #[serde(default)]
    pub cut: Option<crate::cut::CutProof>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotPoint {
    pub node_name: String,
    pub point_id: String,
    pub host_octet: u8,
    pub known_as: Vec<String>,
}

impl ClusterState {
    pub fn new(topology: TopologySpec) -> Self {
        Self {
            name: topology.name.clone(),
            topology,
            next_subnet_index: 1,
            released: Default::default(),
            base_disks: BTreeMap::new(),
            pending: BTreeMap::new(),
            base_owners: BTreeMap::new(),
            branches: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            created_at: Utc::now(),
        }
    }

    /// Allocate the next disjoint `/24` inside Virtax's default `10.64.0.0/10` block,
    /// skipping `10.64.0.0/24` (where gateway `10.64.0.1` lives) and `10.64.255.0/24`.
    pub fn allocate_subnet(&mut self) -> Result<(String, String)> {
        // A failed provisioning never produced a checkpoint or ancestor.
        if let Some(cidr) = self.released.pop_first() {
            let prefix = cidr
                .strip_suffix(".0/24")
                .context("invalid reserved subnet")?;
            return Ok((prefix.to_string(), cidr));
        }
        loop {
            let idx = self.next_subnet_index;
            if idx >= 16000 {
                bail!("exhausted branch subnet pool in 10.64.0.0/10");
            }
            self.next_subnet_index += 1;
            let second = 64 + (idx / 256);
            let third = idx % 256;
            if (second == 64 && (third == 0 || third == 255)) || second > 127 {
                continue;
            }
            let prefix = format!("10.{second}.{third}");
            let cidr = format!("{prefix}.0/24");
            if self.branches.values().any(|b| b.subnet_cidr == cidr)
                || self
                    .pending
                    .values()
                    .any(|p| matches!(&p.work,Work::Provision{subnet} if subnet==&cidr))
            {
                continue;
            }
            return Ok((prefix, cidr));
        }
    }

    pub fn branch(&self, name: &str) -> Result<&ClusterBranch> {
        self.branches
            .get(name)
            .ok_or_else(|| anyhow!("no such branch '{name}'"))
    }

    pub fn branch_mut(&mut self, name: &str) -> Result<&mut ClusterBranch> {
        self.branches
            .get_mut(name)
            .ok_or_else(|| anyhow!("no such branch '{name}'"))
    }

    pub fn snapshot(&self, name: &str) -> Result<&ClusterSnapshot> {
        self.snapshots
            .get(name)
            .ok_or_else(|| anyhow!("no such snapshot '{name}'"))
    }

    /// Estimate minimum Virtax storage pool overhead retained across all snapshot
    /// and branch CoW disk layers (64 MiB minimum per layer, boxd-sh/virtax#1936).
    pub fn estimated_pool_layer_overhead_mib(&self) -> u64 {
        let snapshot_layers: u64 = self.snapshots.values().map(|s| s.points.len() as u64).sum();
        let branch_layers: u64 = self.branches.values().map(|b| b.nodes.len() as u64).sum();
        (snapshot_layers + branch_layers) * VIRTAX_LAYER_OVERHEAD_MIB
    }

    /// Guard against Virtax's 63-capture lineage ceiling (boxd-sh/virtax#1935).
    /// Returns `Err` if another capture would exceed the ceiling, or `Ok(Some(msg))`
    /// when approaching the limit.
    pub fn check_capture_budget(capture_depth: u32) -> Result<Option<String>> {
        if capture_depth >= VIRTAX_MAX_CAPTURE_DEPTH {
            bail!(
                "branch capture depth {capture_depth}/{VIRTAX_MAX_CAPTURE_DEPTH} reached Virtax's 63-capture limit (boxd-sh/virtax#1935); prune snapshots or rebase onto a fresh boot"
            );
        }
        if capture_depth >= VIRTAX_WARN_CAPTURE_DEPTH {
            return Ok(Some(format!(
                "capture depth {capture_depth}/{VIRTAX_MAX_CAPTURE_DEPTH} approaching Virtax's 63-capture limit (boxd-sh/virtax#1935)"
            )));
        }
        Ok(None)
    }
}

#[derive(Debug, Clone)]
pub struct StateStore {
    path: PathBuf,
}

impl StateStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn default_path() -> PathBuf {
        if let Ok(p) = std::env::var("MULTIVERSE_STATE") {
            return PathBuf::from(p);
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
        PathBuf::from(home).join(".multiverse/state.json")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn exists(&self) -> Result<bool> {
        storage::exists(&self.path)
            .with_context(|| format!("inspect multiverse state at {}", self.path.display()))
    }

    pub fn load(&self) -> Result<ClusterState> {
        let raw = storage::read(&self.path)
            .with_context(|| format!("read multiverse state at {}", self.path.display()))?;
        let state: ClusterState = serde_json::from_str(&raw)
            .with_context(|| format!("parse multiverse state at {}", self.path.display()))?;
        Ok(state)
    }

    pub(crate) fn lock(&self, all: bool, branches: &[&str]) -> Result<Vec<File>> {
        storage::scope(&self.path, all, branches).with_context(|| {
            format!(
                "state {} busy or invalid branch scope {branches:?}",
                self.path.display()
            )
        })
    }

    pub(crate) fn begin(&self, branches: &[&str]) -> Result<Vec<File>> {
        let locks = self.lock(false, branches)?;
        let state = self.load()?;
        for (id, p) in &state.pending {
            if branches.contains(&p.branch.as_str()) {
                bail!(
                    "branch {} has incomplete operation {id} at {}, run multiverse recover",
                    p.branch,
                    p.phase
                )
            }
        }
        Ok(locks)
    }

    pub(crate) fn save(&self, state: &ClusterState) -> Result<()> {
        storage::write_atomic(&self.path, &serde_json::to_vec_pretty(state)?)
            .context("persist journal and cluster metadata")
    }

    pub(crate) fn update<T>(
        &self,
        change: impl FnOnce(&mut ClusterState) -> Result<T>,
    ) -> Result<T> {
        let _guard = storage::metadata_lock(&self.path)?;
        let mut state = self.load()?;
        let result = change(&mut state)?;
        self.save(&state)?;
        Ok(result)
    }

    pub(crate) fn save_branch(&self, branch: &ClusterBranch) -> Result<()> {
        self.update(|s| {
            *s.branch_mut(&branch.name)? = branch.clone();
            Ok(())
        })
    }

    pub(crate) fn journal(&self, id: &str, change: impl FnOnce(&mut Pending)) -> Result<()> {
        self.update(|s| {
            change(
                s.pending
                    .get_mut(id)
                    .context("operation no longer pending")?,
            );
            Ok(())
        })
    }

    pub(crate) fn record_id(&self, operation: &str, resource: impl ToString) -> Result<()> {
        let id = resource.to_string();
        if id.trim().is_empty() {
            bail!("empty resource ID for operation {operation}");
        }
        self.journal(operation, |pending| {
            pending.expected.insert(id);
        })
    }

    pub(crate) fn delete(&self) -> Result<()> {
        storage::remove(&self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retirement_manifests_preserve_machine_disk_network_and_point_ids() {
        let branch: ClusterBranch = serde_json::from_value(serde_json::json!({
            "name": "main", "generation": 0, "network_id": "network",
            "subnet_cidr": "10.64.1.0/24", "subnet_prefix": "10.64.1",
            "created_at": "2026-12-22T00:00:00Z",
            "nodes": {"node": {
                "name": "node", "machine_id": "vm", "boot_disk_id": "boot",
                "host_octet": 10, "ip": "10.64.1.10", "known_as": []
            }}
        }))
        .unwrap();
        assert_eq!(
            Pending::retire_branch(&branch).expected,
            BTreeSet::from(["vm".into(), "boot".into(), "network".into()])
        );
        let snapshot: ClusterSnapshot = serde_json::from_value(serde_json::json!({
            "name": "snap", "source_branch": "main", "generation": 0, "cut_duration_ms": 1,
            "created_at": "2026-12-22T00:00:00Z",
            "points": {"node": {
                "node_name": "node", "point_id": "point", "host_octet": 10, "known_as": []
            }}
        }))
        .unwrap();
        assert_eq!(
            Pending::retire_snapshot(&snapshot).expected,
            BTreeSet::from(["point".into()])
        );
    }

    #[test]
    fn old_journal_and_node_fields_are_readable() {
        let op: Pending =
            serde_json::from_str(r#"{"branch":"main","phase":"reserved","work":"RetireBranch"}"#)
                .unwrap();
        let node: BranchNode = serde_json::from_str(
            r#"{"name":"node","machine_id":"vm","host_octet":10,"ip":"10.64.1.10","known_as":[]}"#,
        )
        .unwrap();
        assert!(op.expected.is_empty());
        assert!(node.boot_disk_id.is_empty());
    }

    #[test]
    fn reserved_subnets_and_operation_journal_survive_reload() {
        let topology =
            TopologySpec::from_file(Path::new("../../examples/kv-cluster.toml")).unwrap();
        let mut state = ClusterState::new(topology);
        let path = std::env::temp_dir()
            .join(storage::operation_id().unwrap())
            .join("state.json");
        let store = StateStore::new(path);
        state.pending.insert(
            "id".into(),
            Pending::new(
                "test",
                Work::Provision {
                    subnet: "10.64.1.0/24".into(),
                },
            ),
        );
        store.save(&state).unwrap();
        store.record_id("id", "network").unwrap();
        store.record_id("id", "network").unwrap();
        store.record_id("id", "vm").unwrap();
        assert!(store.record_id("id", "").is_err());
        assert!(store.record_id("missing", "disk").is_err());
        assert!(store.begin(&["test"]).is_err());
        assert!(store.begin(&["other"]).is_ok());
        let mut saved = store.load().unwrap();
        assert_eq!(
            saved.pending["id"].expected,
            BTreeSet::from(["network".into(), "vm".into()])
        );
        assert_eq!(saved.allocate_subnet().unwrap().0, "10.64.2");
        saved.next_subnet_index = 255;
        assert_eq!(saved.allocate_subnet().unwrap().0, "10.65.0");
        saved.next_subnet_index = 16000;
        assert!(saved.allocate_subnet().is_err());
        let failed = store.update::<()>(|s| {
            s.pending.clear();
            bail!("injected failure")
        });
        assert!(failed.is_err());
        assert_eq!(store.load().unwrap().pending.len(), 1);
        fs::remove_dir_all(store.path().parent().unwrap()).unwrap();
    }

    #[test]
    fn capture_budget_warns_at_50_and_blocks_at_63() {
        assert!(ClusterState::check_capture_budget(0).unwrap().is_none());
        assert!(ClusterState::check_capture_budget(49).unwrap().is_none());
        assert!(ClusterState::check_capture_budget(50).unwrap().is_some());
        assert!(ClusterState::check_capture_budget(62).unwrap().is_some());
        let err = ClusterState::check_capture_budget(63).unwrap_err();
        assert!(err.to_string().contains("63-capture limit"));
    }

    #[test]
    fn pool_layer_overhead_counts_branch_and_snapshot_layers() {
        let topology =
            TopologySpec::from_file(Path::new("../../examples/kv-cluster.toml")).unwrap();
        let mut state = ClusterState::new(topology);
        assert_eq!(state.estimated_pool_layer_overhead_mib(), 0);
        let branch: ClusterBranch = serde_json::from_value(serde_json::json!({
            "name": "main", "generation": 0, "network_id": "net",
            "subnet_cidr": "10.64.1.0/24", "subnet_prefix": "10.64.1",
            "created_at": "2026-12-24T00:00:00Z",
            "nodes": {
                "a": {"name": "a", "machine_id": "m1", "host_octet": 10, "ip": "10.64.1.10", "known_as": []},
                "b": {"name": "b", "machine_id": "m2", "host_octet": 11, "ip": "10.64.1.11", "known_as": []}
            }
        }))
        .unwrap();
        state.branches.insert("main".into(), branch);
        let snap: ClusterSnapshot = serde_json::from_value(serde_json::json!({
            "name": "s1", "source_branch": "main", "generation": 0, "cut_duration_ms": 10,
            "created_at": "2026-12-24T00:00:00Z",
            "points": {
                "a": {"node_name": "a", "point_id": "p1", "host_octet": 10, "known_as": []},
                "b": {"node_name": "b", "point_id": "p2", "host_octet": 11, "known_as": []}
            }
        }))
        .unwrap();
        state.snapshots.insert("s1".into(), snap);
        assert_eq!(
            state.estimated_pool_layer_overhead_mib(),
            4 * VIRTAX_LAYER_OVERHEAD_MIB
        );
    }
}
