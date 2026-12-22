use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::topology::TopologySpec;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterState {
    pub name: String,
    pub topology: TopologySpec,
    /// Next subnet index (>= 1) mapping to `10.<64 + idx/256>.<idx%256>.0/24`.
    pub next_subnet_index: u16,
    /// Cached OCI image -> base DiskId (so repeated deployments reuse the unpacked image).
    #[serde(default)]
    pub base_disks: BTreeMap<String, String>,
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
    pub fork_duration_ms: Option<u64>,
    #[serde(default)]
    pub active_chaos: Vec<String>,
    pub nodes: BTreeMap<String, BranchNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchNode {
    pub name: String,
    pub machine_id: String,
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
    pub points: BTreeMap<String, SnapshotPoint>,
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
            base_disks: BTreeMap::new(),
            branches: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            created_at: Utc::now(),
        }
    }

    /// Allocate the next disjoint `/24` inside Virtax's default `10.64.0.0/10` block,
    /// skipping `10.64.0.0/24` (where gateway `10.64.0.1` lives) and `10.64.255.0/24`.
    pub fn allocate_subnet(&mut self) -> Result<(String, String)> {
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
            if self.branches.values().any(|b| b.subnet_cidr == cidr) {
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

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn load(&self) -> Result<ClusterState> {
        let raw = fs::read_to_string(&self.path)
            .with_context(|| format!("read multiverse state at {}", self.path.display()))?;
        let state: ClusterState = serde_json::from_str(&raw)
            .with_context(|| format!("parse multiverse state at {}", self.path.display()))?;
        Ok(state)
    }

    pub fn save(&self, state: &ClusterState) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let data = serde_json::to_string_pretty(state)?;
        fs::write(&tmp, data)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    pub fn delete(&self) -> Result<()> {
        if self.path.exists() {
            fs::remove_file(&self.path)?;
        }
        Ok(())
    }
}
