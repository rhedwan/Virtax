use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Upper bound for a node's readiness_timeout_s.
pub const MAX_READINESS_TIMEOUT_S: u64 = 1800;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologySpec {
    pub name: String,
    #[serde(default)]
    pub defaults: TopologyDefaults,
    pub nodes: Vec<NodeSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyDefaults {
    #[serde(default = "default_cpus")]
    pub cpus: u32,
    #[serde(default = "default_memory_mib")]
    pub memory_mib: u64,
    #[serde(default = "default_guest_service")]
    pub guest_service: String,
    /// Hold all explicit commands until every node's TCP ledger is attached.
    #[serde(default)]
    pub wait_for_network: bool,
}

impl Default for TopologyDefaults {
    fn default() -> Self {
        Self {
            cpus: default_cpus(),
            memory_mib: default_memory_mib(),
            guest_service: default_guest_service(),
            wait_for_network: false,
        }
    }
}

fn default_cpus() -> u32 {
    1
}

fn default_memory_mib() -> u64 {
    256
}

fn default_guest_service() -> String {
    "multiverse".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeSpec {
    pub name: String,
    pub host_octet: u8,
    pub image: String,
    #[serde(default)]
    pub cpus: Option<u32>,
    #[serde(default)]
    pub memory_mib: Option<u64>,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub readiness_command: Vec<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub known_as: Vec<String>,
    /// Seconds to wait for readiness_command, at Gen-0 and in forks.
    /// Unset keeps 45 s at Gen-0 and 15 s in a fork.
    #[serde(default)]
    pub readiness_timeout_s: Option<u64>,
}

impl TopologySpec {
    pub fn from_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("read topology manifest {}", path.display()))?;
        let spec: Self = toml::from_str(&text)
            .with_context(|| format!("parse TOML manifest {}", path.display()))?;
        spec.validate()?;
        Ok(spec)
    }

    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            bail!("topology name cannot be empty");
        }
        if self.nodes.is_empty() {
            bail!("topology must define at least one [[nodes]] entry");
        }
        let mut seen_names = std::collections::HashSet::new();
        let mut seen_octets = std::collections::HashSet::new();
        for n in &self.nodes {
            if self.defaults.wait_for_network
                && (self.defaults.guest_service != "multiverse"
                    || n.command.first().is_none_or(|arg| !arg.starts_with('/'))
                    || n.image.starts_with("local:"))
            {
                bail!(
                    "wait_for_network requires the multiverse guest service and an explicit absolute command in each OCI image ({})",
                    n.name
                );
            }
            if n.name.trim().is_empty() || n.image.trim().is_empty() || self.node_cpus(n) == 0 {
                bail!("invalid name, image or cpu count on node {}", n.name);
            }
            if !seen_names.insert(&n.name) {
                bail!("duplicate node name: {}", n.name);
            }
            if n.host_octet < 3 || n.host_octet > 253 {
                bail!(
                    "node {} host_octet {} must be in 3..=253 (Virtax reserves .0, .1, .2, .255)",
                    n.name,
                    n.host_octet
                );
            }
            if !seen_octets.insert(n.host_octet) {
                bail!("duplicate host_octet: {}", n.host_octet);
            }
            let mem = n.memory_mib.unwrap_or(self.defaults.memory_mib);
            if mem == 0 || !mem.is_multiple_of(128) {
                bail!(
                    "node {} memory_mib {} must be a positive multiple of 128 MiB",
                    n.name,
                    mem
                );
            }
            let allowed = 1..=MAX_READINESS_TIMEOUT_S;
            if n.readiness_timeout_s.is_some_and(|s| !allowed.contains(&s)) {
                bail!(
                    "node {} readiness_timeout_s must be 1..={MAX_READINESS_TIMEOUT_S}",
                    n.name
                );
            }
        }
        Ok(())
    }

    pub fn node_cpus(&self, node: &NodeSpec) -> u32 {
        node.cpus.unwrap_or(self.defaults.cpus)
    }

    pub fn node_memory_mib(&self, node: &NodeSpec) -> u64 {
        node.memory_mib.unwrap_or(self.defaults.memory_mib)
    }

    /// How long readiness may take: the node's readiness_timeout_s, else
    /// 45 s at Gen-0 and 15 s in a fork.
    pub fn readiness_timeout(&self, node: &NodeSpec, generation: u32) -> Duration {
        let default = if generation == 0 { 45 } else { 15 };
        Duration::from_secs(node.readiness_timeout_s.unwrap_or(default))
    }

    /// Time allowed to provision a branch: 240 s, plus however much longer
    /// than the 45 s default any node may take to become ready.
    pub fn provision_budget(&self) -> Duration {
        let longest = self
            .nodes
            .iter()
            .filter_map(|n| n.readiness_timeout_s)
            .max()
            .unwrap_or(0);
        Duration::from_secs(240 + longest.saturating_sub(45))
    }

    /// Interpolate `{{self_ip}}`, `{{subnet_prefix}}`, `{{node_name}}`, `{{peers}}`
    /// inside env values or command/arg strings.
    pub fn render_template(&self, raw: &str, node: &NodeSpec, subnet_prefix: &str) -> String {
        let self_ip = format!("{subnet_prefix}.{}", node.host_octet);
        let peers: Vec<String> = self
            .nodes
            .iter()
            .map(|p| format!("{}={subnet_prefix}.{}", p.name, p.host_octet))
            .collect();
        let peer_ips: Vec<String> = self
            .nodes
            .iter()
            .filter(|p| p.name != node.name)
            .map(|p| format!("{subnet_prefix}.{}", p.host_octet))
            .collect();

        raw.replace("{{self_ip}}", &self_ip)
            .replace("{{subnet_prefix}}", subnet_prefix)
            .replace("{{node_name}}", &node.name)
            .replace("{{host_octet}}", &node.host_octet.to_string())
            .replace("{{peers}}", &peers.join(","))
            .replace("{{peer_ips}}", &peer_ips.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn network_barrier_requires_an_explicit_entrypoint_on_all_nodes() {
        let mut spec: TopologySpec =
            toml::from_str(include_str!("../../../examples/etcd-cluster.toml")).unwrap();
        assert!(spec.defaults.wait_for_network);
        assert!(!TopologyDefaults::default().wait_for_network);
        spec.validate().unwrap();
        spec.nodes[1].command.clear();
        assert!(spec.validate().is_err());
        spec.defaults.wait_for_network = false;
        spec.validate().unwrap();
    }

    #[test]
    fn parse_all_shipped_topologies() {
        for (source, expected_nodes) in [
            (include_str!("../../../examples/kv-cluster.toml"), 3usize),
            (
                include_str!("../../../examples/postgres-valkey-app.toml"),
                3,
            ),
            (
                include_str!("../../../examples/postgres-replication.toml"),
                2,
            ),
            (include_str!("../../../examples/etcd-cluster.toml"), 3),
            (include_str!("../../../examples/mesh-cluster.toml"), 6),
            (include_str!("../../../examples/netbench.toml"), 2),
            (include_str!("../../../examples/k3s-cluster.toml"), 4),
        ] {
            let spec: TopologySpec = toml::from_str(source).unwrap();
            spec.validate().unwrap();
            assert_eq!(spec.nodes.len(), expected_nodes);
            assert!(spec.nodes.iter().any(|n| !n.readiness_command.is_empty()));
            assert_eq!(
                spec.render_template("{{self_ip}}", &spec.nodes[0], "10.64.7"),
                format!("10.64.7.{}", spec.nodes[0].host_octet)
            );
            let mut duplicate = spec.clone();
            duplicate.nodes[0].host_octet = duplicate.nodes[1].host_octet;
            assert!(duplicate.validate().is_err());
            duplicate = spec.clone();
            duplicate.nodes[0].name = duplicate.nodes[1].name.clone();
            assert!(duplicate.validate().is_err());
        }
    }

    #[test]
    fn readiness_timeout_defaults_and_override() {
        let mut spec: TopologySpec = toml::from_str(
            r#"
            name = "t"
            [[nodes]]
            name = "a"
            host_octet = 10
            image = "img"
            "#,
        )
        .unwrap();
        spec.validate().unwrap();
        let node = spec.nodes[0].clone();
        assert_eq!(spec.readiness_timeout(&node, 0), Duration::from_secs(45));
        assert_eq!(spec.readiness_timeout(&node, 3), Duration::from_secs(15));
        assert_eq!(spec.provision_budget(), Duration::from_secs(240));
        spec.nodes[0].readiness_timeout_s = Some(240);
        let node = spec.nodes[0].clone();
        assert_eq!(spec.readiness_timeout(&node, 0), Duration::from_secs(240));
        assert_eq!(spec.readiness_timeout(&node, 1), Duration::from_secs(240));
        assert_eq!(spec.provision_budget(), Duration::from_secs(435));
        spec.validate().unwrap();
        for bad in [0, MAX_READINESS_TIMEOUT_S + 1] {
            spec.nodes[0].readiness_timeout_s = Some(bad);
            assert!(spec.validate().is_err());
        }
    }
}
