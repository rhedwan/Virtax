//! A measurement is either complete, or unusable. Never assign sentinel values
//! to missing fields. Application counters survive a restore, so compare them
//! with the source checkpoint, then require progress in a fresh observation window.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::{Context, Result, ensure};
use multiverse_core::engine::{BranchLiveReport, NodeLiveReport};
use multiverse_core::{ClusterBranch, TopologySpec};
use serde::{Deserialize, Deserializer, Serialize, de};

#[derive(Debug)]
pub(super) struct Violation(pub String);

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Violation {}

macro_rules! require {
    ($condition:expr, $($message:tt)*) => {
        ensure!($condition, Violation(format!($($message)*)))
    };
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct Socket {
    local_addr: std::net::SocketAddrV4,
    peer_addr: std::net::SocketAddrV4,
    inode: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Link {
    id: String,
    progress: u64,
    healthy: bool,
    peer_instance: String,
    socket: Socket,
}

// serde's default map deserializer silently overwrites duplicate peer names.
fn unique_links<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, Link>, D::Error> {
    struct Unique;
    impl<'de> de::Visitor<'de> for Unique {
        type Value = BTreeMap<String, Link>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("unique peer links")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut links = BTreeMap::new();
            while let Some((k, v)) = map.next_entry::<String, Link>()? {
                if links.insert(k, v).is_some() {
                    return Err(de::Error::custom("duplicate peer link"));
                }
            }
            Ok(links)
        }
    }
    d.deserialize_map(Unique)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Probe {
    schema_version: u64,
    node: String,
    boot_branch: String,
    instance: String,
    ready: bool,
    quorum: bool,
    leader: String,
    role: String,
    term: u64,
    lease_ms: u64,
    accounts_sum: i64,
    commit_index: u64,
    state_hash: String,
    expected_peers: u64,
    active_peers: u64,
    tcp_attempts: u64,
    tcp_connects: u64,
    tcp_reconnects: u64,
    successful_ops: u64,
    failed_ops: u64,
    proposal_failures: u64,
    #[serde(deserialize_with = "unique_links")]
    links: BTreeMap<String, Link>,
}

impl Probe {
    fn decode(exit: Option<i32>, stdout: Option<&str>) -> Result<Self> {
        let code = exit.context("missing probe exit status")?;
        let data = stdout.context("missing probe stdout")?;
        ensure!(code == 0, "probe exited with status {code}");
        ensure!(!data.trim().is_empty(), "empty probe stdout");
        let result: Self = serde_json::from_str(data).map_err(|err| {
            let reason = err.to_string();
            if reason.starts_with("missing field") || reason.starts_with("duplicate field") {
                anyhow::anyhow!("invalid mv-kv probe JSON: {reason}")
            } else {
                anyhow::anyhow!(
                    "invalid mv-kv probe JSON at {}:{} ({:?})",
                    err.line(),
                    err.column(),
                    err.classify()
                )
            }
        })?;
        ensure!(result.schema_version == 1, "unsupported probe schema");
        Ok(result)
    }

    fn validate(&self, name: &str, peers: &BTreeSet<&str>) -> Result<()> {
        ensure!(self.node == name, "wrong probe node");
        ensure!(self.boot_branch == "main", "unexpected boot branch");
        ensure!(
            !self.instance.trim().is_empty(),
            "empty instance identifier"
        );
        ensure!(
            self.state_hash.len() == 16 && self.state_hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid state hash"
        );
        ensure!(!peers.is_empty(), "no peers configured");
        let count = peers.len() as u64;
        require!(
            self.ready
                && self.quorum
                && self.accounts_sum == 3000
                && matches!(self.role.as_str(), "Leader" | "Follower")
                && self.term > 0,
            "KV not ready, quorum lost or ledger invariant broken"
        );
        require!(
            self.active_peers == count && self.expected_peers == count,
            "expected {count} active peers, probe reports {}/{}",
            self.active_peers,
            self.expected_peers
        );
        ensure!(
            self.tcp_attempts >= self.tcp_connects
                && self.tcp_connects >= count
                && self.failed_ops >= self.proposal_failures
                && self.successful_ops >= count
                && self.tcp_connects.checked_sub(self.tcp_reconnects) == Some(count),
            "inconsistent TCP counters"
        );
        ensure!(
            self.links
                .keys()
                .map(String::as_str)
                .eq(peers.iter().copied()),
            "peer link coverage differs from topology"
        );
        let mut ids = BTreeSet::new();
        for (peer, link) in &self.links {
            require!(
                link.healthy && link.progress > 0,
                "unhealthy or unconfirmed link to {peer}"
            );
            ensure!(
                !link.id.trim().is_empty() && ids.insert(&link.id),
                "empty or duplicate link identity for {peer}"
            );
            ensure!(
                !link.peer_instance.is_empty()
                    && link.socket.peer_addr.port() == 7000
                    && link.socket.local_addr.port() != 0
                    && link.socket.inode != Some(0),
                "invalid socket evidence for {peer}"
            );
        }
        Ok(())
    }

    fn continuous_since(&self, old: &Self) -> Result<bool> {
        require!(
            self.node == old.node && self.instance == old.instance,
            "application instance changed"
        );
        let delta = self
            .tcp_reconnects
            .checked_sub(old.tcp_reconnects)
            .ok_or_else(|| Violation("reconnect counter reset".into()))?;
        require!(delta == 0, "{delta} additional reconnect(s)");
        require!(
            self.tcp_attempts == old.tcp_attempts && self.tcp_connects == old.tcp_connects,
            "connection attempts or establishments changed"
        );
        require!(
            self.failed_ops == old.failed_ops
                && self.successful_ops >= old.successful_ops
                && self.proposal_failures == old.proposal_failures,
            "new failed operation or counters reset"
        );
        require!(
            self.term >= old.term && self.commit_index >= old.commit_index,
            "term or commit index decreased"
        );
        require!(
            self.commit_index != old.commit_index || self.state_hash == old.state_hash,
            "state changed at the same commit index"
        );
        let mut active =
            self.successful_ops > old.successful_ops && self.commit_index > old.commit_index;
        ensure!(self.links.len() == old.links.len(), "link count changed");
        for (peer, link) in &self.links {
            let before = old
                .links
                .get(peer)
                .with_context(|| format!("missing prior link to {peer}"))?;
            require!(
                link.id == before.id
                    && link.socket == before.socket
                    && link.peer_instance == before.peer_instance,
                "link to {peer} replaced"
            );
            require!(
                link.progress >= before.progress,
                "progress reset for {peer}"
            );
            // drive_link allows one outstanding echo. One queued reply could
            // survive capture without a working post-restore return path.
            active &= link.progress - before.progress >= 2;
        }
        Ok(active)
    }
}

#[derive(Clone, Debug, Serialize)]
struct Traffic {
    tx_pkts: u64,
    rx_pkts: u64,
    tx_rewritten: u64,
    rx_rewritten: u64,
    tx_dropped: u64,
    rx_dropped: u64,
    tx_bytes: u64,
    rx_bytes: u64,
}

impl Traffic {
    fn progress(&self, old: &Self, translated: bool) -> Result<bool> {
        require!(
            self.tx_pkts >= old.tx_pkts
                && self.rx_pkts >= old.rx_pkts
                && self.tx_rewritten >= old.tx_rewritten
                && self.rx_rewritten >= old.rx_rewritten
                && self.tx_dropped >= old.tx_dropped
                && self.rx_dropped >= old.rx_dropped
                && self.tx_bytes >= old.tx_bytes
                && self.rx_bytes >= old.rx_bytes,
            "eBPF counter reset"
        );
        Ok(self.tx_pkts > old.tx_pkts
            && self.rx_pkts > old.rx_pkts
            && self.tx_bytes > old.tx_bytes
            && self.rx_bytes > old.rx_bytes
            && (!translated
                || (self.tx_rewritten > old.tx_rewritten && self.rx_rewritten > old.rx_rewritten)))
    }
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct Node {
    machine_id: String,
    ip: String,
    generation: u32,
    loopback_ips: Vec<String>,
    ancestral_prefixes: Vec<String>,
    tracked_flows: u32,
    tracked_listeners: u32,
    translation_errors: u64,
    parse_errors: u64,
    probe: Probe,
    traffic: BTreeMap<u32, Traffic>,
}

pub(super) type Samples = BTreeMap<String, BTreeMap<String, Node>>;
pub(super) type Deltas = BTreeMap<String, BTreeMap<String, i128>>;

fn read_node(node: NodeLiveReport, branch: &ClusterBranch, spec: &TopologySpec) -> Result<Node> {
    ensure!(!node.killed, "VM killed");
    let guest = node.status.context("missing guest status")?;
    let stats = node.flow_stats.context("missing eBPF statistics")?;
    // Preserve the failure class without copying arbitrary guest stderr
    // (which can contain private workload data) into durable reports.
    if let Some(error) = node.error {
        if node.probe_exit.is_none() {
            anyhow::bail!(if error.contains("deadline") || error.contains("timeout") {
                "probe timed out"
            } else {
                "probe execution failed"
            });
        }
        anyhow::bail!("probe emitted stderr (status {:?})", node.probe_exit);
    }
    let target = branch.nodes.get(&node.name).context("unexpected VM")?;
    let slot = spec
        .nodes
        .iter()
        .find(|n| n.name == node.name)
        .context("node outside topology")?;
    ensure!(
        node.machine_id == target.machine_id && !node.machine_id.is_empty(),
        "guest or machine identity mismatch"
    );
    ensure!(
        node.ip == target.ip
            && node.host_octet == slot.host_octet
            && node.ip == format!("{}.{}", branch.subnet_prefix, slot.host_octet)
            && guest.current_ip == node.ip
            && guest.current_prefix == branch.subnet_cidr
            && guest.self_host == u32::from(slot.host_octet)
            && guest.fork_generation == branch.generation,
        "incorrect guest address or generation"
    );
    require!(
        guest.ebpf_attached && !guest.quiesced && guest.epoch.is_empty(),
        "eBPF detached or guest still quiesced"
    );
    ensure!(
        guest.prefix_capacity > 0
            && guest.flow_capacity > 0
            && guest.listener_capacity > 0
            && guest.prefix_capacity >= guest.fork_generation
            && guest.flow_capacity >= guest.tracked_flows
            && guest.listener_capacity >= guest.tracked_listeners,
        "invalid guest capacity information"
    );
    ensure!(
        guest.loopback_ips.contains(&node.ip)
            && guest.ancestral_prefixes.len() == branch.generation as usize,
        "missing loopback pin or ancestor mapping"
    );
    require!(
        guest.translation_errors == 0 && guest.parse_errors == 0,
        "eBPF reported {} translation and {} parse errors",
        guest.translation_errors,
        guest.parse_errors
    );
    let probe = Probe::decode(node.probe_exit, node.probe_stdout.as_deref())?;
    let expected_lease = super::report::lease_ms(slot)?;
    ensure!(
        probe.lease_ms == expected_lease,
        "expected MV_LEASE_MS={expected_lease}, observed {} ms",
        probe.lease_ms
    );
    let peers: BTreeSet<_> = spec
        .nodes
        .iter()
        .filter(|n| n.name != node.name)
        .map(|n| n.name.as_str())
        .collect();
    probe.validate(&node.name, &peers)?;
    let mut traffic = BTreeMap::new();
    for p in stats.peers {
        ensure!(p.peer_host <= 255, "invalid eBPF peer host");
        let entry = Traffic {
            tx_pkts: p.tx_pkts,
            rx_pkts: p.rx_pkts,
            tx_rewritten: p.tx_rewritten,
            rx_rewritten: p.rx_rewritten,
            tx_dropped: p.tx_dropped,
            rx_dropped: p.rx_dropped,
            tx_bytes: p.tx_bytes,
            rx_bytes: p.rx_bytes,
        };
        ensure!(
            traffic.insert(p.peer_host, entry).is_none(),
            "duplicate eBPF peer statistics"
        );
    }
    traffic.retain(|host, _| {
        spec.nodes
            .iter()
            .any(|n| u32::from(n.host_octet) == *host && n.name != node.name)
    });
    for peer in spec.nodes.iter().filter(|n| n.name != node.name) {
        ensure!(
            traffic.contains_key(&u32::from(peer.host_octet)),
            "missing eBPF statistics for {}",
            peer.name
        );
        let socket = &probe.links[&peer.name].socket;
        let local = socket.local_addr.ip();
        let remote = socket.peer_addr.ip();
        ensure!(
            local.octets()[3] == node.host_octet
                && remote.octets()[3] == peer.host_octet
                && local.octets()[..3] == remote.octets()[..3]
                && guest.loopback_ips.contains(&local.to_string()),
            "wrong TCP tuple to {}",
            peer.name
        );
    }
    Ok(Node {
        machine_id: node.machine_id,
        ip: node.ip,
        generation: branch.generation,
        loopback_ips: guest.loopback_ips,
        ancestral_prefixes: guest.ancestral_prefixes,
        tracked_flows: guest.tracked_flows,
        tracked_listeners: guest.tracked_listeners,
        translation_errors: guest.translation_errors,
        parse_errors: guest.parse_errors,
        probe,
        traffic,
    })
}

pub(super) fn coverage<'a>(
    kind: &str,
    expected: impl Iterator<Item = &'a str>,
    observed: impl Iterator<Item = &'a str>,
) -> Result<()> {
    let mut wanted = BTreeSet::new();
    for id in expected {
        ensure!(wanted.insert(id), "duplicate expected {kind} {id}");
    }
    let mut seen = BTreeSet::new();
    for id in observed {
        ensure!(seen.insert(id), "duplicate {kind} {id}");
    }
    ensure!(
        !wanted.is_empty() && wanted == seen,
        "{kind} coverage: expected {wanted:?}, got {seen:?}"
    );
    Ok(())
}

pub(super) fn collect(
    reports: Result<Vec<BranchLiveReport>>,
    expected: &[String],
    live: &BTreeMap<String, ClusterBranch>,
    spec: &TopologySpec,
) -> Result<Samples> {
    let reports = reports.context("branch inspection failed")?;
    coverage(
        "branch",
        expected.iter().map(String::as_str),
        reports.iter().map(|r| r.branch.name.as_str()),
    )?;
    let mut samples = Samples::new();
    for report in reports {
        let name = report.branch.name;
        let branch = live
            .get(&name)
            .with_context(|| format!("unknown branch {name}"))?;
        ensure!(
            !branch.owner.is_empty()
                && !branch.network_id.is_empty()
                && report.branch.network_id == branch.network_id
                && report.branch.generation == branch.generation
                && report.branch.owner == branch.owner,
            "branch {name} replaced"
        );
        coverage(
            "node",
            spec.nodes.iter().map(|n| n.name.as_str()),
            report.nodes.iter().map(|n| n.name.as_str()),
        )
        .with_context(|| format!("branch {name}"))?;
        let mut nodes = BTreeMap::new();
        let mut instances = BTreeSet::new();
        for raw in report.nodes {
            let key = raw.name.clone();
            let sample = read_node(raw, branch, spec)
                .with_context(|| format!("branch {name}, node {key}"))?;
            ensure!(
                instances.insert(sample.probe.instance.clone()),
                "branch {name}: duplicate application instance for {key}"
            );
            nodes.insert(key, sample);
        }
        let leaders: Vec<_> = nodes
            .values()
            .filter(|n| n.probe.role == "Leader")
            .collect();
        require!(
            leaders.len() == 1
                && nodes
                    .values()
                    .all(|n| n.probe.leader == leaders[0].probe.node),
            "branch {name}: no single agreed KV leader"
        );
        for (node_name, node) in &nodes {
            for (peer, link) in &node.probe.links {
                require!(
                    nodes[peer].probe.instance == link.peer_instance,
                    "branch {name}: {node_name} connected to unexpected {peer} instance"
                );
            }
        }
        samples.insert(name, nodes);
    }
    Ok(samples)
}

// Baselines are keyed by destination, including children which inherit the
// *pre-capture* measurement. No cumulative reconnect sum across generations.
pub(super) fn compare(old: &Samples, new: &Samples, deltas: &mut Deltas) -> Result<bool> {
    coverage(
        "branch",
        old.keys().map(String::as_str),
        new.keys().map(String::as_str),
    )?;
    let mut active = true;
    for (branch, nodes) in new {
        let before = &old[branch];
        coverage(
            "node",
            before.keys().map(String::as_str),
            nodes.keys().map(String::as_str),
        )?;
        // A non-atomic read can straddle a commit. Wait for a complete window
        // with an agreed state on every replica before declaring progress.
        let reference = &nodes.values().next().context("missing replicas")?.probe;
        active &= nodes.values().all(|n| {
            n.probe.term == reference.term
                && n.probe.commit_index == reference.commit_index
                && n.probe.state_hash == reference.state_hash
        });
        for (name, sample) in nodes {
            let prev = &before[name];
            let delta =
                i128::from(sample.probe.tcp_reconnects) - i128::from(prev.probe.tcp_reconnects);
            deltas
                .entry(branch.clone())
                .or_default()
                .insert(name.clone(), delta);
            if sample.generation != prev.generation {
                require!(
                    sample.generation == prev.generation + 1
                        && sample.ip != prev.ip
                        && sample.machine_id != prev.machine_id
                        && sample.loopback_ips.contains(&prev.ip),
                    "{branch}/{name}: fork identity or loopback pin mismatch"
                );
            } else {
                require!(
                    sample.machine_id == prev.machine_id && sample.ip == prev.ip,
                    "{branch}/{name}: VM identity changed"
                );
            }
            active &= sample
                .probe
                .continuous_since(&prev.probe)
                .with_context(|| format!("{branch}/{name}"))?;
            for (peer, traffic) in &prev.traffic {
                let current = sample
                    .traffic
                    .get(peer)
                    .with_context(|| format!("{branch}/{name}: eBPF peer {peer} disappeared"))?;
                active &= current
                    .progress(traffic, sample.generation > 0)
                    .with_context(|| format!("{branch}/{name}, peer host {peer}"))?;
            }
        }
    }
    Ok(active)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe() -> Probe {
        Probe {
            schema_version: 1,
            node: "a".into(),
            boot_branch: "main".into(),
            instance: "boot-1".into(),
            ready: true,
            quorum: true,
            leader: "a".into(),
            role: "Leader".into(),
            term: 1,
            lease_ms: 2200,
            accounts_sum: 3000,
            commit_index: 100,
            state_hash: "0123456789abcdef".into(),
            expected_peers: 2,
            active_peers: 2,
            tcp_attempts: 6,
            tcp_connects: 5,
            tcp_reconnects: 3,
            successful_ops: 20,
            failed_ops: 4,
            proposal_failures: 0,
            links: ["b", "c"]
                .into_iter()
                .map(|name| {
                    (
                        name.into(),
                        Link {
                            id: format!("connection-{name}"),
                            progress: 10,
                            healthy: true,
                            peer_instance: format!("boot-{name}"),
                            socket: Socket {
                                local_addr: "10.64.1.10:51000".parse().unwrap(),
                                peer_addr: if name == "b" {
                                    "10.64.1.11:7000"
                                } else {
                                    "10.64.1.12:7000"
                                }
                                .parse()
                                .unwrap(),
                                inode: Some(1234),
                            },
                        },
                    )
                })
                .collect(),
        }
    }

    fn advance(p: &mut Probe) {
        p.successful_ops += 4;
        p.commit_index += 1;
        for link in p.links.values_mut() {
            link.progress += 2;
        }
    }

    #[test]
    fn zero_delta_passes_with_zero_or_inherited_reconnects() {
        for history in [0, 3] {
            let mut p = probe();
            p.tcp_reconnects = history;
            p.tcp_connects = 2 + history;
            let old = p.clone();
            advance(&mut p);
            p.validate("a", &BTreeSet::from(["b", "c"])).unwrap();
            assert!(p.continuous_since(&old).unwrap());
        }
    }

    #[test]
    fn late_reconnect_replaces_the_earlier_zero_delta() {
        use super::super::report::{Action, Step};
        let mut step = Step::new("boot", Action::Boot, "main", None, vec!["main".into()]);
        let mut node = Node {
            machine_id: "machine".into(),
            ip: "10.64.1.10".into(),
            generation: 0,
            loopback_ips: vec![],
            ancestral_prefixes: vec![],
            tracked_flows: 0,
            tracked_listeners: 0,
            translation_errors: 0,
            parse_errors: 0,
            probe: probe(),
            traffic: BTreeMap::new(),
        };
        let sample = |n| Samples::from([("main".into(), BTreeMap::from([("a".into(), n)]))]);
        step.baseline = sample(node.clone());
        step.observe(sample(node.clone())).unwrap();
        assert_eq!(step.reconnect_deltas["main"]["a"], 0);
        node.probe.tcp_reconnects += 1;
        node.probe.tcp_connects += 1;
        node.probe.tcp_attempts += 1;
        let err = step.observe(sample(node)).unwrap_err();
        assert!(err.is::<Violation>());
        assert_eq!(step.observed["main"]["a"].probe.tcp_reconnects, 4);
        assert_eq!(step.reconnect_deltas["main"]["a"], 1);
    }

    #[test]
    fn reconnect_and_counter_reset_are_distinct_failures() {
        let old = probe();
        for (value, expected) in [(4, "additional reconnect"), (0, "reset")] {
            let mut p = old.clone();
            advance(&mut p);
            p.tcp_reconnects = value;
            assert!(
                p.continuous_since(&old)
                    .unwrap_err()
                    .to_string()
                    .contains(expected)
            );
        }
    }

    #[test]
    fn restart_replacement_or_hidden_attempt_fails() {
        let old = probe();
        let mut p = old.clone();
        advance(&mut p);
        for modification in 0..8 {
            let mut altered = p.clone();
            match modification {
                0 => altered.instance = "boot-2".into(),
                1 => altered.links.get_mut("b").unwrap().id = "new".into(),
                2 => altered.tcp_attempts += 1,
                3 => altered.tcp_connects += 1,
                4 => altered.failed_ops += 1,
                5 => altered.links.get_mut("b").unwrap().socket.inode = Some(777),
                6 => altered.links.get_mut("c").unwrap().peer_instance = "other".into(),
                _ => altered.successful_ops = 0,
            }
            assert!(altered.continuous_since(&old).is_err());
        }
    }

    #[test]
    fn disconnected_workload_cannot_pass_with_zero_reconnects() {
        let mut p = probe();
        p.tcp_reconnects = 0;
        p.tcp_connects = 2;
        p.active_peers = 1;
        assert!(p.validate("a", &BTreeSet::from(["b", "c"])).is_err());
        p.active_peers = 2;
        p.links.get_mut("b").unwrap().healthy = false;
        assert!(p.validate("a", &BTreeSet::from(["b", "c"])).is_err());
    }

    #[test]
    fn every_link_needs_fresh_application_progress() {
        let old = probe();
        let mut p = old.clone();
        assert!(!p.continuous_since(&old).unwrap());
        advance(&mut p);
        p.commit_index = old.commit_index;
        assert!(
            !p.continuous_since(&old).unwrap(),
            "echo alone is insufficient"
        );
        p.commit_index += 1;
        p.links.get_mut("b").unwrap().progress -= 1;
        assert!(!p.continuous_since(&old).unwrap());
        p.links.get_mut("b").unwrap().progress = 0;
        assert!(p.continuous_since(&old).is_err());
    }

    #[test]
    fn missing_unexpected_and_duplicate_coverage_are_rejected() {
        for kind in ["branch", "node", "Point"] {
            for seen in [vec![], vec!["a"], vec!["a", "b", "c"], vec!["b", "b", "a"]] {
                assert!(coverage(kind, ["a", "b"].into_iter(), seen.into_iter()).is_err());
            }
            coverage(kind, ["a", "b"].into_iter(), ["b", "a"].into_iter()).unwrap();
        }
        assert!(compare(&Samples::new(), &Samples::new(), &mut Deltas::new()).is_err());
    }

    #[test]
    fn ebpf_progress_requires_both_directions_and_live_rewrites() {
        let old = Traffic {
            tx_pkts: 20,
            rx_pkts: 20,
            tx_bytes: 2000,
            rx_bytes: 2000,
            tx_dropped: 0,
            rx_dropped: 0,
            tx_rewritten: 5,
            rx_rewritten: 5,
        };
        let mut sample = old.clone();
        sample.tx_pkts += 1;
        assert!(!sample.progress(&old, false).unwrap());
        sample.rx_pkts += 1;
        assert!(!sample.progress(&old, false).unwrap());
        sample.tx_bytes += 100;
        sample.rx_bytes += 100;
        assert!(sample.progress(&old, false).unwrap());
        assert!(!sample.progress(&old, true).unwrap());
        sample.tx_rewritten += 1;
        sample.rx_rewritten += 1;
        assert!(sample.progress(&old, true).unwrap());
        sample.rx_bytes = 0;
        assert!(sample.progress(&old, true).is_err());
    }

    #[test]
    fn failed_inspection_does_not_produce_a_sample() {
        let spec = TopologySpec::from_file(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples/kv-cluster.toml")
                .as_path(),
        )
        .unwrap();
        let names = vec!["main".to_owned()];
        let failure = Err(anyhow::anyhow!("inspection timed out"));
        let error = collect(failure, &names, &BTreeMap::new(), &spec).unwrap_err();
        assert!(format!("{error:#}").contains("timed out"));
        assert!(collect(Ok(vec![]), &names, &BTreeMap::new(), &spec).is_err());
    }

    #[test]
    fn guest_and_bpf_evidence_is_mandatory_for_every_node() {
        let mut spec = TopologySpec::from_file(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples/kv-cluster.toml")
                .as_path(),
        )
        .unwrap();
        for (node, name) in spec.nodes.iter_mut().zip(["a", "b", "c"]) {
            node.name = name.to_owned();
        }
        let branch = ClusterBranch {
            name: "main".into(),
            parent_branch: None,
            parent_snapshot: None,
            generation: 0,
            network_id: "test-net".into(),
            subnet_cidr: "10.64.1.0/24".into(),
            subnet_prefix: "10.64.1".into(),
            created_at: chrono::Utc::now(),
            owner: "run".into(),
            network_ready_ms: Some(1),
            fork_duration_ms: Some(2),
            active_chaos: vec![],
            hibernated: false,
            hibernated_epoch: None,
            hibernated_at: None,
            last_active_at: None,
            capture_depth: 0,
            restored_cut: None,
            nodes: spec
                .nodes
                .iter()
                .map(|n| {
                    (
                        n.name.clone(),
                        multiverse_core::BranchNode {
                            name: n.name.clone(),
                            machine_id: format!("test-{}", n.name),
                            boot_disk_id: format!("boot-{}", n.name),
                            host_octet: n.host_octet,
                            ip: format!("10.64.1.{}", n.host_octet),
                            known_as: vec![],
                            killed: false,
                        },
                    )
                })
                .collect(),
        };
        let mut raw = NodeLiveReport {
            name: "a".into(),
            machine_id: "test-a".into(),
            ip: "10.64.1.10".into(),
            host_octet: 10,
            killed: false,
            hibernated: false,
            status: Some(Default::default()),
            flow_stats: Some(Default::default()),
            probe_exit: Some(0),
            probe_stdout: Some(serde_json::to_string(&probe()).unwrap()),
            error: None,
        };
        let guest = raw.status.as_mut().unwrap();
        guest.self_host = 10;
        guest.ebpf_attached = true;
        guest.current_ip = raw.ip.clone();
        guest.current_prefix = branch.subnet_cidr.clone();
        guest.loopback_ips.push(raw.ip.clone());
        guest.prefix_capacity = 4;
        guest.flow_capacity = 128;
        guest.listener_capacity = 16;
        let stats = &mut raw.flow_stats.as_mut().unwrap().peers;
        for host in [11, 12] {
            stats.push(Default::default());
            let peer = stats.last_mut().unwrap();
            peer.peer_host = host;
            peer.tx_pkts = 2;
            peer.rx_pkts = 2;
            peer.tx_bytes = 100;
            peer.rx_bytes = 100;
        }
        read_node(raw.clone(), &branch, &spec).unwrap();
        for fault in 0..11 {
            let mut bad = raw.clone();
            match fault {
                0 => bad.status = None,
                1 => bad.flow_stats = None,
                2 => bad.flow_stats.as_mut().unwrap().peers.truncate(1),
                3 => bad.flow_stats.as_mut().unwrap().peers[1].peer_host = 11,
                4 => bad.status.as_mut().unwrap().translation_errors = 1,
                5 => bad.status.as_mut().unwrap().ebpf_attached = false,
                6 => bad.status.as_mut().unwrap().quiesced = true,
                7 => bad.probe_stdout = None,
                8 => bad.machine_id = "other".into(),
                9 => {
                    let mut wrong = probe();
                    wrong.lease_ms = 5000;
                    bad.probe_stdout = Some(serde_json::to_string(&wrong).unwrap());
                }
                _ => {
                    bad.probe_exit = None;
                    bad.error = Some("probe deadline exceeded".into());
                }
            }
            assert!(
                read_node(bad, &branch, &spec).is_err(),
                "accepted fault {fault}"
            );
        }
        let partial = BranchLiveReport {
            branch: branch.clone(),
            nodes: vec![raw],
        };
        assert!(
            collect(
                Ok(vec![partial]),
                &["main".into()],
                &BTreeMap::from([("main".into(), branch)]),
                &spec
            )
            .is_err()
        );
    }

    #[test]
    fn missing_output_invalid_exit_and_malformed_json_fail() {
        let json = serde_json::to_string(&probe()).unwrap();
        for (code, out) in [
            (None, Some(json.as_str())),
            (Some(2), Some(json.as_str())),
            (Some(0), None),
            (Some(0), Some(" ")),
            (Some(0), Some("{")),
        ] {
            assert!(Probe::decode(code, out).is_err());
        }
        Probe::decode(Some(0), Some(&json)).unwrap();
        let link = serde_json::to_string(&probe().links["b"]).unwrap();
        let duplicate = json.replace("\"links\":{", &format!("\"links\":{{\"b\":{link},"));
        assert!(Probe::decode(Some(0), Some(&duplicate)).is_err());
        for bad in [
            "",
            "\"tcp_reconnects\":-1,",
            "\"tcp_reconnects\":null,",
            "\"tcp_reconnects\":\"0\",",
            "\"tcp_reconnects\":1.5,",
        ] {
            let partial = json.replace("\"tcp_reconnects\":3,", bad);
            assert!(Probe::decode(Some(0), Some(&partial)).is_err());
        }
    }
}
