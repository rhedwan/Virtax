//! The two shipped demos publish session counters in their readiness probes.
//! A cached "ready" bit alone cannot authorize retiring a previous branch.
use crate::TopologySpec;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    schema_version: u8,
    node: String,
    instance: String,
    ready: bool,
    expected_peers: usize,
    active_peers: usize,
    tcp_attempts: u64,
    tcp_connects: u64,
    tcp_reconnects: u64,
    links: BTreeMap<String, Link>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Link {
    id: String,
    progress: u64,
    healthy: bool,
    socket: Socket,
    peer_instance: Option<String>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
struct Socket {
    local_addr: std::net::SocketAddrV4,
    peer_addr: std::net::SocketAddrV4,
    inode: u64,
}

impl Session {
    pub fn validate(&self, node: &str, spec: &TopologySpec) -> Result<()> {
        let peers: BTreeSet<_> = spec
            .nodes
            .iter()
            .map(|n| &n.name)
            .filter(|name| name.as_str() != node)
            .collect();
        ensure!(
            self.schema_version == 1
                && self.node == node
                && self.ready
                && !self.instance.is_empty()
                && !peers.is_empty()
                && self.expected_peers == peers.len()
                && self.active_peers == peers.len()
                && self.tcp_attempts >= self.tcp_connects
                && self.tcp_connects >= peers.len() as u64
                && self.links.keys().collect::<BTreeSet<_>>() == peers
                && self
                    .links
                    .values()
                    .all(|l| l.healthy && !l.id.is_empty() && l.socket.inode > 0),
            "incomplete {} session probe",
            node
        );
        Ok(())
    }
    pub fn compare(&self, prev: &Self, progress: bool) -> Result<()> {
        ensure!(
            self.instance == prev.instance
                && self.node == prev.node
                && self.tcp_attempts == prev.tcp_attempts
                && self.tcp_connects == prev.tcp_connects
                && self.tcp_reconnects == prev.tcp_reconnects
                && self.links.len() == prev.links.len(),
            "process or TCP counters changed for {}",
            self.node
        );
        for (name, old) in &prev.links {
            ensure!(
                self.links.get(name).is_some_and(|l| l.id == old.id
                    && l.socket == old.socket
                    && l.peer_instance == old.peer_instance
                    && l.progress >= old.progress
                    && (!progress || l.progress - old.progress >= 2)),
                "session changed or no fresh progress on {} -> {name}",
                self.node
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_ready_or_reconnected_cannot_retire_a_branch() {
        let s: Session = serde_json::from_str(
            r#"{"schema_version":1,"node":"a","instance":"boot","ready":true,
        "expected_peers":1,"active_peers":1,"tcp_attempts":1,"tcp_connects":1,"tcp_reconnects":0,
        "links":{"b":{"id":"s","progress":2,"healthy":true,"socket":{"inode":7,
        "local_addr":"10.0.0.1:1000","peer_addr":"10.0.0.2:8000"}}}}"#,
        )
        .unwrap();
        assert!(s.compare(&s, true).is_err());
        let mut next = s.clone();
        next.links.get_mut("b").unwrap().progress += 1;
        assert!(next.compare(&s, true).is_err());
        next.links.get_mut("b").unwrap().progress += 1;
        next.compare(&s, true).unwrap();
        next.tcp_attempts += 1;
        assert!(next.compare(&s, true).is_err());
        next.tcp_attempts -= 1;
        next.links.get_mut("b").unwrap().socket.inode += 1;
        assert!(next.compare(&s, false).is_err());
    }
}
