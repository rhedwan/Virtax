//! Is a set of per-machine Points one consistent instant of the cluster?
//!
//! Every guest's eBPF hooks keep a ledger of each TCP connection to another
//! member, in TCP sequence space: the highest byte and ACK it sent, and the
//! highest it received. A packet can reach a receiver only after it left its
//! sender, so in any real instant a receiver never holds more than its
//! sender emitted. Points that break this for any connection describe a
//! state that never existed: the receiver's copy holds bytes or ACKs that the
//! sender's copy has not produced. In a fork the sender then produces
//! different bytes for the same sequence numbers, or the receiver discards
//! data it believes was delivered.
//!
//! This module checks that rule for every connection, both directions, and
//! for ACKs as well as data. It does not depend on how the Points were taken.
use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

pub const SND: u32 = 1 << 0;
pub const RCV: u32 = 1 << 1;
pub const ACK_OUT: u32 = 1 << 2;
pub const ACK_IN: u32 = 1 << 3;
pub const FIN_OUT: u32 = 1 << 4;
pub const FIN_IN: u32 = 1 << 5;
pub const RST: u32 = 1 << 6;
pub const SYN_OUT: u32 = 1 << 7;
pub const SYN_IN: u32 = 1 << 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub peer_host: u8,
    pub local_port: u16,
    pub remote_port: u16,
    pub snd_hi: u32,
    pub rcv_hi: u32,
    pub ack_out: u32,
    pub ack_in: u32,
    pub tx_segs: u32,
    pub rx_segs: u32,
    pub flags: u32,
    /// Sequence number of the pure SYN that opened the entry, when one was seen.
    #[serde(default)]
    pub syn_seq: u32,
}

/// Both ends saw the SYN that opened their entry, and it was not the same
/// SYN: the four-tuple was reused, and these are two different connections.
fn incarnations_differ(a: &Entry, b: &Entry) -> bool {
    let opened = |x: &Entry, y: &Entry| {
        x.flags & SYN_OUT != 0 && y.flags & SYN_IN != 0 && x.syn_seq != y.syn_seq
    };
    opened(a, b) || opened(b, a)
}

/// One machine's ledger as its Point holds it.
#[derive(Clone, Debug, Default)]
pub struct NodeLedger {
    pub name: String,
    pub host: u8,
    pub digest: String,
    pub errors: u64,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// The receiver holds bytes its sender's Point has not sent.
    OrphanData,
    /// The receiver holds an ACK its peer's Point has not sent.
    OrphanAck,
    /// The receiver heard from a connection its peer's Point has no record of.
    OrphanConnection,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Violation {
    pub kind: Kind,
    pub receiver: String,
    pub receiver_port: u16,
    pub sender: String,
    pub sender_port: u16,
    /// What the receiver holds, in sequence space.
    pub received: u32,
    /// What the sender had sent, in sequence space. Zero when it has no record.
    pub sent: u32,
    /// How far the receiver is ahead, in bytes (data) or acknowledged bytes (ACK).
    pub ahead: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CutProof {
    /// How the Points were taken: running, paused or apart (a control).
    pub mode: String,
    pub consistent: bool,
    /// Connections whose two ends are both in the cut.
    pub connections: u32,
    /// Mirrored connections where both hooks observed the same opening SYN.
    #[serde(default)]
    pub matched_syn: u32,
    /// Entries whose peer has none: closed on the peer, or never answered.
    pub one_sided: u32,
    /// Entries to addresses outside the branch, which no Point here can vouch for.
    pub external: u32,
    /// Bytes sent before the cut and not yet received. TCP sends them again.
    pub in_flight_bytes: u64,
    pub violations: Vec<Violation>,
    /// Why the cut could not be checked, such as a full ledger.
    #[serde(default)]
    pub unverifiable: Vec<String>,
    /// Ledger digest of each machine at the cut. A fork compares the digest
    /// it restored against this before its gate opens to traffic.
    pub digests: BTreeMap<String, String>,
    /// Every ledger read again after its capture matched the reading before.
    pub sealed: bool,
}

/// `a` comes after `b` in 32-bit TCP sequence space.
pub fn after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

pub fn check(mode: &str, nodes: &[NodeLedger]) -> CutProof {
    let hosts: HashMap<u8, &str> = nodes.iter().map(|n| (n.host, n.name.as_str())).collect();
    let mut index: HashMap<(u8, u8, u16, u16), &Entry> = HashMap::new();
    for n in nodes {
        for e in &n.entries {
            index.insert((n.host, e.peer_host, e.local_port, e.remote_port), e);
        }
    }
    let mut proof = CutProof {
        mode: mode.into(),
        digests: nodes
            .iter()
            .map(|n| (n.name.clone(), n.digest.clone()))
            .collect(),
        ..Default::default()
    };
    for n in nodes {
        if n.errors != 0 {
            proof
                .unverifiable
                .push(format!("{}: {} ledger insertions failed", n.name, n.errors));
        }
        for r in &n.entries {
            let Some(&peer) = hosts.get(&r.peer_host).filter(|_| r.peer_host != n.host) else {
                proof.external += 1;
                continue;
            };
            let violation = |kind, received, sent: u32| Violation {
                kind,
                receiver: n.name.clone(),
                receiver_port: r.local_port,
                sender: peer.into(),
                sender_port: r.remote_port,
                received,
                sent,
                ahead: received.wrapping_sub(sent),
            };
            // `r` is the receiving end of the direction peer -> n.
            let Some(s) = index
                .get(&(r.peer_host, n.host, r.remote_port, r.local_port))
                .filter(|s| !incarnations_differ(r, s))
            else {
                proof.one_sided += 1;
                if r.flags & (FIN_IN | FIN_OUT | RST) == 0 && r.flags & (RCV | ACK_IN) != 0 {
                    proof
                        .violations
                        .push(violation(Kind::OrphanConnection, r.rcv_hi, 0));
                }
                continue;
            };
            if (n.host, r.local_port) < (r.peer_host, r.remote_port) {
                proof.connections += 1;
                // incarnations_differ already excluded mismatched initial sequences.
                if (r.flags & SYN_OUT != 0 && s.flags & SYN_IN != 0)
                    || (s.flags & SYN_OUT != 0 && r.flags & SYN_IN != 0)
                {
                    proof.matched_syn += 1;
                }
            }
            if r.flags & RCV != 0 {
                if s.flags & SND == 0 || after(r.rcv_hi, s.snd_hi) {
                    let sent = if s.flags & SND == 0 { 0 } else { s.snd_hi };
                    proof
                        .violations
                        .push(violation(Kind::OrphanData, r.rcv_hi, sent));
                } else {
                    proof.in_flight_bytes += u64::from(s.snd_hi.wrapping_sub(r.rcv_hi));
                }
            }
            if r.flags & ACK_IN != 0 && (s.flags & ACK_OUT == 0 || after(r.ack_in, s.ack_out)) {
                let sent = if s.flags & ACK_OUT == 0 { 0 } else { s.ack_out };
                proof
                    .violations
                    .push(violation(Kind::OrphanAck, r.ack_in, sent));
            }
        }
    }
    proof.violations.sort_by(|a, b| {
        (&a.receiver, a.receiver_port, &a.sender, a.kind as u8).cmp(&(
            &b.receiver,
            b.receiver_port,
            &b.sender,
            b.kind as u8,
        ))
    });
    proof.consistent = proof.violations.is_empty() && proof.unverifiable.is_empty();
    proof
}

impl CutProof {
    pub fn summary(&self) -> String {
        if self.consistent {
            format!(
                "consistent: {} connections checked, {} bytes in flight at the cut",
                self.connections, self.in_flight_bytes
            )
        } else if let Some(v) = self.violations.first() {
            format!(
                "INCONSISTENT: {} violations; first: {} port {} holds {} bytes {} that {} port {} had not sent",
                self.violations.len(),
                v.receiver,
                v.receiver_port,
                v.ahead,
                match v.kind {
                    Kind::OrphanData => "of data",
                    Kind::OrphanAck => "of ACKs",
                    Kind::OrphanConnection => "from a connection",
                },
                v.sender,
                v.sender_port
            )
        } else {
            format!("UNVERIFIABLE: {}", self.unverifiable.join("; "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, host: u8, entries: Vec<Entry>) -> NodeLedger {
        NodeLedger {
            name: name.into(),
            host,
            digest: format!("d-{name}"),
            errors: 0,
            entries,
        }
    }

    // One established connection a:40000 <-> b:5432. Each side has sent
    // `sent` bytes past ISN 1000 and received `got`; ACKs follow what arrived.
    fn side(peer: u8, l: u16, r: u16, sent: u32, got: u32) -> Entry {
        Entry {
            peer_host: peer,
            local_port: l,
            remote_port: r,
            snd_hi: 1000 + sent,
            rcv_hi: 1000 + got,
            ack_out: 1000 + got,
            ack_in: 1000 + sent.min(got + 1_000_000),
            tx_segs: 1,
            rx_segs: 1,
            flags: SND | RCV | ACK_OUT | ACK_IN,
            syn_seq: 0,
        }
    }

    #[test]
    fn matching_ends_with_bytes_in_flight_are_consistent() {
        // a sent 500, b got 300: 200 in flight. b sent 100, a got 100.
        let mut a = side(11, 40000, 5432, 500, 100);
        a.ack_in = 1300;
        let mut b = side(10, 5432, 40000, 100, 300);
        b.ack_in = 1100;
        let proof = check("running", &[node("a", 10, vec![a]), node("b", 11, vec![b])]);
        assert!(proof.consistent, "{proof:?}");
        assert_eq!(proof.connections, 1);
        assert_eq!(proof.in_flight_bytes, 200);
        assert_eq!(proof.digests["a"], "d-a");
    }

    #[test]
    fn opening_coverage_requires_matching_syn_on_both_ends() {
        let mut client = side(11, 40000, 2380, 0, 0);
        let mut server = side(10, 2380, 40000, 0, 0);
        let proof = |a, b| check("paused", &[node("a", 10, vec![a]), node("b", 11, vec![b])]);
        client.flags |= SYN_OUT;
        client.syn_seq = 123;
        assert_eq!(proof(client, server).matched_syn, 0);
        server.flags |= SYN_IN;
        server.syn_seq = 123;
        assert_eq!(proof(client, server).matched_syn, 1);
        server.syn_seq += 1;
        let reused = proof(client, server);
        assert_eq!(reused.matched_syn, 0);
        assert!(!reused.consistent);
    }

    #[test]
    fn receiver_ahead_of_sender_is_orphan_data() {
        // b's Point has 900 bytes from a; a's Point sent only 500.
        let a = side(11, 40000, 5432, 500, 0);
        let mut b = side(10, 5432, 40000, 0, 900);
        b.ack_in = 1000;
        let mut a2 = a;
        a2.ack_in = 1000;
        let proof = check("apart", &[node("a", 10, vec![a2]), node("b", 11, vec![b])]);
        assert!(!proof.consistent);
        let v = &proof.violations[0];
        assert_eq!(v.kind, Kind::OrphanData);
        assert_eq!((v.receiver.as_str(), v.sender.as_str()), ("b", "a"));
        assert_eq!(v.ahead, 400);
        assert!(proof.summary().contains("400 bytes of data"));
    }

    #[test]
    fn ack_the_peer_never_sent_is_orphan_ack() {
        // a believes b acknowledged 800 bytes; b's Point acknowledged 500.
        let mut a = side(11, 40000, 5432, 800, 0);
        a.ack_in = 1800;
        let mut b = side(10, 5432, 40000, 0, 500);
        b.ack_out = 1500;
        b.ack_in = 1000;
        let proof = check("apart", &[node("a", 10, vec![a]), node("b", 11, vec![b])]);
        assert_eq!(
            proof
                .violations
                .iter()
                .map(|v| (v.kind, v.ahead))
                .collect::<Vec<_>>(),
            vec![(Kind::OrphanAck, 300)]
        );
    }

    #[test]
    fn sequence_space_wraps() {
        assert!(after(5, u32::MAX - 5));
        assert!(!after(u32::MAX - 5, 5));
        let mut a = side(11, 1, 2, 0, 0);
        a.snd_hi = 10;
        let mut b = side(10, 2, 1, 0, 0);
        b.rcv_hi = u32::MAX - 10;
        b.flags = RCV;
        a.flags = SND;
        let proof = check("running", &[node("a", 10, vec![a]), node("b", 11, vec![b])]);
        assert!(proof.consistent);
        assert_eq!(proof.in_flight_bytes, 21);
    }

    #[test]
    fn one_sided_entries() {
        // Heard from a peer that has no record and never closed: orphan.
        let mut heard = side(11, 5432, 40000, 0, 10);
        heard.flags = RCV | ACK_OUT;
        let proof = check(
            "apart",
            &[node("a", 10, vec![heard]), node("b", 11, vec![])],
        );
        assert_eq!(proof.violations[0].kind, Kind::OrphanConnection);
        // Closed with a FIN, or only ever sent to (a SYN in flight): fine.
        let mut closed = heard;
        closed.flags |= FIN_IN;
        let mut syn = side(11, 40001, 5432, 1, 0);
        syn.flags = SND;
        let proof = check(
            "running",
            &[node("a", 10, vec![closed, syn]), node("b", 11, vec![])],
        );
        assert!(proof.consistent);
        assert_eq!(proof.one_sided, 2);
    }

    #[test]
    fn a_reused_tuple_is_not_compared_with_the_old_connection() {
        // a reopened 40000 -> 5432 with a new SYN; b still has the old,
        // closed connection, whose sequence numbers are far ahead.
        let mut new = side(11, 40000, 5432, 1, 0);
        new.flags = SND | SYN_OUT;
        new.syn_seq = 7;
        let mut old = side(10, 5432, 40000, 0, 900_000);
        old.flags = RCV | ACK_OUT | FIN_IN | SYN_IN;
        old.syn_seq = 4_000_000;
        let proof = check(
            "paused",
            &[node("a", 10, vec![new]), node("b", 11, vec![old])],
        );
        assert!(proof.consistent, "{proof:?}");
        assert_eq!((proof.connections, proof.one_sided), (0, 2));
        // The same SYN on both ends is the same connection, and is checked.
        old.syn_seq = 7;
        old.flags &= !FIN_IN;
        let proof = check(
            "paused",
            &[node("a", 10, vec![new]), node("b", 11, vec![old])],
        );
        assert!(!proof.consistent);
    }

    #[test]
    fn external_peers_and_full_ledgers() {
        let to_gateway = side(1, 40000, 53, 10, 10);
        let mut a = node("a", 10, vec![to_gateway]);
        let proof = check("running", std::slice::from_ref(&a));
        assert!(proof.consistent);
        assert_eq!(proof.external, 1);
        a.errors = 3;
        let proof = check("running", &[a]);
        assert!(!proof.consistent && proof.violations.is_empty());
        assert!(proof.summary().starts_with("UNVERIFIABLE"));
    }
}
