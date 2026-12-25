use std::ffi::CString;

use crate::lease::check_capacity;
use crate::proc_net::SocketSnapshot;
use anyhow::{Context, Result, anyhow, ensure};
use aya::Ebpf;
use aya::maps::{Array, HashMap};
use aya::programs::{LinkOrder, SchedClassifier, TcAttach, TcAttachType};
use multiverse_ebpf::{
    ChaosKey, ChaosRule, CutEntry, FLOW_CAPACITY, FlowKey, FlowVal, LEDGER_FIN_IN, LEDGER_FIN_OUT,
    LEDGER_RST, LISTENER_CAPACITY, ListenKey, MULTIVERSE_TC_ELF, MvConfig, PeerStats,
};

pub struct BpfEngine {
    ebpf: Ebpf,
    ifname: CString,
}

const HOOKS: [(&str, TcAttachType); 2] = [
    ("mv_tc_egress", TcAttachType::Egress),
    ("mv_tc_ingress", TcAttachType::Ingress),
];

impl BpfEngine {
    pub fn load_and_attach(ifname: &str) -> Result<Self> {
        let mut ebpf = Ebpf::load(MULTIVERSE_TC_ELF).context("Ebpf::load(MULTIVERSE_TC_ELF)")?;
        let cif = CString::new(ifname).context("invalid interface name")?;
        for (name, attach_type) in HOOKS {
            let program: &mut SchedClassifier = ebpf
                .program_mut(name)
                .with_context(|| format!("missing {name}"))?
                .try_into()?;
            program.load().with_context(|| format!("load {name}"))?;
            program
                .attach(
                    cif.as_c_str(),
                    TcAttach::Tcx {
                        attach_type,
                        order: LinkOrder::default(),
                    },
                )
                .with_context(|| format!("attach {name} to {ifname} (requires TCX)"))?;
        }
        let engine = Self { ebpf, ifname: cif };
        engine.verify_attachments()?;
        Ok(engine)
    }

    /// A map FD remains usable after an interface is replaced. Query the live
    /// hooks by name so stale FDs and earlier terminating classifiers cannot
    /// produce a positive barrier acknowledgement.
    pub fn verify_attachments(&self) -> Result<()> {
        for (name, direction) in HOOKS {
            let expected = self
                .ebpf
                .program(name)
                .context("missing classifier")?
                .info()?
                .id();
            let (_, programs) = SchedClassifier::query_tcx(self.ifname.as_c_str(), direction)
                .with_context(|| format!("query live {direction:?} classifier"))?;
            ensure!(
                programs.first().is_some_and(|p| p.id() == expected),
                "{name} (id {expected}) does not run first on {:?}",
                self.ifname
            );
        }
        Ok(())
    }

    pub fn set_config(&mut self, cfg: MvConfig) -> Result<()> {
        let mut map: Array<_, MvConfig> = Array::try_from(
            self.ebpf
                .map_mut("CONFIG_MAP")
                .ok_or_else(|| anyhow!("CONFIG_MAP missing"))?,
        )?;
        map.set(0, &cfg, 0)?;
        self.verify_config(cfg)
    }

    pub fn verify_config(&self, expected: MvConfig) -> Result<()> {
        let map: Array<_, MvConfig> =
            Array::try_from(self.ebpf.map("CONFIG_MAP").context("CONFIG_MAP missing")?)?;
        ensure!(
            map.get(&0, 0)? == expected,
            "eBPF CONFIG_MAP readback mismatch"
        );
        Ok(())
    }

    pub fn error_counts(&self) -> Result<(u64, u64)> {
        let map: Array<_, u64> = Array::try_from(
            self.ebpf
                .map("ERROR_COUNTS")
                .context("ERROR_COUNTS missing")?,
        )?;
        Ok((map.get(&0, 0)?, map.get(&1, 0)?))
    }

    pub fn verify_prefixes(&self, prefixes: &std::collections::BTreeSet<u32>) -> Result<()> {
        let map: HashMap<_, u32, u32> = HashMap::try_from(
            self.ebpf
                .map("ANCESTRAL_PREFIXES")
                .context("ANCESTRAL_PREFIXES missing")?,
        )?;
        let actual = map
            .keys()
            .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
        ensure!(actual == *prefixes, "ANCESTRAL_PREFIXES readback mismatch");
        Ok(())
    }

    pub fn add_ancestral_prefix(&mut self, prefix_be: u32, generation: u32) -> Result<()> {
        let mut map: HashMap<_, u32, u32> = HashMap::try_from(
            self.ebpf
                .map_mut("ANCESTRAL_PREFIXES")
                .ok_or_else(|| anyhow!("ANCESTRAL_PREFIXES missing"))?,
        )?;
        map.insert(&prefix_be, &generation, 0)?;
        ensure!(
            map.get(&prefix_be, 0)? == generation,
            "prefix insertion readback mismatch"
        );
        Ok(())
    }

    /// Called behind the bidirectional gate. Reclaim stale keys, retain live
    /// ancestral mappings, and verify every entry before acknowledging.
    pub fn seed_sockets(&mut self, snap: &SocketSnapshot) -> Result<(u32, u32)> {
        check_capacity("FLOW_MAP", snap.flows.len(), FLOW_CAPACITY).map_err(anyhow::Error::msg)?;
        check_capacity("LISTEN_MAP", snap.listeners.len(), LISTENER_CAPACITY)
            .map_err(anyhow::Error::msg)?;
        macro_rules! sync_table {
            ($name:literal, $key:ty, $value:ty, $entries:expr) => {{
                let mut map: HashMap<_, $key, $value> = HashMap::try_from(
                    self.ebpf
                        .map_mut($name)
                        .context(concat!($name, " missing"))?,
                )?;
                let keys = map.keys().collect::<Result<Vec<_>, _>>()?;
                for key in keys {
                    if !$entries.contains_key(&key) {
                        map.remove(&key)
                            .context(concat!($name, " stale key removal"))?;
                    }
                }
                for (key, value) in &$entries {
                    map.insert(key, value, 0)
                        .context(concat!($name, " insert"))?;
                    ensure!(
                        map.get(key, 0)? == *value,
                        concat!($name, " readback mismatch")
                    );
                }
            }};
        }
        sync_table!("FLOW_MAP", FlowKey, FlowVal, snap.flows);
        sync_table!("LISTEN_MAP", ListenKey, u32, snap.listeners);
        Ok((snap.flows.len() as u32, snap.listeners.len() as u32))
    }

    pub fn set_chaos_rules(
        &mut self,
        rules: &[(ChaosKey, ChaosRule)],
        replace: bool,
    ) -> Result<u32> {
        if replace {
            self.clear_chaos()?;
        }
        let mut map: HashMap<_, ChaosKey, ChaosRule> = HashMap::try_from(
            self.ebpf
                .map_mut("CHAOS_MAP")
                .ok_or_else(|| anyhow!("CHAOS_MAP missing"))?,
        )?;
        for (k, v) in rules {
            map.insert(k, v, 0)?;
        }
        let total = map.keys().collect::<Result<Vec<_>, _>>()?.len() as u32;
        Ok(total)
    }

    pub fn clear_chaos(&mut self) -> Result<()> {
        let mut map: HashMap<_, ChaosKey, ChaosRule> = HashMap::try_from(
            self.ebpf
                .map_mut("CHAOS_MAP")
                .ok_or_else(|| anyhow!("CHAOS_MAP missing"))?,
        )?;
        let keys: Vec<ChaosKey> = map.keys().collect::<Result<_, _>>()?;
        for k in keys {
            map.remove(&k)?;
        }
        Ok(())
    }

    pub fn flow_and_listener_counts(&self) -> Result<(u32, u32)> {
        let flows: HashMap<_, FlowKey, FlowVal> =
            HashMap::try_from(self.ebpf.map("FLOW_MAP").context("FLOW_MAP missing")?)?;
        let listeners: HashMap<_, ListenKey, u32> =
            HashMap::try_from(self.ebpf.map("LISTEN_MAP").context("LISTEN_MAP missing")?)?;
        let nf = flows.keys().try_fold(0u32, |n, k| k.map(|_| n + 1))?;
        let nl = listeners.keys().try_fold(0u32, |n, k| k.map(|_| n + 1))?;
        Ok((nf, nl))
    }

    pub fn read_stats(&self) -> Result<Vec<(u32, PeerStats)>> {
        let map: HashMap<_, u32, PeerStats> = HashMap::try_from(
            self.ebpf
                .map("STATS_MAP")
                .ok_or_else(|| anyhow!("STATS_MAP missing"))?,
        )?;
        let mut out = Vec::new();
        for item in map.iter() {
            out.push(item?);
        }
        out.sort_by_key(|(p, _)| *p);
        Ok(out)
    }

    /// Every TCP connection the ledger tracks, sorted by key.
    pub fn read_ledger(&self) -> Result<Vec<(FlowKey, CutEntry)>> {
        let map: HashMap<_, FlowKey, CutEntry> =
            HashMap::try_from(self.ebpf.map("CUT_LEDGER").context("CUT_LEDGER missing")?)?;
        let mut out = map.iter().collect::<Result<Vec<_>, _>>()?;
        out.sort_by_key(|(k, _)| ledger_order(k));
        Ok(out)
    }

    pub fn ledger_errors(&self) -> Result<u64> {
        let map: Array<_, u64> = Array::try_from(
            self.ebpf
                .map("LEDGER_ERRORS")
                .context("LEDGER_ERRORS missing")?,
        )?;
        Ok(map.get(&0, 0)?)
    }

    /// Called behind the closed gate. Forget connections that this guest no
    /// longer has a socket for and that ended with a FIN each way or a reset.
    /// A connection that went quiet without either keeps its entry, so its
    /// peer's record can still be checked against it.
    pub fn prune_ledger(&mut self, live: &std::collections::HashSet<FlowKey>) -> Result<u32> {
        let mut map: HashMap<_, FlowKey, CutEntry> = HashMap::try_from(
            self.ebpf
                .map_mut("CUT_LEDGER")
                .context("CUT_LEDGER missing")?,
        )?;
        let ended = map
            .iter()
            .filter_map(|item| match item {
                Ok((k, v)) if !live.contains(&k) && finished(&v) => Some(Ok(k)),
                Ok(_) => None,
                Err(e) => Some(Err(e)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        for key in &ended {
            map.remove(key).context("CUT_LEDGER removal")?;
        }
        Ok(ended.len() as u32)
    }
}

fn finished(entry: &CutEntry) -> bool {
    entry.flags & LEDGER_RST != 0
        || entry.flags & (LEDGER_FIN_IN | LEDGER_FIN_OUT) == LEDGER_FIN_IN | LEDGER_FIN_OUT
}

fn ledger_order(k: &FlowKey) -> (u8, u8, u16, u16) {
    (
        k.proto,
        k.peer_host,
        u16::from_be(k.local_port),
        u16::from_be(k.remote_port),
    )
}

/// SHA-256 over the sorted entries in a fixed little-endian layout. Equal
/// digests mean two readings of the ledger hold exactly the same values.
pub fn ledger_digest(entries: &[(FlowKey, CutEntry)]) -> String {
    use sha2::{Digest, Sha256};
    let mut sorted = entries.to_vec();
    sorted.sort_by_key(|(k, _)| ledger_order(k));
    let mut h = Sha256::new();
    h.update(b"multiverse-cut-ledger-v1");
    for (k, v) in &sorted {
        h.update([k.proto, k.peer_host]);
        h.update(u16::from_be(k.local_port).to_le_bytes());
        h.update(u16::from_be(k.remote_port).to_le_bytes());
        for word in [
            v.snd_hi, v.rcv_hi, v.ack_out, v.ack_in, v.tx_segs, v.rx_segs, v.flags,
        ] {
            h.update(word.to_le_bytes());
        }
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(peer: u8, l: u16, r: u16) -> FlowKey {
        FlowKey {
            proto: 6,
            peer_host: peer,
            local_port: l.to_be(),
            remote_port: r.to_be(),
            pad: 0,
        }
    }

    #[test]
    fn digest_ignores_order_and_sees_every_field() {
        let a = (
            key(11, 4000, 5432),
            CutEntry {
                snd_hi: 7,
                flags: 1,
                ..Default::default()
            },
        );
        let b = (
            key(12, 4001, 2380),
            CutEntry {
                rcv_hi: 9,
                flags: 2,
                ..Default::default()
            },
        );
        assert_eq!(ledger_digest(&[a, b]), ledger_digest(&[b, a]));
        let mut c = b;
        c.1.rx_segs += 1;
        assert_ne!(ledger_digest(&[a, b]), ledger_digest(&[a, c]));
        assert_ne!(ledger_digest(&[a]), ledger_digest(&[a, b]));
    }

    #[test]
    fn only_closed_connections_are_finished() {
        let mut e = CutEntry::default();
        assert!(!finished(&e));
        e.flags = LEDGER_FIN_IN;
        assert!(!finished(&e));
        e.flags |= LEDGER_FIN_OUT;
        assert!(finished(&e));
        e.flags = LEDGER_RST;
        assert!(finished(&e));
    }
}
