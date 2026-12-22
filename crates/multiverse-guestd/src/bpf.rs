use std::ffi::CString;

use anyhow::{Context, Result, anyhow};
use aya::Ebpf;
use aya::maps::{Array, HashMap};
use aya::programs::{NetworkInterface, SchedClassifier, TcAttachType, tc};
use multiverse_ebpf::{
    ChaosKey, ChaosRule, FlowKey, FlowVal, ListenKey, MULTIVERSE_TC_ELF, MvConfig, PeerStats,
};

pub struct BpfEngine {
    ebpf: Ebpf,
    pub attached: bool,
}

impl BpfEngine {
    pub fn load_and_attach(ifname: &str) -> Result<Self> {
        let mut ebpf = Ebpf::load(MULTIVERSE_TC_ELF).context("Ebpf::load(MULTIVERSE_TC_ELF)")?;
        let cif = CString::new(ifname).context("invalid interface name")?;
        let iface = NetworkInterface::Name(cif.as_c_str());

        // Ensure clsact exists on kernels falling back to netlink TC; harmless on TCX kernels
        let _ = tc::qdisc_add_clsact(iface);

        {
            let egress: &mut SchedClassifier = ebpf
                .program_mut("mv_tc_egress")
                .ok_or_else(|| anyhow!("missing mv_tc_egress program"))?
                .try_into()
                .context("mv_tc_egress is not SchedClassifier")?;
            egress.load().context("load mv_tc_egress")?;
            egress
                .attach(iface, TcAttachType::Egress)
                .with_context(|| format!("attach mv_tc_egress to {ifname}"))?;
        }

        {
            let ingress: &mut SchedClassifier = ebpf
                .program_mut("mv_tc_ingress")
                .ok_or_else(|| anyhow!("missing mv_tc_ingress program"))?
                .try_into()
                .context("mv_tc_ingress is not SchedClassifier")?;
            ingress.load().context("load mv_tc_ingress")?;
            ingress
                .attach(iface, TcAttachType::Ingress)
                .with_context(|| format!("attach mv_tc_ingress to {ifname}"))?;
        }

        Ok(Self {
            ebpf,
            attached: true,
        })
    }

    pub fn set_config(&mut self, cfg: MvConfig) -> Result<()> {
        let mut map: Array<_, MvConfig> = Array::try_from(
            self.ebpf
                .map_mut("CONFIG_MAP")
                .ok_or_else(|| anyhow!("CONFIG_MAP missing"))?,
        )?;
        map.set(0, &cfg, 0)?;
        Ok(())
    }

    pub fn add_ancestral_prefix(&mut self, prefix_be: u32, generation: u32) -> Result<()> {
        let mut map: HashMap<_, u32, u32> = HashMap::try_from(
            self.ebpf
                .map_mut("ANCESTRAL_PREFIXES")
                .ok_or_else(|| anyhow!("ANCESTRAL_PREFIXES missing"))?,
        )?;
        map.insert(&prefix_be, &generation, 0)?;
        Ok(())
    }

    pub fn seed_flows(&mut self, flows: &[(FlowKey, FlowVal)]) -> Result<u32> {
        let mut map: HashMap<_, FlowKey, FlowVal> = HashMap::try_from(
            self.ebpf
                .map_mut("FLOW_MAP")
                .ok_or_else(|| anyhow!("FLOW_MAP missing"))?,
        )?;
        let mut count = 0u32;
        for (k, v) in flows {
            map.insert(k, v, 0)?;
            count += 1;
        }
        Ok(count)
    }

    pub fn seed_listeners(&mut self, listeners: &[(ListenKey, u32)]) -> Result<u32> {
        let mut map: HashMap<_, ListenKey, u32> = HashMap::try_from(
            self.ebpf
                .map_mut("LISTEN_MAP")
                .ok_or_else(|| anyhow!("LISTEN_MAP missing"))?,
        )?;
        let mut count = 0u32;
        for (k, v) in listeners {
            map.insert(k, v, 0)?;
            count += 1;
        }
        Ok(count)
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
        let total = map.keys().count() as u32;
        Ok(total)
    }

    pub fn clear_chaos(&mut self) -> Result<()> {
        let mut map: HashMap<_, ChaosKey, ChaosRule> = HashMap::try_from(
            self.ebpf
                .map_mut("CHAOS_MAP")
                .ok_or_else(|| anyhow!("CHAOS_MAP missing"))?,
        )?;
        let keys: Vec<ChaosKey> = map.keys().filter_map(|k| k.ok()).collect();
        for k in keys {
            let _ = map.remove(&k);
        }
        Ok(())
    }

    pub fn flow_and_listener_counts(&self) -> (u32, u32) {
        let flows = self
            .ebpf
            .map("FLOW_MAP")
            .and_then(|m| HashMap::<_, FlowKey, FlowVal>::try_from(m).ok())
            .map(|m| m.keys().count() as u32)
            .unwrap_or(0);
        let listeners = self
            .ebpf
            .map("LISTEN_MAP")
            .and_then(|m| HashMap::<_, ListenKey, u32>::try_from(m).ok())
            .map(|m| m.keys().count() as u32)
            .unwrap_or(0);
        (flows, listeners)
    }

    pub fn read_stats(&self) -> Result<Vec<(u32, PeerStats)>> {
        let map: HashMap<_, u32, PeerStats> = HashMap::try_from(
            self.ebpf
                .map("STATS_MAP")
                .ok_or_else(|| anyhow!("STATS_MAP missing"))?,
        )?;
        let mut out = Vec::new();
        for item in map.iter() {
            if let Ok((peer, stats)) = item {
                out.push((peer, stats));
            }
        }
        out.sort_by_key(|(p, _)| *p);
        Ok(out)
    }
}
