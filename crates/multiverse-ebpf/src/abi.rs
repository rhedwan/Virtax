// Rust/C ABI mirrored by multiverse_tc.c. Keep capacity definitions in sync.
pub const PREFIX_CAPACITY: u32 = 256;
pub const FLOW_CAPACITY: u32 = 65_536;
pub const LISTENER_CAPACITY: u32 = 4096;
pub const CHAOS_CAPACITY: u32 = 1024;
pub const LEDGER_CAPACITY: u32 = 65_536;

pub const DIR_EGRESS: u8 = 1;
pub const DIR_INGRESS: u8 = 2;

pub const CHAOS_FLAG_ENABLED: u32 = 1 << 0;
pub const CHAOS_FLAG_TCP_RST: u32 = 1 << 1;
pub const CHAOS_FLAG_FLAP: u32 = 1 << 2;
pub const CHAOS_FLAG_AFTER_N: u32 = 1 << 3;
pub const CHAOS_FLAGS_VALID_MASK: u32 =
    CHAOS_FLAG_ENABLED | CHAOS_FLAG_TCP_RST | CHAOS_FLAG_FLAP | CHAOS_FLAG_AFTER_N;

pub const LEDGER_SND: u32 = 1 << 0;
pub const LEDGER_RCV: u32 = 1 << 1;
pub const LEDGER_ACK_OUT: u32 = 1 << 2;
pub const LEDGER_ACK_IN: u32 = 1 << 3;
pub const LEDGER_FIN_OUT: u32 = 1 << 4;
pub const LEDGER_FIN_IN: u32 = 1 << 5;
pub const LEDGER_RST: u32 = 1 << 6;
pub const LEDGER_SYN_OUT: u32 = 1 << 7;
pub const LEDGER_SYN_IN: u32 = 1 << 8;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MvConfig {
    pub current_prefix: u32,
    pub current_self_ip: u32,
    pub self_host: u32,
    pub quiesce: u32,
    pub active: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: u8,
    pub peer_host: u8,
    pub local_port: u16,
    pub remote_port: u16,
    pub pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowVal {
    pub sock_local_ip: u32,
    pub sock_remote_ip: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ListenKey {
    pub proto: u8,
    pub pad: u8,
    pub local_port: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChaosKey {
    pub peer_host: u8,
    pub direction: u8,
    pub port: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChaosRule {
    pub drop_ppm: u32,
    pub flags: u32,
    pub flap_period_ms: u32,
    pub flap_down_ms: u32,
    pub trigger_after_pkts: u32,
    pub seen_pkts: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PeerStats {
    pub tx_pkts: u64,
    pub rx_pkts: u64,
    pub tx_rewritten: u64,
    pub rx_rewritten: u64,
    pub tx_dropped: u64,
    pub rx_dropped: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// One TCP connection's sequence-space high-water marks on eth0.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CutEntry {
    pub snd_hi: u32,
    pub rcv_hi: u32,
    pub ack_out: u32,
    pub ack_in: u32,
    pub tx_segs: u32,
    pub rx_segs: u32,
    pub flags: u32,
    pub syn_seq: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compiled_map_capacities_match_reported_limits() {
        let c = include_str!("../c/multiverse_tc.c");
        for (name, size) in [
            ("ANCESTRAL_PREFIXES", PREFIX_CAPACITY),
            ("FLOW_MAP", FLOW_CAPACITY),
            ("LISTEN_MAP", LISTENER_CAPACITY),
            ("CHAOS_MAP", CHAOS_CAPACITY),
            ("CUT_LEDGER", LEDGER_CAPACITY),
        ] {
            let (before, _) = c.split_once(&format!("}} {name} SEC")).unwrap();
            let definition = before.rsplit_once("struct {").unwrap().1;
            assert!(definition.contains(&format!("__uint(max_entries, {size})")));
            assert!(!definition.contains("LRU_HASH"));
        }
        assert_eq!(size_of::<MvConfig>(), 24);
        assert_eq!(size_of::<FlowKey>(), 8);
        assert_eq!(size_of::<FlowVal>(), 8);
        assert_eq!(size_of::<ListenKey>(), 4);
        assert_eq!(size_of::<ChaosKey>(), 4);
        assert_eq!(size_of::<ChaosRule>(), 24);
        assert_eq!(size_of::<CutEntry>(), 32);
        for (name, bit) in [
            ("LEDGER_SND", LEDGER_SND),
            ("LEDGER_RCV", LEDGER_RCV),
            ("LEDGER_ACK_OUT", LEDGER_ACK_OUT),
            ("LEDGER_ACK_IN", LEDGER_ACK_IN),
            ("LEDGER_FIN_OUT", LEDGER_FIN_OUT),
            ("LEDGER_FIN_IN", LEDGER_FIN_IN),
            ("LEDGER_RST", LEDGER_RST),
            ("LEDGER_SYN_OUT", LEDGER_SYN_OUT),
            ("LEDGER_SYN_IN", LEDGER_SYN_IN),
        ] {
            let shift = bit.trailing_zeros();
            assert!(
                c.contains(&format!("#define {name:<15} (1U << {shift})")),
                "{name} differs between C and Rust"
            );
        }
    }
}
