/// Compiled eBPF TC ELF object (`mv_tc_egress` and `mv_tc_ingress`).
pub const MULTIVERSE_TC_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/multiverse_tc.o"));

pub const DIR_EGRESS: u8 = 1;
pub const DIR_INGRESS: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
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

unsafe impl aya::Pod for MvConfig {}
unsafe impl aya::Pod for FlowKey {}
unsafe impl aya::Pod for FlowVal {}
unsafe impl aya::Pod for ListenKey {}
unsafe impl aya::Pod for ChaosKey {}
unsafe impl aya::Pod for ChaosRule {}
unsafe impl aya::Pod for PeerStats {}
