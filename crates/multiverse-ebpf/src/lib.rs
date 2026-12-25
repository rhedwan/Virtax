/// Compiled eBPF TC ELF object (`mv_tc_egress` and `mv_tc_ingress`).
pub const MULTIVERSE_TC_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/multiverse_tc.o"));

mod abi;
pub use abi::*;

unsafe impl aya::Pod for MvConfig {}
unsafe impl aya::Pod for FlowKey {}
unsafe impl aya::Pod for FlowVal {}
unsafe impl aya::Pod for ListenKey {}
unsafe impl aya::Pod for ChaosKey {}
unsafe impl aya::Pod for ChaosRule {}
unsafe impl aya::Pod for PeerStats {}
unsafe impl aya::Pod for CutEntry {}
