pub mod agent;
pub mod engine;
pub mod state;
pub mod topology;

pub use engine::{HibernateReport, MultiverseEngine, WakeReport};
pub use state::{
    BranchNode, ClusterBranch, ClusterSnapshot, ClusterState, StateStore,
    VIRTAX_LAYER_OVERHEAD_MIB, VIRTAX_MAX_CAPTURE_DEPTH, VIRTAX_WARN_CAPTURE_DEPTH,
};
pub use topology::{NodeSpec, TopologyDefaults, TopologySpec};
mod checkpoint;
mod protocol;
mod recovery;
mod resources;
mod storage;

#[cfg(feature = "fault-injection")]
mod faults;
mod session;
