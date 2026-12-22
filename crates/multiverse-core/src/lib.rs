pub mod agent;
pub mod engine;
pub mod state;
pub mod topology;

pub use engine::MultiverseEngine;
pub use state::{BranchNode, ClusterBranch, ClusterSnapshot, ClusterState, StateStore};
pub use topology::{NodeSpec, TopologyDefaults, TopologySpec};
mod checkpoint;
mod protocol;
mod recovery;
mod resources;
mod storage;

#[cfg(feature = "fault-injection")]
mod faults;
mod session;
