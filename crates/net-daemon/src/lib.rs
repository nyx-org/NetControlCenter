//! NetControlCenter privileged core daemon library (Milestone 4 Full Engine & IPC).
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::todo,
    clippy::unimplemented
)]

pub mod egress;
pub mod engine;
pub mod inspector;
pub mod ipc_server;
pub mod probe;
pub mod safety;
pub mod tun;

pub use shared_proto::policy::{
    HostAdapterInfo, MultiWanConfig, NicConfig, NicId, Steer as RoutePolicy,
};
pub use shared_proto::PIPE_NAME;
