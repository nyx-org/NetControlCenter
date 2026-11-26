//! Kernel safety primitives: volatile split-default route guard, DPAPI policy persistence,
//! 2,000-entry Flight Recorder, and SEH MiniDump crash handler.

pub mod persistence;
pub mod route_guard;
