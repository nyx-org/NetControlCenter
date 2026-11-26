//! Shared IPC protocol for NetControlCenter.
//!
//! Wire format: `MAGIC(4) | VER(1) | FLAGS(1) | LEN(4, LE) | postcard payload`.
#![deny(clippy::todo, clippy::unimplemented)]

pub mod codec;
pub mod inspector;
pub mod message;
pub mod policy;
pub mod telemetry;

pub use codec::{decode_payload, decode_frame, encode_frame, FrameDecoder, FrameError, FrameFlags, HEADER_LEN, MAGIC, MAX_PAYLOAD, VERSION};
pub use message::{Event, Request, Response};

/// Name of the daemon control pipe.
pub const PIPE_NAME: &str = r"\\.\pipe\NetControlCenter_IPC_v1";
