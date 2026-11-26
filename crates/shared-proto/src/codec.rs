//! Length-prefixed frame codec with magic/version/flags header and postcard body.

use serde::{de::DeserializeOwned, Serialize};
use thiserror::Error;

/// ASCII "NCC1".
pub const MAGIC: [u8; 4] = *b"NCC1";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 10;
/// Hard cap on a single frame payload (1 MiB) to bound memory from untrusted peers.
pub const MAX_PAYLOAD: usize = 1024 * 1024;

/// Frame flag bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FrameFlags(pub u8);

impl FrameFlags {
    pub const RESPONSE: u8 = 0b0000_0001;
    pub const EVENT: u8 = 0b0000_0010;
    pub const ERROR: u8 = 0b0000_0100;
    const KNOWN: u8 = Self::RESPONSE | Self::EVENT | Self::ERROR;

    pub fn contains(self, bit: u8) -> bool {
        self.0 & bit == bit
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("bad magic bytes")]
    BadMagic,
    #[error("unsupported protocol version {0}")]
    BadVersion(u8),
    #[error("unknown flag bits {0:#04x}")]
    BadFlags(u8),
    #[error("payload length {0} exceeds maximum {MAX_PAYLOAD}")]
    TooLarge(usize),
    #[error("frame truncated")]
    Truncated,
    #[error("payload codec error: {0}")]
    Payload(String),
}

/// Encode `msg` into a complete frame.
pub fn encode_frame<T: Serialize>(flags: FrameFlags, msg: &T) -> Result<Vec<u8>, FrameError> {
    let body = postcard::to_stdvec(msg).map_err(|e| FrameError::Payload(e.to_string()))?;
    if body.len() > MAX_PAYLOAD {
        return Err(FrameError::TooLarge(body.len()));
    }
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.push(flags.0);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn parse_header(h: &[u8]) -> Result<(FrameFlags, usize), FrameError> {
    if h.len() < HEADER_LEN {
        return Err(FrameError::Truncated);
    }
    if h[0..4] != MAGIC {
        return Err(FrameError::BadMagic);
    }
    if h[4] != VERSION {
        return Err(FrameError::BadVersion(h[4]));
    }
    if h[5] & !FrameFlags::KNOWN != 0 {
        return Err(FrameError::BadFlags(h[5]));
    }
    let len = u32::from_le_bytes([h[6], h[7], h[8], h[9]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(FrameError::TooLarge(len));
    }
    Ok((FrameFlags(h[5]), len))
}

/// Decode exactly one frame from `buf`; returns the message, flags and bytes consumed.
pub fn decode_frame<T: DeserializeOwned>(buf: &[u8]) -> Result<(T, FrameFlags, usize), FrameError> {
    let (flags, len) = parse_header(buf)?;
    let end = HEADER_LEN + len;
    if buf.len() < end {
        return Err(FrameError::Truncated);
    }
    let msg = postcard::from_bytes(&buf[HEADER_LEN..end]).map_err(|e| FrameError::Payload(e.to_string()))?;
    Ok((msg, flags, end))
}

/// Decode a bare payload (as returned by [`FrameDecoder::try_next_frame`]).
pub fn decode_payload<T: DeserializeOwned>(payload: &[u8]) -> Result<T, FrameError> {
    postcard::from_bytes(payload).map_err(|e| FrameError::Payload(e.to_string()))
}

/// Incremental stream decoder: feed arbitrary byte chunks, pull complete frames.
#[derive(Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Pull one raw frame (flags + payload bytes) so the caller can pick the
    /// payload type from the flags (`RESPONSE` vs `EVENT`).
    pub fn try_next_frame(&mut self) -> Result<Option<(FrameFlags, Vec<u8>)>, FrameError> {
        if self.buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let (flags, len) = parse_header(&self.buf)?;
        let end = HEADER_LEN + len;
        if self.buf.len() < end {
            return Ok(None);
        }
        let payload = self.buf[HEADER_LEN..end].to_vec();
        self.buf.drain(..end);
        Ok(Some((flags, payload)))
    }

    /// Returns `Ok(None)` when more bytes are needed. On error the stream is
    /// unrecoverable and the connection should be dropped.
    pub fn try_next<T: DeserializeOwned>(&mut self) -> Result<Option<(T, FrameFlags)>, FrameError> {
        if self.buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let (_, len) = parse_header(&self.buf)?;
        if self.buf.len() < HEADER_LEN + len {
            return Ok(None);
        }
        let (msg, flags, used) = decode_frame::<T>(&self.buf)?;
        self.buf.drain(..used);
        Ok(Some((msg, flags)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Request;

    #[test]
    fn roundtrip() {
        let f = encode_frame(FrameFlags::default(), &Request::Ping { nonce: 42 }).unwrap();
        let (m, fl, used): (Request, _, _) = decode_frame(&f).unwrap();
        assert_eq!(m, Request::Ping { nonce: 42 });
        assert_eq!(fl, FrameFlags(0));
        assert_eq!(used, f.len());
    }

    #[test]
    fn rejects_bad_header() {
        let mut f = encode_frame(FrameFlags::default(), &Request::Ping { nonce: 1 }).unwrap();
        f[0] = b'X';
        assert_eq!(decode_frame::<Request>(&f).unwrap_err(), FrameError::BadMagic);
        f[0] = b'N';
        f[4] = 9;
        assert_eq!(decode_frame::<Request>(&f).unwrap_err(), FrameError::BadVersion(9));
        f[4] = VERSION;
        f[5] = 0x80;
        assert_eq!(decode_frame::<Request>(&f).unwrap_err(), FrameError::BadFlags(0x80));
    }

    #[test]
    fn rejects_oversize_before_allocating() {
        let mut h = Vec::new();
        h.extend_from_slice(&MAGIC);
        h.push(VERSION);
        h.push(0);
        h.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(decode_frame::<Request>(&h), Err(FrameError::TooLarge(_))));
    }

    #[test]
    fn stream_decoder_handles_fragmentation_and_coalescing() {
        let a = encode_frame(FrameFlags::default(), &Request::Ping { nonce: 1 }).unwrap();
        let b = encode_frame(FrameFlags(FrameFlags::EVENT), &Request::Ping { nonce: 2 }).unwrap();
        let all: Vec<u8> = a.iter().chain(b.iter()).copied().collect();
        let mut d = FrameDecoder::new();
        let mut got = Vec::new();
        for byte in &all {
            d.feed(std::slice::from_ref(byte));
            while let Some((m, _)) = d.try_next::<Request>().unwrap() {
                got.push(m);
            }
        }
        assert_eq!(got, vec![Request::Ping { nonce: 1 }, Request::Ping { nonce: 2 }]);
    }

    #[test]
    fn raw_frame_then_typed_payload() {
        let f = encode_frame(FrameFlags(FrameFlags::RESPONSE), &Request::Ping { nonce: 9 }).unwrap();
        let mut d = FrameDecoder::new();
        d.feed(&f[..4]);
        assert_eq!(d.try_next_frame().unwrap(), None);
        d.feed(&f[4..]);
        let (fl, p) = d.try_next_frame().unwrap().unwrap();
        assert!(fl.contains(FrameFlags::RESPONSE));
        assert_eq!(decode_payload::<Request>(&p).unwrap(), Request::Ping { nonce: 9 });
    }

    #[test]
    fn truncated_payload() {
        let f = encode_frame(FrameFlags::default(), &Request::Ping { nonce: 5 }).unwrap();
        assert_eq!(decode_frame::<Request>(&f[..f.len() - 1]).unwrap_err(), FrameError::Truncated);
    }
}
