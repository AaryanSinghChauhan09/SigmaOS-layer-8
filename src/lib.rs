#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-layer-8 — SigmaOS inter-component messaging layer.
//!
//! Length-prefixed framed envelope for IPC/RPC between SigmaOS
//! components: magic, version, message type, payload length, CRC-32
//! integrity check, and bounds-checked decode. Std-only.

use std::fmt;

pub const MAGIC: u32 = 0x534F5338; // "SOS8"
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 16;
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024;

/// CRC-32 (IEEE 802.3, polynomial 0xEDB88320) — same as zlib/gzip.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Message types carried in the envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgType {
    Request = 1,
    Response = 2,
    Event = 3,
    Heartbeat = 4,
}

impl MsgType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Request),
            2 => Some(Self::Response),
            3 => Some(Self::Event),
            4 => Some(Self::Heartbeat),
            _ => None,
        }
    }
}

/// A framed message ready for the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub msg_type: MsgType,
    pub payload: Vec<u8>,
}

impl Envelope {
    /// Serialize: magic(4) ver(1) type(1) flags(2) len(4) crc(4) payload.
    pub fn encode(&self) -> Vec<u8> {
        let len = self.payload.len() as u32;
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&MAGIC.to_be_bytes());
        out.push(VERSION);
        out.push(self.msg_type as u8);
        out.extend_from_slice(&0u16.to_be_bytes()); // flags, reserved
        out.extend_from_slice(&len.to_be_bytes());
        // CRC covers header bytes 0..12 + payload
        let mut crc_data = out.clone();
        crc_data.extend_from_slice(&self.payload);
        out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decode a complete buffer; errors on bad magic/version/type/CRC/length.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), FrameError> {
        if buf.len() < HEADER_LEN {
            return Err(FrameError::Incomplete);
        }
        if u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) != MAGIC {
            return Err(FrameError::BadMagic);
        }
        if buf[4] != VERSION {
            return Err(FrameError::BadVersion(buf[4]));
        }
        let msg_type = MsgType::from_u8(buf[5]).ok_or(FrameError::BadType(buf[5]))?;
        let len = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
        if len > MAX_PAYLOAD {
            return Err(FrameError::TooLarge(len));
        }
        let total = HEADER_LEN + len;
        if buf.len() < total {
            return Err(FrameError::Incomplete);
        }
        let expected = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let mut crc_data = buf[..12].to_vec();
        crc_data.extend_from_slice(&buf[HEADER_LEN..total]);
        if crc32(&crc_data) != expected {
            return Err(FrameError::BadCrc);
        }
        Ok((
            Self {
                msg_type,
                payload: buf[HEADER_LEN..total].to_vec(),
            },
            total,
        ))
    }

    /// Extract all complete frames from a stream buffer; returns
    /// (frames, bytes_consumed). Incomplete trailing data is left for
    /// the caller to buffer.
    pub fn decode_stream(buf: &[u8]) -> Result<(Vec<Self>, usize), FrameError> {
        let mut frames = Vec::new();
        let mut off = 0;
        while off + HEADER_LEN <= buf.len() {
            match Self::decode(&buf[off..]) {
                Ok((env, used)) => {
                    frames.push(env);
                    off += used;
                }
                Err(FrameError::Incomplete) => break,
                Err(e) => return Err(e),
            }
        }
        Ok((frames, off))
    }
}

/// Frame-layer errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    Incomplete,
    BadMagic,
    BadVersion(u8),
    BadType(u8),
    TooLarge(usize),
    BadCrc,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => write!(f, "incomplete frame"),
            Self::BadMagic => write!(f, "bad magic"),
            Self::BadVersion(v) => write!(f, "unsupported version {v}"),
            Self::BadType(t) => write!(f, "unknown message type {t}"),
            Self::TooLarge(n) => write!(f, "payload too large: {n}"),
            Self::BadCrc => write!(f, "CRC mismatch"),
        }
    }
}

impl std::error::Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arrange_act_assert_frame_roundtrip() {
        // Arrange
        let env = Envelope {
            msg_type: MsgType::Request,
            payload: b"{\"op\":\"status\"}".to_vec(),
        };
        // Act
        let wire = env.encode();
        let (back, used) = Envelope::decode(&wire).unwrap();
        // Assert
        assert_eq!(env, back);
        assert_eq!(used, wire.len());
        assert_eq!(
            u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]),
            MAGIC
        );
    }

    #[test]
    fn crc32_known_vector() {
        // Arrange / Act / Assert — CRC-32("123456789") = 0xCBF43926
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn stream_decodes_multiple_frames() {
        // Arrange
        let a = Envelope {
            msg_type: MsgType::Heartbeat,
            payload: vec![],
        };
        let b = Envelope {
            msg_type: MsgType::Event,
            payload: vec![1, 2, 3],
        };
        let mut wire = a.encode();
        wire.extend_from_slice(&b.encode());
        wire.extend_from_slice(&[0xDE, 0xAD]); // partial trailing frame
                                               // Act
        let (frames, used) = Envelope::decode_stream(&wire).unwrap();
        // Assert
        assert_eq!(frames, vec![a, b]);
        assert_eq!(used, wire.len() - 2);
    }

    #[test]
    fn corruption_and_bad_inputs_rejected() {
        // Arrange
        let env = Envelope {
            msg_type: MsgType::Response,
            payload: b"ok".to_vec(),
        };
        let mut wire = env.encode();
        // Act / Assert — flip a payload byte
        let last = wire.len() - 1;
        wire[last] ^= 0xFF;
        assert_eq!(Envelope::decode(&wire), Err(FrameError::BadCrc));
        // bad magic
        let mut bad = env.encode();
        bad[0] = 0;
        assert_eq!(Envelope::decode(&bad), Err(FrameError::BadMagic));
        // truncated header
        assert_eq!(Envelope::decode(&[0u8; 8]), Err(FrameError::Incomplete));
        // unknown type
        let mut t = env.encode();
        t[5] = 99;
        // fix crc so only type is wrong
        let len = u32::from_be_bytes([t[8], t[9], t[10], t[11]]) as usize;
        let mut crc_data = t[..12].to_vec();
        crc_data.extend_from_slice(&t[HEADER_LEN..HEADER_LEN + len]);
        let c = crc32(&crc_data);
        t[12..16].copy_from_slice(&c.to_be_bytes());
        assert_eq!(Envelope::decode(&t), Err(FrameError::BadType(99)));
    }
}
