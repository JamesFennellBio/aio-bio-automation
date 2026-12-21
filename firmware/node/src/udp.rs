//! Sealed UDP datagrams, byte-for-byte compatible with `go/internal/transport`.
//!
//! Every datagram is exactly [`DATAGRAM_SIZE`] (512) bytes:
//!
//! ```text
//! session id [8] ‖ counter u64 [8] ‖ ChaCha20-Poly1305(
//!     key = per-direction session key, nonce = 0⁴ ‖ counter,
//!     aad = id ‖ counter,
//!     pt  = type u8 ‖ len u16 ‖ payload ‖ zero pad )
//! ```
//!
//! All integers are big-endian. Counter starts at 1 and increments per
//! datagram. Chaff is a real sealed datagram of type [`PacketType::Chaff`]
//! (`len = 0`): same size, same key, same counter sequence. The receiver
//! authenticates it and drops it, so chaff cannot be forged to inflate stats.
//!
//! Replays are refused by a 1024-wide sliding window; the window is only
//! advanced **after** the Poly1305 tag verifies.

use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305, Nonce, Tag,
};

/// Wire size of every sealed UDP datagram.
pub const DATAGRAM_SIZE: usize = 512;
/// Session id bytes at the start of every datagram.
pub const SESSION_ID_LEN: usize = 8;
/// Fixed header: session id (8) + counter (8).
pub const HEADER_SIZE: usize = SESSION_ID_LEN + 8;
/// Poly1305 authentication tag length.
pub const TAG_SIZE: usize = 16;
/// Plaintext region length: 512 - 16 (header) - 16 (tag) = 480.
pub const INNER_SIZE: usize = DATAGRAM_SIZE - HEADER_SIZE - TAG_SIZE;
/// Maximum payload bytes: 3-byte inner header (`type u8 ‖ len u16`) + payload.
pub const MAX_PAYLOAD: usize = INNER_SIZE - 3;
/// Sliding replay window width in datagrams.
pub const WINDOW_BITS: u64 = 1024;
const WINDOW_WORDS: usize = (WINDOW_BITS / 64) as usize;

/// Datagram packet type byte (matches Go `transport.PacketType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    /// Authenticated chaff, dropped after open.
    Chaff = 0,
    /// Node -> server heartbeat (payload: ts u64 ‖ seq u64).
    Heartbeat = 1,
    /// Server -> node heartbeat ack (echoes the heartbeat payload).
    HeartbeatAck = 2,
    /// Node -> server telemetry (reserved).
    Telemetry = 3,
}

impl PacketType {
    /// Decode a raw type byte.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Chaff),
            1 => Some(Self::Heartbeat),
            2 => Some(Self::HeartbeatAck),
            3 => Some(Self::Telemetry),
            _ => None,
        }
    }

    /// Raw bytecode value.
    pub const fn raw(self) -> u8 {
        self as u8
    }
}

/// Errors from sealing/opening a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpError {
    /// Datagram was not exactly 512 bytes.
    WrongSize,
    /// Session id did not match the channel.
    UnknownSession,
    /// Counter was zero, already seen, or outside the replay window.
    Replay,
    /// Poly1305 authentication failed (or malformed authenticated inner len).
    Auth,
    /// Payload longer than [`MAX_PAYLOAD`].
    PayloadTooLarge,
    /// Send counter exhausted; a new session is required.
    CounterExhausted,
    /// Authenticated packet carried an unknown type byte.
    UnknownType,
}

impl core::fmt::Display for UdpError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongSize => f.write_str("udp: wrong datagram size"),
            Self::UnknownSession => f.write_str("udp: unknown session"),
            Self::Replay => f.write_str("udp: replayed or too old"),
            Self::Auth => f.write_str("udp: authentication failed"),
            Self::PayloadTooLarge => f.write_str("udp: payload too large"),
            Self::CounterExhausted => f.write_str("udp: counter exhausted; reconnect"),
            Self::UnknownType => f.write_str("udp: unknown packet type"),
        }
    }
}

impl core::error::Error for UdpError {}

/// 12-byte ChaCha20-Poly1305 nonce: `0⁴ ‖ counter` (big-endian).
fn nonce_for(ctr: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&ctr.to_be_bytes());
    n
}

/// One direction-paired sealed-UDP channel.
pub struct Channel {
    id: [u8; SESSION_ID_LEN],
    send: ChaCha20Poly1305,
    recv: ChaCha20Poly1305,
    send_ctr: u64,
    top: u64,
    window: [u64; WINDOW_WORDS],
}

impl Channel {
    /// Build a channel with explicit per-direction keys.
    ///
    /// Node side: `send_key = c2s`, `recv_key = s2c` (see [`crate::kdf`]).
    pub fn new(id: [u8; SESSION_ID_LEN], send_key: [u8; 32], recv_key: [u8; 32]) -> Self {
        Self {
            id,
            send: ChaCha20Poly1305::new((&send_key).into()),
            recv: ChaCha20Poly1305::new((&recv_key).into()),
            send_ctr: 0,
            top: 0,
            window: [0u64; WINDOW_WORDS],
        }
    }

    /// Session id visible in every datagram.
    pub const fn id(&self) -> [u8; SESSION_ID_LEN] {
        self.id
    }

    /// Peek the session id before opening (demultiplexing).
    pub fn peek(dg: &[u8]) -> Option<[u8; SESSION_ID_LEN]> {
        if dg.len() != DATAGRAM_SIZE {
            return None;
        }
        let mut id = [0u8; SESSION_ID_LEN];
        id.copy_from_slice(&dg[..SESSION_ID_LEN]);
        Some(id)
    }

    /// Seal one datagram into `out` (always writes all 512 bytes).
    pub fn seal(
        &mut self,
        typ: PacketType,
        payload: &[u8],
        out: &mut [u8; DATAGRAM_SIZE],
    ) -> Result<(), UdpError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(UdpError::PayloadTooLarge);
        }
        let ctr = match self.send_ctr.checked_add(1) {
            Some(c) if c != 0 => c,
            _ => return Err(UdpError::CounterExhausted),
        };

        let mut pt = [0u8; INNER_SIZE];
        pt[0] = typ.raw();
        pt[1..3].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        pt[3..3 + payload.len()].copy_from_slice(payload);

        out.fill(0);
        out[..SESSION_ID_LEN].copy_from_slice(&self.id);
        out[SESSION_ID_LEN..HEADER_SIZE].copy_from_slice(&ctr.to_be_bytes());

        let nonce_bytes = nonce_for(ctr);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let tag = self
            .send
            .encrypt_in_place_detached(nonce, &out[..HEADER_SIZE], &mut pt)
            .map_err(|_| UdpError::Auth)?;
        out[HEADER_SIZE..HEADER_SIZE + INNER_SIZE].copy_from_slice(&pt);
        out[DATAGRAM_SIZE - TAG_SIZE..].copy_from_slice(&tag);
        self.send_ctr = ctr;
        Ok(())
    }

    /// Seal authenticated chaff (`PacketType::Chaff`, empty payload).
    pub fn chaff(&mut self, out: &mut [u8; DATAGRAM_SIZE]) -> Result<(), UdpError> {
        self.seal(PacketType::Chaff, &[], out)
    }

    /// Authenticate, decrypt, replay-check and unpack one datagram.
    ///
    /// On success returns the packet type and payload length; payload bytes
    /// are copied to `payload_out[..len]`. Authentication and replay state
    /// are updated only after the tag verifies.
    pub fn open(
        &mut self,
        dg: &[u8],
        payload_out: &mut [u8; MAX_PAYLOAD],
    ) -> Result<(PacketType, usize), UdpError> {
        if dg.len() != DATAGRAM_SIZE {
            return Err(UdpError::WrongSize);
        }
        if dg[..SESSION_ID_LEN] != self.id {
            return Err(UdpError::UnknownSession);
        }
        let mut ctr_bytes = [0u8; 8];
        ctr_bytes.copy_from_slice(&dg[SESSION_ID_LEN..HEADER_SIZE]);
        let ctr = u64::from_be_bytes(ctr_bytes);
        if ctr == 0 || !self.check(ctr) {
            return Err(UdpError::Replay);
        }

        let mut pt = [0u8; INNER_SIZE];
        pt.copy_from_slice(&dg[HEADER_SIZE..HEADER_SIZE + INNER_SIZE]);
        let mut tag_bytes = [0u8; TAG_SIZE];
        tag_bytes.copy_from_slice(&dg[DATAGRAM_SIZE - TAG_SIZE..]);
        let nonce_bytes = nonce_for(ctr);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let tag = Tag::from_slice(&tag_bytes);
        if self
            .recv
            .decrypt_in_place_detached(nonce, &dg[..HEADER_SIZE], &mut pt, tag)
            .is_err()
        {
            return Err(UdpError::Auth);
        }

        if !self.accept(ctr) {
            return Err(UdpError::Replay);
        }

        let typ = PacketType::from_raw(pt[0]).ok_or(UdpError::UnknownType)?;
        let n = u16::from_be_bytes([pt[1], pt[2]]) as usize;
        if n > MAX_PAYLOAD {
            return Err(UdpError::Auth);
        }
        payload_out[..n].copy_from_slice(&pt[3..3 + n]);
        Ok((typ, n))
    }

    fn check(&self, ctr: u64) -> bool {
        if ctr > self.top {
            return true;
        }
        if self.top - ctr >= WINDOW_BITS {
            return false;
        }
        let i = (ctr % WINDOW_BITS) as usize;
        self.window[i / 64] & (1u64 << (i % 64)) == 0
    }

    fn accept(&mut self, ctr: u64) -> bool {
        if !self.check(ctr) {
            return false;
        }
        if ctr > self.top {
            let old = self.top;
            if ctr - old >= WINDOW_BITS {
                self.window = [0u64; WINDOW_WORDS];
            } else {
                let mut x = old + 1;
                while x < ctr {
                    let i = (x % WINDOW_BITS) as usize;
                    self.window[i / 64] &= !(1u64 << (i % 64));
                    x += 1;
                }
            }
            self.top = ctr;
        }
        let i = (ctr % WINDOW_BITS) as usize;
        self.window[i / 64] |= 1u64 << (i % 64);
        true
    }
}
