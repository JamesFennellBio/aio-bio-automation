//! Node-side sealed UDP heartbeat + chaff state machine.
//!
//! The protocol mirrors `go/internal/link`:
//!
//! * every `heartbeat_ms` the node sends `PHeartbeat` with payload
//!   `timestamp u64 BE ‖ seq u64 BE` (16 bytes),
//! * the server echoes those 16 bytes in `PHeartbeatAck`,
//! * chaff (`PChaff`, empty payload) is emitted in the same long-run share
//!   `chaff_pct` of *all* datagrams (`expected chaff per real = pct/(100-pct)`)
//!   at pseudo-random delays within the heartbeat interval,
//! * the heartbeat sensor `HB` is seconds since the last **authenticated**
//!   ack in fixed-point ×100 (so `30s` = `3000`, matching rule R9). Until an
//!   ack is received `HB` is missing (`None` ⇒ rules on HB do not fire).
//!
//! The actual network driver (Wi-Fi/UDP, or a test harness) implements
//! [`LinkTransport`]. Without one, [`NullTransport`] makes `HB` stay missing.
//! This crate uses a monotonic millisecond clock supplied by the caller; the
//! 8-byte timestamp is echoed verbatim by the Go server, so RTT is measured
//! locally in milliseconds (the Go node uses Unix nanoseconds, which is also
//! fine since the server never interprets the echoed bytes).

use crate::udp::{Channel, PacketType, DATAGRAM_SIZE, MAX_PAYLOAD};

/// Default heartbeat interval (ms), same order as the server default.
pub const DEFAULT_HEARTBEAT_MS: u32 = 1000;
/// Default chaff share (%) used when no server params are available.
pub const DEFAULT_CHAFF_PCT: u8 = 20;
/// Max incoming datagrams drained per tick (keeps the 100 ms control loop bounded).
const MAX_RECV_PER_TICK: usize = 8;

/// Errors from link setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// Heartbeat < 10 ms or chaff > 90% (mirrors Go `DecodeParams`).
    InvalidParams,
}

impl core::fmt::Display for LinkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidParams => f.write_str("link: unreasonable params"),
        }
    }
}

impl core::error::Error for LinkError {}

/// Link parameters delivered in the handshake Welcome (`Params`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkParams {
    /// Heartbeat period in milliseconds (must be >= 10).
    pub heartbeat_ms: u32,
    /// Chaff share of all datagrams, 0..=90.
    pub chaff_pct: u8,
}

impl Default for LinkParams {
    fn default() -> Self {
        Self {
            heartbeat_ms: DEFAULT_HEARTBEAT_MS,
            chaff_pct: DEFAULT_CHAFF_PCT,
        }
    }
}

impl LinkParams {
    /// Validate parameters like Go `transport.DecodeParams`.
    pub const fn validate(&self) -> Result<(), LinkError> {
        if self.heartbeat_ms < 10 || self.chaff_pct > 90 {
            Err(LinkError::InvalidParams)
        } else {
            Ok(())
        }
    }

    /// Expected chaff datagrams per real one, as `(whole, remainder, denominator)`
    /// for `pct / (100 - pct)`. `pct >= 100` yields zero chaff (Go parity).
    pub const fn chaff_ratio(&self) -> (u32, u32, u32) {
        if self.chaff_pct >= 100 {
            (0, 0, 1)
        } else {
            let den = 100 - self.chaff_pct as u32;
            let pct = self.chaff_pct as u32;
            (pct / den, pct % den, den)
        }
    }
}

/// Datagram transport hook implemented by the network driver (or a mock).
pub trait LinkTransport {
    /// Send one exact 512-byte datagram. Returns `false` on failure.
    fn send(&mut self, datagram: &[u8; DATAGRAM_SIZE]) -> bool;

    /// Poll the next received datagram into `out` (`DATAGRAM_SIZE + 1` bytes so
    /// oversized packets are observable). Returns `None` when nothing is ready.
    fn recv(&mut self, out: &mut [u8; DATAGRAM_SIZE + 1]) -> Option<usize>;
}

/// Transport that is never connected: sends fail, nothing is received.
/// Keeps `HB` missing until a real link transport is attached.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullTransport;

impl LinkTransport for NullTransport {
    fn send(&mut self, _datagram: &[u8; DATAGRAM_SIZE]) -> bool {
        false
    }

    fn recv(&mut self, _out: &mut [u8; DATAGRAM_SIZE + 1]) -> Option<usize> {
        None
    }
}

/// Counters exposed to the main loop / diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    pub heartbeats_sent: u64,
    pub chaff_sent: u64,
    pub acks: u64,
    pub chaff_in: u64,
    pub bad: u64,
    pub send_errors: u64,
    pub received: u64,
}

/// Snapshot of link liveness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkStatus {
    /// Monotonic ms timestamp of the last authenticated ack.
    pub last_ack_ms: Option<u64>,
    /// Last round-trip time in ms (echoed heartbeat timestamp diff).
    pub rtt_ms: Option<u64>,
    /// Fixed-point ×100 seconds since last authenticated ack (HB sensor).
    pub hb_fixed: Option<i32>,
}

/// Node-side sealed UDP heartbeat/chaff client.
pub struct NodeLink {
    channel: Channel,
    params: LinkParams,
    seq: u64,
    next_beat_ms: u64,
    last_ack_ms: Option<u64>,
    rtt_ms: Option<u64>,
    pending_chaff: u32,
    next_chaff_ms: u64,
    rng: u64,
    stats: LinkStats,
}

impl NodeLink {
    /// Build from an established [`Channel`] (session id + derived keys),
    /// negotiated params, and a seed for chaff timing randomization (e.g. from
    /// the RNG peripheral; a zero seed is replaced with a fixed constant).
    pub fn new(channel: Channel, params: LinkParams, seed: u64) -> Result<Self, LinkError> {
        params.validate()?;
        Ok(Self {
            channel,
            params,
            seq: 0,
            next_beat_ms: 0,
            last_ack_ms: None,
            rtt_ms: None,
            pending_chaff: 0,
            next_chaff_ms: 0,
            rng: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
            stats: LinkStats::default(),
        })
    }

    /// Borrow the underlying sealed-UDP channel (for telemetry sends later).
    pub const fn channel(&self) -> &Channel {
        &self.channel
    }

    /// Mutable access to the sealed-UDP channel.
    pub fn channel_mut(&mut self) -> &mut Channel {
        &mut self.channel
    }

    /// Negotiated parameters.
    pub const fn params(&self) -> LinkParams {
        self.params
    }

    /// Running counters.
    pub const fn stats(&self) -> LinkStats {
        self.stats
    }

    /// Liveness snapshot at `now_ms`.
    pub fn status(&self, now_ms: u64) -> LinkStatus {
        LinkStatus {
            last_ack_ms: self.last_ack_ms,
            rtt_ms: self.rtt_ms,
            hb_fixed: self.heartbeat_lost(now_ms),
        }
    }

    /// Seconds since last authenticated ack, fixed-point ×100. `None` until
    /// the first authenticated ack (so HB stays missing/false offline).
    pub fn heartbeat_lost(&self, now_ms: u64) -> Option<i32> {
        let last = self.last_ack_ms?;
        let elapsed_ms = now_ms.saturating_sub(last);
        // ms / 10 == seconds * 100 (e.g. 30_000 ms -> 3000 = 30s).
        let fixed = elapsed_ms / 10;
        Some(fixed.min(i32::MAX as u64) as i32)
    }

    /// Advance the state machine: drain inbound datagrams, emit scheduled chaff,
    /// and send a heartbeat when due.
    pub fn tick<T: LinkTransport>(&mut self, transport: &mut T, now_ms: u64) {
        let mut buf = [0u8; DATAGRAM_SIZE + 1];
        let mut drained = 0usize;
        while drained < MAX_RECV_PER_TICK {
            let Some(n) = transport.recv(&mut buf) else {
                break;
            };
            drained += 1;
            self.stats.received = self.stats.received.wrapping_add(1);
            self.handle_datagram(&buf[..n], now_ms);
        }

        if self.pending_chaff > 0 && now_ms >= self.next_chaff_ms {
            let mut dg = [0u8; DATAGRAM_SIZE];
            match self.channel.chaff(&mut dg) {
                Ok(()) => {
                    if transport.send(&dg) {
                        self.stats.chaff_sent = self.stats.chaff_sent.wrapping_add(1);
                    } else {
                        self.stats.send_errors = self.stats.send_errors.wrapping_add(1);
                    }
                }
                Err(_) => self.stats.send_errors = self.stats.send_errors.wrapping_add(1),
            }
            self.pending_chaff -= 1;
            if self.pending_chaff > 0 {
                self.schedule_next_chaff(now_ms);
            }
        }

        if now_ms >= self.next_beat_ms {
            self.seq = self.seq.wrapping_add(1);
            let mut payload = [0u8; 16];
            payload[..8].copy_from_slice(&now_ms.to_be_bytes());
            payload[8..].copy_from_slice(&self.seq.to_be_bytes());
            let mut dg = [0u8; DATAGRAM_SIZE];
            match self.channel.seal(PacketType::Heartbeat, &payload, &mut dg) {
                Ok(()) => {
                    if transport.send(&dg) {
                        self.stats.heartbeats_sent = self.stats.heartbeats_sent.wrapping_add(1);
                    } else {
                        self.stats.send_errors = self.stats.send_errors.wrapping_add(1);
                    }
                }
                Err(_) => self.stats.send_errors = self.stats.send_errors.wrapping_add(1),
            }
            self.next_beat_ms = now_ms.saturating_add(self.params.heartbeat_ms as u64);

            let extra = self.chaff_for_beat();
            if extra > 0 {
                if self.pending_chaff == 0 {
                    self.schedule_next_chaff(now_ms);
                }
                self.pending_chaff = self.pending_chaff.saturating_add(extra);
            }
        }
    }

    fn schedule_next_chaff(&mut self, now_ms: u64) {
        let span = self.params.heartbeat_ms.max(1) as u64;
        let delay = 1 + (self.next_rand() % span);
        self.next_chaff_ms = now_ms.saturating_add(delay);
    }

    /// Random chaff count per real datagram, matching Go `chaffCount`.
    fn chaff_for_beat(&mut self) -> u32 {
        let (whole, rem, den) = self.params.chaff_ratio();
        if rem != 0 && den != 0 && (self.next_rand() % den as u64) < rem as u64 {
            whole + 1
        } else {
            whole
        }
    }

    /// xorshift64* PRNG (deterministic for tests, seeded from RNG on device).
    fn next_rand(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn handle_datagram(&mut self, dg: &[u8], now_ms: u64) {
        let mut payload = [0u8; MAX_PAYLOAD];
        match self.channel.open(dg, &mut payload) {
            Ok((PacketType::Chaff, _)) => {
                self.stats.chaff_in = self.stats.chaff_in.wrapping_add(1);
            }
            Ok((PacketType::HeartbeatAck, n)) => {
                if n >= 8 {
                    let echo = u64::from_be_bytes([
                        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                        payload[6], payload[7],
                    ]);
                    let rtt = now_ms.saturating_sub(echo);
                    self.rtt_ms = Some(rtt);
                    self.last_ack_ms = Some(now_ms);
                    self.stats.acks = self.stats.acks.wrapping_add(1);
                }
            }
            Ok((PacketType::Heartbeat, _)) | Ok((PacketType::Telemetry, _)) => {}
            Err(_) => self.stats.bad = self.stats.bad.wrapping_add(1),
        }
    }
}
