//! Control-channel wire packet framing, exact Go `transport/wire.go` parity.
//!
//! ```text
//! sendertype u8 ‖ msgtype u8 ‖ msglen u32 ‖ msg[msglen] ‖ checksum[32] ‖ epoch# u64 ‖ eon# u32
//! ```
//!
//! All integers big-endian. `checksum = BLAKE3-256(wireCtx ‖ sendertype ‖ msgtype
//! ‖ msglen ‖ msg ‖ epoch# ‖ eon#)` where `wireCtx = "qslims v1 wire packet"`
//! (raw context bytes, not length-prefixed). The TLS 1.3 + ML-KEM/X25519
//! channel provides confidentiality/AEAD; this checksum catches corruption and
//! carries routing/era fields. The node-side rule-table request/response
//! (`MRuleReq` -> `MStatus`) rides on this framing inside the control channel.

use blake3::Hasher;

/// Domain-separation context prepended to every checksum.
pub const WIRE_CONTEXT: &str = "qslims v1 wire packet";
/// Fixed packet overhead: sender(1)+type(1)+len(4)+checksum(32)+epoch(8)+eon(4).
pub const WIRE_OVERHEAD: usize = 2 + 4 + 32 + 8 + 4;
/// Wire protocol epoch (Go `WireEpoch`).
pub const WIRE_EPOCH: u64 = 1;
/// Wire eon number when none is published/known (Go `WireEon`).
pub const WIRE_EON: u32 = 0;

/// Sender type bytes (Go `SenderType`).
pub const SENDER_NODE: u8 = 1;
pub const SENDER_SERVER: u8 = 2;

/// Message type bytes (Go `MsgType`; keep in sync with `go/internal/transport/wire.go`).
pub const M_CLIENT_HELLO: u8 = 1;
pub const M_SERVER_HELLO: u8 = 2;
pub const M_CLIENT_AUTH: u8 = 3;
pub const M_WELCOME: u8 = 4;
pub const M_ROOT_REPORT: u8 = 5;
pub const M_STATUS_REQ: u8 = 6;
pub const M_STATUS: u8 = 7;
pub const M_ERROR: u8 = 8;
pub const M_BYE: u8 = 9;
pub const M_LEAF_SUBMIT: u8 = 10;
pub const M_CKPT_REQ: u8 = 11;
pub const M_CO_SIGN: u8 = 12;
pub const M_RULE_PUSH: u8 = 13;
pub const M_RULE_REQ: u8 = 14;

/// Errors from wire framing / checksum verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Output buffer too small.
    OutputTooSmall { need: usize, got: usize },
    /// Body length exceeds `u32` or malformed frame length.
    Frame,
    /// BLAKE3 checksum mismatch.
    Checksum,
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OutputTooSmall { need, got } => {
                write!(f, "wire: output too small ({got} < {need})")
            }
            Self::Frame => f.write_str("wire: bad frame"),
            Self::Checksum => f.write_str("wire: wire checksum mismatch"),
        }
    }
}

impl core::error::Error for WireError {}

/// Borrowed verified wire packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WirePacketRef<'a> {
    pub sender: u8,
    pub msg_type: u8,
    pub body: &'a [u8],
    pub epoch: u64,
    pub eon: u32,
}

fn checksum(sender: u8, msg_type: u8, body: &[u8], epoch: u64, eon: u32) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(WIRE_CONTEXT.as_bytes());
    h.update(&[sender, msg_type]);
    h.update(&(body.len() as u32).to_be_bytes());
    h.update(body);
    h.update(&epoch.to_be_bytes());
    h.update(&eon.to_be_bytes());
    *h.finalize().as_bytes()
}

/// Encode one control frame into `out`; returns the number of bytes written.
pub fn encode_packet(
    sender: u8,
    msg_type: u8,
    body: &[u8],
    epoch: u64,
    eon: u32,
    out: &mut [u8],
) -> Result<usize, WireError> {
    let body_len = u32::try_from(body.len()).map_err(|_| WireError::Frame)?;
    let need = WIRE_OVERHEAD
        .checked_add(body.len())
        .ok_or(WireError::Frame)?;
    if out.len() < need {
        return Err(WireError::OutputTooSmall {
            need,
            got: out.len(),
        });
    }
    out[0] = sender;
    out[1] = msg_type;
    out[2..6].copy_from_slice(&body_len.to_be_bytes());
    out[6..6 + body.len()].copy_from_slice(body);
    let ck = checksum(sender, msg_type, body, epoch, eon);
    let ck_pos = 6 + body.len();
    out[ck_pos..ck_pos + 32].copy_from_slice(&ck);
    out[ck_pos + 32..ck_pos + 40].copy_from_slice(&epoch.to_be_bytes());
    out[ck_pos + 40..ck_pos + 44].copy_from_slice(&eon.to_be_bytes());
    Ok(need)
}

/// Verify and parse a control frame from a borrowed buffer.
pub fn verify_packet(pkt: &[u8]) -> Result<WirePacketRef<'_>, WireError> {
    if pkt.len() < WIRE_OVERHEAD {
        return Err(WireError::Frame);
    }
    let sender = pkt[0];
    let msg_type = pkt[1];
    let body_len = u32::from_be_bytes([pkt[2], pkt[3], pkt[4], pkt[5]]) as usize;
    let need = WIRE_OVERHEAD
        .checked_add(body_len)
        .ok_or(WireError::Frame)?;
    if pkt.len() != need {
        return Err(WireError::Frame);
    }
    let body = &pkt[6..6 + body_len];
    let ck_pos = 6 + body_len;
    let mut epoch_bytes = [0u8; 8];
    epoch_bytes.copy_from_slice(&pkt[ck_pos + 32..ck_pos + 40]);
    let epoch = u64::from_be_bytes(epoch_bytes);
    let mut eon_bytes = [0u8; 4];
    eon_bytes.copy_from_slice(&pkt[ck_pos + 40..ck_pos + 44]);
    let eon = u32::from_be_bytes(eon_bytes);

    let want = checksum(sender, msg_type, body, epoch, eon);
    let got = &pkt[ck_pos..ck_pos + 32];
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= want[i] ^ got[i];
    }
    if diff != 0 {
        return Err(WireError::Checksum);
    }
    Ok(WirePacketRef {
        sender,
        msg_type,
        body,
        epoch,
        eon,
    })
}
