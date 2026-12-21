//! BLAKE3-KDF matching `go/internal/crypto/qhash`.
//!
//! Go's `qhash.KDF(context, out, materials...)` uses BLAKE3 `derive_key` mode
//! over the concatenation of length-prefixed materials (`u32 BE len ‖ bytes`).
//! The node only needs 32-byte keys, so this module exposes the fixed-size
//! `kdf32` helper and the UDP session-key hook.

use blake3::Hasher;

/// Context for the node -> server UDP key (`transport.ctxC2S`).
pub const CONTEXT_UDP_C2S: &str = "qslims v1 udp c2s";
/// Context for the server -> node UDP key (`transport.ctxS2C`).
pub const CONTEXT_UDP_S2C: &str = "qslims v1 udp s2c";
/// Context for the rule-table signature purpose (`transport.PurposeRules`).
/// The verifier hook receives this context separately; kept here for parity.
pub const PURPOSE_RULES: &str = "qslims v1 rule table";

/// BLAKE3 derive_key over `materials`, each prefixed with its length (`u32 BE`).
///
/// Streaming updates are equivalent to concatenating the prefixed materials
/// and hashing once, and avoid any heap allocation.
pub fn kdf32(context: &str, materials: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Hasher::new_derive_key(context);
    for m in materials {
        hasher.update(&(m.len() as u32).to_be_bytes());
        hasher.update(m);
    }
    *hasher.finalize().as_bytes()
}

/// Derive the per-direction UDP keys from the 32-byte app-handshake session key.
///
/// Once the PQ TLS 1.3 + ML-KEM/X25519 handshake yields `k` (and session id
/// `id`), the node constructs `Channel::new(id, c2s, s2c)`.
pub fn derive_udp_keys(session_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let m: &[u8] = session_key;
    (kdf32(CONTEXT_UDP_C2S, &[m]), kdf32(CONTEXT_UDP_S2C, &[m]))
}

/// Server-side perspective helper (`send = s2c`, `recv = c2s`).
pub fn derive_udp_keys_server(session_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let (c2s, s2c) = derive_udp_keys(session_key);
    (s2c, c2s)
}
