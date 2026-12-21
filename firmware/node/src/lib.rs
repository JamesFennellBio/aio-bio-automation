//! Q-SLIMS node core for ESP32-C6/C3 firmware (no_std, no allocator, zero unsafe).
//!
//! This crate is the chip-independent half of the node firmware:
//!
//! * [`udp`]: exact Go-parity 512-byte sealed UDP datagram (ChaCha20-Poly1305,
//!   per-direction keys, 1024-wide replay window, chaff indistinguishable on
//!   the wire),
//! * [`kdf`]: BLAKE3 derive_key KDF matching `go/internal/crypto/qhash`
//!   (`qslims v1 udp c2s/s2c` session-key hooks),
//! * [`link`]: node-side heartbeat + chaff state machine behind a
//!   [`link::LinkTransport`] trait; [`net::UdpTransport`] adapts any
//!   non-blocking [`net::DatagramSocket`] to it (host loopback/fake socket or
//!   the ESP32 Wi-Fi/UDP socket); without a transport `HB` stays missing/false,
//! * [`sig`]: real no_std Ed25519ctx + ML-DSA-65 verification of Go `sig`
//!   rule-table signatures (purpose `"qslims v1 rule table"`), classic
//!   `flags=0` and hybrid `flags=1` (both halves required),
//! * [`table`]: pulled/signed QRUL table apply with fail-closed
//!   decode/validate/verifier hooks,
//! * [`wire`]: control-channel wire packet framing (exact Go layout and BLAKE3
//!   checksum) for rule-table request/response frames,
//! * [`hardware`]: pure pin map, LEDC PWM duty mapping, ADC1 mV -> fixed-point
//!   sensor calibration and PCNT tachometer RPM conversion (host-testable).
//!
//! The full PQ TLS 1.3 + ML-KEM-768/X25519 app handshake is still not
//! implemented here: once the handshake yields the 32-byte session key `k`
//! and 8-byte session id, call [`kdf::derive_udp_keys`] and construct a
//! [`udp::Channel`] / [`link::NodeLink`]. A platform datagram socket attaches
//! through [`net::UdpTransport`] + [`net::DatagramSocket`]. Signed rule tables
//! are verified by [`sig::RuleTableVerifier`] (pinned Ed25519 + ML-DSA-65 keys;
//! see [`sig`]) through the [`table::TableVerifier`] hook.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod hardware;
pub mod kdf;
pub mod link;
pub mod net;
pub mod sig;
pub mod table;
pub mod udp;
pub mod wire;
