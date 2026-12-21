//! Real no_std signature verification for signed QRUL rule-table pushes.
//!
//! Go signs rule tables with `qslims/internal/crypto/sig`:
//!
//! ```text
//! wire: flags u8 | Ed25519 signature [64] | (flags & 0x01) ML-DSA-65 signature
//! Ed25519: crypto/ed25519 VerifyWithOptions(msg, sig,
//!          &ed25519.Options{Context: "qslims v1 rule table"})
//! ```
//!
//! `Options{Context: non-empty}` in Go selects **Ed25519ctx** (RFC 8032 §5.1),
//! not plain Ed25519 and not Ed25519ph: both the challenge hash `k` and the
//! nonce hash prepend `dom2(0, context) = "SigEd25519 no Ed25519 collisions"
//! ‖ 0x00 ‖ len(context) ‖ context`. We implement that exact equation using
//! `curve25519-dalek` + `sha2` (no_std, no alloc, zero unsafe in this crate),
//! and cross-check against real Go-produced golden vectors in
//! `tools/linkvectors`.
//!
//! ML-DSA policy: a `flags & FLAG_MLDSA65` signature is **fail-closed**
//! ([`SigError::UnsupportedMlDsa`]). We never ignore the post-quantum half and
//! never silently accept a classic-only downgrade of a hybrid signature. When
//! an ML-DSA-65 verifier is added, extend [`verify_signature`] to verify the
//! trailing ML-DSA part too (Go requires both halves to verify).

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};

use crate::kdf::PURPOSE_RULES;
use crate::table::TableVerifier;

/// Go `sig` wire flag: ML-DSA-65 signature follows the Ed25519 signature.
pub const FLAG_MLDSA65: u8 = 0x01;
/// Ed25519 signature size in the Go `sig` wire format.
pub const ED25519_SIG_LEN: usize = 64;
/// Smallest well-formed Go `sig` wire encoding (flags + Ed25519 signature).
pub const MIN_SIG_LEN: usize = 1 + ED25519_SIG_LEN;

/// RFC 8032 `dom2(phflag=0, context)` prefix for Ed25519ctx.
const DOM2_CTX_PREFIX: &[u8] = b"SigEd25519 no Ed25519 collisions";
/// RFC 8032 phflag byte for Ed25519ctx (0 = not prehashed).
const DOM2_CTX_PHFLAG: u8 = 0x00;
/// Maximum context length for Ed25519ctx / Ed25519ph (RFC 8032).
pub const MAX_CONTEXT_LEN: usize = 255;

/// Signature verification failure (all variants reject the table push).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigError {
    /// Malformed wire format: too short, unknown flags, or unexpected trailing bytes.
    Format,
    /// Ed25519ctx verification failed (bad signature, wrong key, wrong message or context).
    Invalid,
    /// Hybrid PQ flag is set but no ML-DSA-65 verifier is linked; fail closed.
    UnsupportedMlDsa,
}

impl core::fmt::Display for SigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Format => f.write_str("sig: malformed signature"),
            Self::Invalid => f.write_str("sig: signature invalid"),
            Self::UnsupportedMlDsa => {
                f.write_str("sig: ML-DSA-65 signature present but verifier unavailable")
            }
        }
    }
}

impl core::error::Error for SigError {}

/// Verify an RFC 8032 Ed25519ctx signature, matching Go
/// `crypto/ed25519.VerifyWithOptions(..., &ed25519.Options{Context: context})`
/// (and `VerifyCtx`).
///
/// `context` must be at most 255 bytes. Any parse/decode failure returns
/// `false` (fail closed).
pub fn verify_ed25519_ctx(
    pub_key: &[u8; 32],
    context: &[u8],
    message: &[u8],
    signature: &[u8; ED25519_SIG_LEN],
) -> bool {
    if context.len() > MAX_CONTEXT_LEN {
        return false;
    }
    // Go quick check: top three bits of S must be clear (S < L < 2^253).
    if signature[63] & 0xe0 != 0 {
        return false;
    }
    let Some(a) = CompressedEdwardsY(*pub_key).decompress() else {
        return false;
    };
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&signature[32..]);
    let Some(s) = Scalar::from_canonical_bytes(s_bytes).into_option() else {
        return false;
    };

    // k = SHA-512(dom2(0, ctx) || R || A || M) mod L
    let mut h = Sha512::new();
    h.update(DOM2_CTX_PREFIX);
    h.update([DOM2_CTX_PHFLAG, context.len() as u8]);
    h.update(context);
    h.update(&signature[..32]);
    h.update(pub_key);
    h.update(message);
    let digest = h.finalize();
    let mut hram = [0u8; 64];
    hram.copy_from_slice(&digest);
    let k = Scalar::from_bytes_mod_order_wide(&hram);

    // Check [S]B - [k]A == R (Go: VarTimeDoubleScalarBaseMult(k, -A, S)).
    let minus_a = -a;
    let r = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &minus_a, &s);
    r.compress().to_bytes() == signature[..32]
}

/// Verify a Go `sig` wire signature over `message` with `context` purpose.
///
/// Format: `flags u8 | Ed25519 sig [64] | optional ML-DSA-65 sig`.
/// Mirrors Go `sig.Verify(..., requirePQ=false)` except that any signature
/// carrying the ML-DSA flag is rejected fail-closed until an ML-DSA-65
/// verifier is added; unknown flags and trailing bytes are format errors.
pub fn verify_signature(
    pub_ed: &[u8; 32],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    if signature.len() < MIN_SIG_LEN {
        return Err(SigError::Format);
    }
    let flags = signature[0];
    if flags & !FLAG_MLDSA65 != 0 {
        return Err(SigError::Format);
    }
    let mut ed_sig = [0u8; ED25519_SIG_LEN];
    ed_sig.copy_from_slice(&signature[1..MIN_SIG_LEN]);
    if !verify_ed25519_ctx(pub_ed, context, message, &ed_sig) {
        return Err(SigError::Invalid);
    }
    let rest = &signature[MIN_SIG_LEN..];
    if flags & FLAG_MLDSA65 == 0 {
        if !rest.is_empty() {
            return Err(SigError::Format);
        }
        return Ok(());
    }
    // Hybrid signature: Go requires BOTH halves to verify. We have no ML-DSA
    // verifier yet, so never accept (and never fall back to classic-only).
    Err(SigError::UnsupportedMlDsa)
}

/// Verify a rule-table signature under the fixed Go purpose context
/// `"qslims v1 rule table"`.
pub fn verify_rule_table_signature(
    pub_ed: &[u8; 32],
    table: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    verify_signature(pub_ed, PURPOSE_RULES.as_bytes(), table, signature)
}

/// Pinned Ed25519 verifier implementing the node [`TableVerifier`] hook.
///
/// Signs/verifies only classic Ed25519 (`flags == 0`, 65-byte wire sig) with
/// the fixed purpose [`PURPOSE_RULES`]. Hybrid `flags & 0x01` pushes are
/// rejected fail-closed until ML-DSA-65 support is linked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleTableVerifier {
    pub_ed: [u8; 32],
}

impl RuleTableVerifier {
    /// Construct from the pinned 32-byte Ed25519 public key.
    pub const fn new(pub_ed: [u8; 32]) -> Self {
        Self { pub_ed }
    }

    /// The pinned Ed25519 public key.
    pub const fn public_key(&self) -> &[u8; 32] {
        &self.pub_ed
    }
}

impl TableVerifier for RuleTableVerifier {
    fn verify_rule_table(&self, table: &[u8], signature: &[u8]) -> bool {
        verify_rule_table_signature(&self.pub_ed, table, signature).is_ok()
    }
}
