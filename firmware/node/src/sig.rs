//! Real no_std hybrid signature verification for signed QRUL rule-table pushes.
//!
//! Go signs rule tables with `qslims/internal/crypto/sig`:
//!
//! ```text
//! wire: flags u8 | Ed25519 signature [64] | (flags & 0x01) ML-DSA-65 signature [3309]
//! Ed25519: crypto/ed25519 VerifyWithOptions(msg, sig,
//!          &ed25519.Options{Context: "qslims v1 rule table"})
//! ML-DSA-65: crypto/mldsa.Verify(pubML, msg, sig, &mldsa.Options{Context: purpose})
//! ```
//!
//! `Options{Context: non-empty}` in Go selects **Ed25519ctx** (RFC 8032 §5.1),
//! not plain Ed25519 and not Ed25519ph: both the challenge hash `k` and the
//! nonce hash prepend `dom2(0, context) = "SigEd25519 no Ed25519 collisions"
//! ‖ 0x00 ‖ len(context) ‖ context`. We implement that exact equation using
//! `curve25519-dalek` + `sha2` (no_std, no alloc, zero unsafe in this crate).
//!
//! ML-DSA-65 is FIPS 204 final pure ML-DSA (Algorithm 3 `ML-DSA.Verify` with
//! context): `mu = H(H(pk) ‖ 0x00 ‖ len(ctx) ‖ ctx ‖ msg)`. We use the
//! RustCrypto `ml-dsa` crate (`default-features = false`: no_std, no alloc,
//! no PKCS#8); it is cross-checked against real Go-produced golden vectors in
//! `tools/linkvectors`.
//!
//! Hybrid policy matches Go `sig.Verify` with `requirePQ = false` by default:
//!
//! * `flags = 0`: classic Ed25519ctx (no trailing bytes); a classic-only
//!   signature is still valid when an ML-DSA key is also pinned, unless the
//!   optional strict policy (`require_pq = true`) is enabled.
//! * `flags = 1`: BOTH the Ed25519ctx half and the trailing ML-DSA-65 half
//!   must verify. Neither half is ignored; a bad half rejects the signature.
//!   A hybrid signature always requires a pinned ML-DSA-65 public key.
//! * unknown flags, short signatures, wrong hybrid length, or trailing bytes
//!   after a classic signature are format errors (fail closed).

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use sha2::{Digest, Sha512};

use crate::kdf::PURPOSE_RULES;
use crate::table::TableVerifier;

/// Go `sig` wire flag: ML-DSA-65 signature follows the Ed25519 signature.
pub const FLAG_MLDSA65: u8 = 0x01;
/// Ed25519 signature size in the Go `sig` wire format.
pub const ED25519_SIG_LEN: usize = 64;
/// ML-DSA-65 signature size in the Go `sig` wire format (FIPS 204).
pub const MLDSA65_SIG_LEN: usize = 3309;
/// ML-DSA-65 public key size (FIPS 204).
pub const MLDSA65_PUB_LEN: usize = 1952;
/// Smallest well-formed Go `sig` wire encoding (flags + Ed25519 signature).
pub const MIN_SIG_LEN: usize = 1 + ED25519_SIG_LEN;
/// Full hybrid Go `sig` wire length (flags + Ed25519 + ML-DSA-65).
pub const HYBRID_SIG_LEN: usize = MIN_SIG_LEN + MLDSA65_SIG_LEN;

/// RFC 8032 `dom2(phflag=0, context)` prefix for Ed25519ctx.
const DOM2_CTX_PREFIX: &[u8] = b"SigEd25519 no Ed25519 collisions";
/// RFC 8032 phflag byte for Ed25519ctx (0 = not prehashed).
const DOM2_CTX_PHFLAG: u8 = 0x00;
/// Maximum context length for Ed25519ctx / Ed25519ph (RFC 8032) and ML-DSA.
pub const MAX_CONTEXT_LEN: usize = 255;

/// Signature verification failure (all variants reject the table push).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigError {
    /// Malformed wire format: too short, unknown flags, wrong hybrid length, or
    /// unexpected trailing bytes.
    Format,
    /// Ed25519ctx or ML-DSA-65 verification failed (bad signature, wrong key,
    /// wrong message or context).
    Invalid,
    /// Strict PQ policy requires an ML-DSA-65 signature and this one is classic-only.
    NeedPq,
    /// Signature carries an ML-DSA-65 half but no ML-DSA-65 public key is pinned.
    NoPqKey,
}

impl core::fmt::Display for SigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Format => f.write_str("sig: malformed signature"),
            Self::Invalid => f.write_str("sig: signature invalid"),
            Self::NeedPq => {
                f.write_str("sig: policy requires an ML-DSA signature and none is present")
            }
            Self::NoPqKey => {
                f.write_str("sig: signature has ML-DSA part but public key has no ML-DSA key")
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

/// Verify an FIPS 204 pure ML-DSA-65 signature with a context string,
/// matching Go `crypto/mldsa.Verify(pub, msg, sig,
/// &mldsa.Options{Context: context})`.
///
/// `context` must be at most 255 bytes. Any decode/verification failure
/// returns `false` (fail closed).
pub fn verify_mldsa65_ctx(
    pub_key: &[u8; MLDSA65_PUB_LEN],
    context: &[u8],
    message: &[u8],
    signature: &[u8; MLDSA65_SIG_LEN],
) -> bool {
    if context.len() > MAX_CONTEXT_LEN {
        return false;
    }
    let Ok(encoded_vk) = EncodedVerifyingKey::<MlDsa65>::try_from(pub_key.as_slice()) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&encoded_vk);
    let Ok(encoded_sig) = EncodedSignature::<MlDsa65>::try_from(signature.as_slice()) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa65>::decode(&encoded_sig) else {
        return false;
    };
    vk.verify_with_context(message, context, &sig)
}

/// Verify a Go `sig` wire signature over `message` with `context` purpose,
/// classic-only (no ML-DSA-65 public key pinned).
///
/// Format: `flags u8 | Ed25519 sig [64] | optional ML-DSA-65 sig`.
/// Classic `flags == 0` behavior is unchanged. A hybrid `flags & 0x01`
/// signature cannot be checked without an ML-DSA-65 key and returns
/// [`SigError::NoPqKey`] (never accepted without verifying both halves).
pub fn verify_signature(
    pub_ed: &[u8; 32],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    verify_signature_policy(pub_ed, None, context, message, signature, false)
}

/// Verify a Go `sig` wire signature with both pinned keys (hybrid capable,
/// policy `require_pq = false`).
///
/// Classic `flags == 0` signatures are accepted; hybrid `flags == 1`
/// signatures require BOTH Ed25519ctx and ML-DSA-65 halves to verify.
pub fn verify_signature_hybrid(
    pub_ed: &[u8; 32],
    pub_ml: &[u8; MLDSA65_PUB_LEN],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    verify_signature_policy(pub_ed, Some(pub_ml), context, message, signature, false)
}

/// Full Go `sig.Verify` parity with explicit policy.
///
/// Mirrors `sig.Verify(pub, purpose, msg, sig, requirePQ)`:
/// * `flags == 0`: classic Ed25519ctx only; rejects trailing bytes; if
///   `require_pq` is true returns [`SigError::NeedPq`].
/// * `flags == 1`: requires a pinned ML-DSA-65 key, exact
///   `1 + 64 + 3309`-byte length, and BOTH halves to verify.
/// * any other flags or malformed lengths return [`SigError::Format`].
pub fn verify_signature_policy(
    pub_ed: &[u8; 32],
    pub_ml: Option<&[u8; MLDSA65_PUB_LEN]>,
    context: &[u8],
    message: &[u8],
    signature: &[u8],
    require_pq: bool,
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
        if require_pq {
            return Err(SigError::NeedPq);
        }
        return Ok(());
    }
    // Hybrid signature: Go requires a pinned ML key and BOTH halves to verify.
    let pub_ml = pub_ml.ok_or(SigError::NoPqKey)?;
    let mut ml_sig = [0u8; MLDSA65_SIG_LEN];
    if rest.len() != MLDSA65_SIG_LEN {
        return Err(SigError::Format);
    }
    ml_sig.copy_from_slice(rest);
    if verify_mldsa65_ctx(pub_ml, context, message, &ml_sig) {
        Ok(())
    } else {
        Err(SigError::Invalid)
    }
}

/// Verify a rule-table signature under the fixed Go purpose context
/// `"qslims v1 rule table"` (classic-only, no ML-DSA key pinned).
pub fn verify_rule_table_signature(
    pub_ed: &[u8; 32],
    table: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    verify_signature(pub_ed, PURPOSE_RULES.as_bytes(), table, signature)
}

/// Verify a hybrid-capable rule-table signature under the fixed Go purpose
/// context `"qslims v1 rule table"` with both pinned public keys.
pub fn verify_rule_table_signature_hybrid(
    pub_ed: &[u8; 32],
    pub_ml: &[u8; MLDSA65_PUB_LEN],
    table: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    verify_signature_hybrid(pub_ed, pub_ml, PURPOSE_RULES.as_bytes(), table, signature)
}

/// Pinned rule-table verifier implementing the node [`TableVerifier`] hook.
///
/// Carries the pinned Ed25519 key and optional pinned ML-DSA-65 public key;
/// signs/verifies under the fixed purpose [`PURPOSE_RULES`]. Use
/// [`RuleTableVerifier::new_hybrid`] with both pinned keys to accept classic
/// and hybrid (`flags = 0x01`, both halves verified) pushes. The classic-only
/// [`RuleTableVerifier::new`] accepts classic pushes and rejects hybrid ones
/// (`NoPqKey`). [`RuleTableVerifier::with_require_pq`] enables strict
/// `requirePQ` policy (classic-only pushes rejected with `NeedPq`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleTableVerifier {
    pub_ed: [u8; 32],
    pub_ml: Option<[u8; MLDSA65_PUB_LEN]>,
    require_pq: bool,
}

impl RuleTableVerifier {
    /// Construct from the pinned 32-byte Ed25519 public key (classic-only;
    /// hybrid `flags = 0x01` signatures fail closed with `NoPqKey`).
    pub const fn new(pub_ed: [u8; 32]) -> Self {
        Self {
            pub_ed,
            pub_ml: None,
            require_pq: false,
        }
    }

    /// Construct from both pinned public keys: classic pushes accepted,
    /// hybrid pushes require BOTH Ed25519ctx and ML-DSA-65 to verify.
    pub const fn new_hybrid(pub_ed: [u8; 32], pub_ml: [u8; MLDSA65_PUB_LEN]) -> Self {
        Self {
            pub_ed,
            pub_ml: Some(pub_ml),
            require_pq: false,
        }
    }

    /// Enable/disable strict PQ policy (mirrors Go `sig.Verify` `requirePQ`).
    /// With `true`, classic-only signatures are rejected with `NeedPq`.
    pub const fn with_require_pq(mut self, require_pq: bool) -> Self {
        self.require_pq = require_pq;
        self
    }

    /// The pinned Ed25519 public key.
    pub const fn public_key(&self) -> &[u8; 32] {
        &self.pub_ed
    }

    /// The pinned ML-DSA-65 public key, if present.
    pub const fn mldsa_public_key(&self) -> Option<&[u8; MLDSA65_PUB_LEN]> {
        self.pub_ml.as_ref()
    }

    /// Whether strict `requirePQ` policy is enabled.
    pub const fn require_pq(&self) -> bool {
        self.require_pq
    }
}

impl TableVerifier for RuleTableVerifier {
    fn verify_rule_table(&self, table: &[u8], signature: &[u8]) -> bool {
        verify_signature_policy(
            &self.pub_ed,
            self.pub_ml.as_ref(),
            PURPOSE_RULES.as_bytes(),
            table,
            signature,
            self.require_pq,
        )
        .is_ok()
    }
}
