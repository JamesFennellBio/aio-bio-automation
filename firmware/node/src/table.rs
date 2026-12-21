//! Pulled and signed QRUL rule-table storage with fail-closed apply.
//!
//! The server serves the current table as raw QRUL bytes in the authenticated
//! control channel (`MRuleReq` -> `MStatus` body), and an opnode push carries
//! `Enc.Bytes(table) ‖ Enc.Bytes(signature)` (`MRulePush`), where each
//! `Bytes` is a `u16 BE` length prefix. The signature is over the table bytes
//! with purpose `"qslims v1 rule table"` (`crate::kdf::PURPOSE_RULES`).
//!
//! Verification crypto is behind [`TableVerifier`]. The real node verifier is
//! [`crate::sig::RuleTableVerifier`]: it checks the Go `sig` wire format
//! (`flags u8 | Ed25519ctx sig [64] | optional ML-DSA-65`) with what Go
//! `crypto/ed25519.VerifyWithOptions{Context: "qslims v1 rule table"}` does,
//! under the pinned opnode/server Ed25519 key, and ML-DSA-65 (`flags&1`, both
//! halves required) with the pinned ML-DSA-65 public key. Any
//! decode/validate/verifier failure leaves the previous table untouched (fail
//! closed).

use qrul::{DecodeError, Table, ValidationError, HEADER_LEN, INSTR_LEN, MAX_RULES};

/// Largest canonical QRUL table accepted by the fixed `qrul` VM.
pub const MAX_TABLE_BYTES: usize = HEADER_LEN + MAX_RULES * INSTR_LEN;

/// Errors from table parsing/validation/apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableError {
    /// Empty table body.
    Empty,
    /// Table longer than [`MAX_TABLE_BYTES`].
    TooLarge { got: usize },
    /// Signed envelope / length prefix malformed or trailing bytes.
    Frame,
    /// QRUL decoder refused the bytes.
    Decode(DecodeError),
    /// Loader validation refused unknown sensor/cmp/act/aop.
    Invalid(ValidationError),
    /// Signature verifier returned false.
    SignatureRejected,
}

impl core::fmt::Display for TableError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("table: empty"),
            Self::TooLarge { got } => write!(f, "table: too large ({got} > {MAX_TABLE_BYTES})"),
            Self::Frame => f.write_str("table: bad signed-table frame"),
            Self::Decode(e) => write!(f, "table: {e}"),
            Self::Invalid(e) => write!(f, "table: {e}"),
            Self::SignatureRejected => f.write_str("table: signature rejected"),
        }
    }
}

impl core::error::Error for TableError {}

/// Signature verification hook for signed rule-table pushes.
///
/// `table` is the exact QRUL byte slice that was signed; `signature` is the
/// Go `sig` wire encoding (alg flags first). Implementations must verify with
/// the pinned identity key and purpose [`crate::kdf::PURPOSE_RULES`], failing
/// closed (`false`) on any parse/algorithm/verification error.
///
/// [`crate::sig::RuleTableVerifier`] is the real no_std implementation used
/// by the firmware and node tests.
pub trait TableVerifier {
    /// Verify `signature` over `table` with purpose `"qslims v1 rule table"`.
    fn verify_rule_table(&self, table: &[u8], signature: &[u8]) -> bool;
}

/// Split `u16 BE len ‖ table ‖ u16 BE len ‖ sig` (Go `Enc.Bytes` layout).
/// Trailing bytes are rejected, matching Go `Dec.Done`.
pub fn parse_signed_table(body: &[u8]) -> Result<(&[u8], &[u8]), TableError> {
    if body.len() < 4 {
        return Err(TableError::Frame);
    }
    let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
    let tstart: usize = 2;
    let tend = tstart.checked_add(tlen).ok_or(TableError::Frame)?;
    if tend + 2 > body.len() {
        return Err(TableError::Frame);
    }
    let slen = u16::from_be_bytes([body[tend], body[tend + 1]]) as usize;
    let sstart = tend + 2;
    let send = sstart.checked_add(slen).ok_or(TableError::Frame)?;
    if send != body.len() {
        return Err(TableError::Frame);
    }
    Ok((&body[tstart..tend], &body[sstart..send]))
}

/// Current node QRUL table with atomic fail-closed replacement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableStore {
    table: Option<Table>,
}

impl TableStore {
    /// Empty store (no table loaded yet; run rules only after load succeeds).
    pub const fn new() -> Self {
        Self { table: None }
    }

    /// The currently active table, if any.
    pub const fn table(&self) -> Option<&Table> {
        self.table.as_ref()
    }

    /// True once a valid table has been loaded.
    pub const fn is_loaded(&self) -> bool {
        self.table.is_some()
    }

    /// Load the flash-linked built-in table. Decode + validate must succeed.
    pub fn load_builtin(&mut self, bytes: &[u8]) -> Result<(), TableError> {
        self.accept(bytes)
    }

    /// Apply a table pulled from the authenticated server control channel
    /// (`MRuleReq` -> `MStatus` body). The transport authenticates the channel
    /// (pinned PQ TLS + wire checksum); this method enforces QRUL bounds,
    /// decode and loader validation and only swaps on complete success.
    pub fn apply_pulled(&mut self, raw: &[u8]) -> Result<(), TableError> {
        self.accept(raw)
    }

    /// Parse a signed push body (`Enc(table) ‖ Enc(sig)`), verify through the
    /// hook, then decode/validate and swap. On any failure the old table stays.
    pub fn apply_signed(
        &mut self,
        body: &[u8],
        verifier: &dyn TableVerifier,
    ) -> Result<(), TableError> {
        let (table, sig) = parse_signed_table(body)?;
        if !verifier.verify_rule_table(table, sig) {
            return Err(TableError::SignatureRejected);
        }
        self.accept(table)
    }

    fn accept(&mut self, bytes: &[u8]) -> Result<(), TableError> {
        if bytes.is_empty() {
            return Err(TableError::Empty);
        }
        if bytes.len() > MAX_TABLE_BYTES {
            return Err(TableError::TooLarge { got: bytes.len() });
        }
        let decoded = Table::decode(bytes).map_err(TableError::Decode)?;
        decoded.validate().map_err(TableError::Invalid)?;
        self.table = Some(decoded);
        Ok(())
    }
}
