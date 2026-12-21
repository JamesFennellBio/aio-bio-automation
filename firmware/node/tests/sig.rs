//! Rule-table signature verification tests against real Go
//! `qslims/internal/crypto/sig` golden vectors (Ed25519ctx, purpose
//! `"qslims v1 rule table"`): valid, tampered, wrong-purpose, bad flags,
//! hybrid ML-DSA fail-closed, and signed TableStore apply.

#[allow(dead_code)]
mod data {
    include!("data/link_vectors.rs");
}

mod esp32_pin {
    include!("../../esp32/src/pinned_key.rs");
}

use data::*;
use qslims_node::kdf::PURPOSE_RULES;
use qslims_node::sig::{
    verify_ed25519_ctx, verify_rule_table_signature, verify_signature, RuleTableVerifier, SigError,
    ED25519_SIG_LEN, FLAG_MLDSA65, MAX_CONTEXT_LEN, MIN_SIG_LEN,
};
use qslims_node::table::{parse_signed_table, TableError, TableStore, TableVerifier};

fn verifier() -> RuleTableVerifier {
    RuleTableVerifier::new(RULE_TABLE_PUB_ED)
}

#[test]
fn go_golden_ed25519ctx_rule_table_signature_verifies() {
    assert_eq!(RULE_TABLE_SIG_ED.len(), MIN_SIG_LEN);
    assert_eq!(RULE_TABLE_SIG_ED[0], 0);
    assert_eq!(
        verify_signature(
            &RULE_TABLE_PUB_ED,
            PURPOSE_RULES.as_bytes(),
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_ED
        ),
        Ok(())
    );
    assert_eq!(
        verify_rule_table_signature(&RULE_TABLE_PUB_ED, &DEFAULT_TABLE, &RULE_TABLE_SIG_ED),
        Ok(())
    );

    let v = verifier();
    assert_eq!(v.public_key(), &RULE_TABLE_PUB_ED);
    assert!(v.verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_ED));

    // Direct Ed25519ctx helper accepts the Go signature and is sensitive to
    // the exact context bytes (Go Options{Context: purpose} mode).
    let mut ed_sig = [0u8; ED25519_SIG_LEN];
    ed_sig.copy_from_slice(&RULE_TABLE_SIG_ED[1..]);
    assert!(verify_ed25519_ctx(
        &RULE_TABLE_PUB_ED,
        PURPOSE_RULES.as_bytes(),
        &DEFAULT_TABLE,
        &ed_sig
    ));
    assert!(!verify_ed25519_ctx(
        &RULE_TABLE_PUB_ED,
        b"qslims v1 not the rule table",
        &DEFAULT_TABLE,
        &ed_sig
    ));
    // Plain Ed25519 (empty context) is a different algorithm from Ed25519ctx.
    assert!(!verify_ed25519_ctx(
        &RULE_TABLE_PUB_ED,
        b"",
        &DEFAULT_TABLE,
        &ed_sig
    ));
    // Context > 255 bytes rejected fail-closed.
    assert!(!verify_ed25519_ctx(
        &RULE_TABLE_PUB_ED,
        &[b'x'; MAX_CONTEXT_LEN + 1],
        &DEFAULT_TABLE,
        &ed_sig
    ));
    // Wrong public key rejected.
    let mut wrong_pub = RULE_TABLE_PUB_ED;
    wrong_pub[0] ^= 0x01;
    assert!(!verify_ed25519_ctx(
        &wrong_pub,
        PURPOSE_RULES.as_bytes(),
        &DEFAULT_TABLE,
        &ed_sig
    ));
}

#[test]
fn tampered_table_or_signature_rejected() {
    let v = verifier();

    // Tampered table byte with the original signature.
    let mut bad_table = DEFAULT_TABLE;
    bad_table[10] ^= 0x01;
    assert_eq!(
        verify_rule_table_signature(&RULE_TABLE_PUB_ED, &bad_table, &RULE_TABLE_SIG_ED),
        Err(SigError::Invalid)
    );
    assert!(!v.verify_rule_table(&bad_table, &RULE_TABLE_SIG_ED));

    // Tampered signature byte.
    for idx in [1usize, 32, 64] {
        let mut bad_sig = RULE_TABLE_SIG_ED;
        bad_sig[idx] ^= 0x01;
        assert_eq!(
            verify_rule_table_signature(&RULE_TABLE_PUB_ED, &DEFAULT_TABLE, &bad_sig),
            Err(SigError::Invalid),
            "tampered sig byte {idx}"
        );
        assert!(!v.verify_rule_table(&DEFAULT_TABLE, &bad_sig));
    }

    // Signature scalar S with high bits set is non-canonical.
    let mut bad_s = RULE_TABLE_SIG_ED;
    bad_s[64] |= 0xe0;
    assert_eq!(
        verify_rule_table_signature(&RULE_TABLE_PUB_ED, &DEFAULT_TABLE, &bad_s),
        Err(SigError::Invalid)
    );

    // Wrong key.
    let mut wrong_pub = RULE_TABLE_PUB_ED;
    wrong_pub[31] ^= 0x80;
    assert_eq!(
        verify_rule_table_signature(&wrong_pub, &DEFAULT_TABLE, &RULE_TABLE_SIG_ED),
        Err(SigError::Invalid)
    );
    assert!(
        !RuleTableVerifier::new(wrong_pub).verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_ED)
    );
}

#[test]
fn wrong_purpose_context_rejected() {
    // Real Go signature made with a different purpose/context must not verify
    // as a rule table...
    assert_eq!(
        verify_rule_table_signature(
            &RULE_TABLE_PUB_ED,
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_WRONG_PURPOSE
        ),
        Err(SigError::Invalid)
    );
    assert!(!verifier().verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_WRONG_PURPOSE));

    // ...but does verify under its own context, proving context is bound.
    assert_eq!(
        verify_signature(
            &RULE_TABLE_PUB_ED,
            b"qslims v1 not the rule table",
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_WRONG_PURPOSE
        ),
        Ok(())
    );
}

#[test]
fn bad_flags_and_malformed_wire_format_rejected() {
    let v = verifier();
    let check = |sig: &[u8]| verify_rule_table_signature(&RULE_TABLE_PUB_ED, &DEFAULT_TABLE, sig);

    // Too short / empty.
    assert_eq!(check(&[]), Err(SigError::Format));
    assert_eq!(check(&RULE_TABLE_SIG_ED[..64]), Err(SigError::Format));
    assert_eq!(check(&[0]), Err(SigError::Format));

    // Unknown flags (0x02, 0x80, 0xff).
    for flag in [0x02u8, 0x04, 0x80, 0xff] {
        let mut bad = RULE_TABLE_SIG_ED;
        bad[0] = flag;
        assert_eq!(check(&bad), Err(SigError::Format), "flag {flag:#x}");
        assert!(!v.verify_rule_table(&DEFAULT_TABLE, &bad));
    }

    // Classic flag with trailing bytes (Go sig.Verify rejects rest != empty).
    let mut trailing = RULE_TABLE_SIG_ED.to_vec();
    trailing.push(0);
    assert_eq!(check(&trailing), Err(SigError::Format));
    assert!(!v.verify_rule_table(&DEFAULT_TABLE, &trailing));
}

#[test]
fn mldsa_hybrid_flag_fails_closed() {
    let v = verifier();

    // Real Go hybrid signature = flag 0x01 | Ed25519 [64] | ML-DSA-65 [3309].
    assert_eq!(RULE_TABLE_SIG_PQ[0], FLAG_MLDSA65);
    assert!(RULE_TABLE_SIG_PQ.len() > MIN_SIG_LEN);
    assert_eq!(
        verify_rule_table_signature(&RULE_TABLE_PUB_ED, &DEFAULT_TABLE, &RULE_TABLE_SIG_PQ),
        Err(SigError::UnsupportedMlDsa)
    );
    assert!(!v.verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_PQ));
    // Even its classic half alone is valid, but we never ignore the PQ flag.
    assert_eq!(
        verify_rule_table_signature(
            &RULE_TABLE_PUB_ED,
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_PQ[..MIN_SIG_LEN]
        ),
        Err(SigError::UnsupportedMlDsa)
    );

    // Setting the hybrid flag on a classic-only 65-byte signature must not
    // downgrade/accept either (fail closed: no ML-DSA part).
    let mut downgraded = RULE_TABLE_SIG_ED;
    downgraded[0] = FLAG_MLDSA65;
    assert_eq!(
        verify_rule_table_signature(&RULE_TABLE_PUB_ED, &DEFAULT_TABLE, &downgraded),
        Err(SigError::UnsupportedMlDsa)
    );
    assert!(!v.verify_rule_table(&DEFAULT_TABLE, &downgraded));
}

#[test]
fn table_store_apply_signed_uses_real_go_verifier() {
    let mut store = TableStore::new();
    store.load_builtin(&DEFAULT_TABLE).unwrap();
    let previous = store.table().unwrap().clone();

    let (table, sig) = parse_signed_table(&SIGNED_BODY_GO).unwrap();
    assert_eq!(table, &DEFAULT_TABLE[..]);
    assert_eq!(sig, &RULE_TABLE_SIG_ED[..]);

    // Tampered body/table fails verification and keeps the previous table.
    let mut bad_body = SIGNED_BODY_GO;
    bad_body[2 + 10] ^= 0x01;
    assert_eq!(
        store.apply_signed(&bad_body, &verifier()),
        Err(TableError::SignatureRejected)
    );
    assert_eq!(store.table().unwrap(), &previous);

    // Wrong-purpose push rejected, previous table stays.
    let mut enc = qslims_test_enc::Enc::new();
    enc.bytes(&DEFAULT_TABLE);
    enc.bytes(&RULE_TABLE_SIG_WRONG_PURPOSE);
    assert_eq!(
        store.apply_signed(enc.as_slice(), &verifier()),
        Err(TableError::SignatureRejected)
    );
    assert_eq!(store.table().unwrap(), &previous);

    // Hybrid ML-DSA push rejected fail-closed, previous table stays.
    let mut enc_pq = qslims_test_enc::Enc::new();
    enc_pq.bytes(&DEFAULT_TABLE);
    enc_pq.bytes(&RULE_TABLE_SIG_PQ);
    assert_eq!(
        store.apply_signed(enc_pq.as_slice(), &verifier()),
        Err(TableError::SignatureRejected)
    );
    assert_eq!(store.table().unwrap(), &previous);

    // Real Go-signed body accepted and applied.
    store.apply_signed(&SIGNED_BODY_GO, &verifier()).unwrap();
    assert_eq!(store.table().unwrap().version(), 1);
    assert_eq!(store.table().unwrap().len(), 5);
}

#[test]
fn esp32_pinned_key_and_embedded_signed_table_match_go_vectors() {
    assert_eq!(esp32_pin::PINNED_RULE_TABLE_ED25519, RULE_TABLE_PUB_ED);
    let embedded = include_bytes!("../../esp32/table/default.qrul.signed");
    assert_eq!(embedded, &SIGNED_BODY_GO[..]);

    let mut store = TableStore::new();
    let verifier = RuleTableVerifier::new(esp32_pin::PINNED_RULE_TABLE_ED25519);
    store.apply_signed(embedded, &verifier).unwrap();
    assert_eq!(store.table().unwrap().version(), 1);
    assert_eq!(store.table().unwrap().len(), 5);
}

/// Minimal `u16 BE len ‖ bytes` encoder matching Go `transport.Enc.Bytes`.
mod qslims_test_enc {
    pub struct Enc {
        buf: Vec<u8>,
    }

    impl Enc {
        pub fn new() -> Self {
            Self { buf: Vec::new() }
        }
        pub fn bytes(&mut self, b: &[u8]) {
            self.buf.extend_from_slice(&(b.len() as u16).to_be_bytes());
            self.buf.extend_from_slice(b);
        }
        pub fn as_slice(&self) -> &[u8] {
            &self.buf
        }
    }
}
