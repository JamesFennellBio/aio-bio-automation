//! Rule-table signature verification tests against real Go
//! `qslims/internal/crypto/sig` golden vectors: Ed25519ctx + ML-DSA-65
//! hybrid wire (`flags u8 | Ed25519[64] | ML-DSA-65[3309]`), purpose
//! `"qslims v1 rule table"`. Covers valid classic/hybrid, tampered message,
//! wrong purpose, wrong Ed/ML keys, bad flags/malformed lengths, strict PQ
//! policy, and signed TableStore apply.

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
    verify_ed25519_ctx, verify_mldsa65_ctx, verify_rule_table_signature,
    verify_rule_table_signature_hybrid, verify_signature, verify_signature_hybrid,
    verify_signature_policy, RuleTableVerifier, SigError, ED25519_SIG_LEN, FLAG_MLDSA65,
    HYBRID_SIG_LEN, MAX_CONTEXT_LEN, MIN_SIG_LEN, MLDSA65_PUB_LEN, MLDSA65_SIG_LEN,
};
use qslims_node::table::{parse_signed_table, TableError, TableStore, TableVerifier};

/// Classic-only verifier (legacy constructor; no ML-DSA key).
fn verifier() -> RuleTableVerifier {
    RuleTableVerifier::new(RULE_TABLE_PUB_ED)
}

/// Hybrid-capable verifier with both real Go-pinned public keys.
fn hybrid_verifier() -> RuleTableVerifier {
    RuleTableVerifier::new_hybrid(RULE_TABLE_PUB_ED, RULE_TABLE_PUB_MLDSA65)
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
    assert_eq!(v.mldsa_public_key(), None);
    assert!(!v.require_pq());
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
fn go_golden_mldsa65_hybrid_rule_table_signature_verifies() {
    // Real Go hybrid signature = flag 0x01 | Ed25519[64] | ML-DSA-65[3309].
    assert_eq!(RULE_TABLE_SIG_PQ.len(), HYBRID_SIG_LEN);
    assert_eq!(RULE_TABLE_PUB_MLDSA65.len(), MLDSA65_PUB_LEN);
    assert_eq!(RULE_TABLE_SIG_PQ[0], FLAG_MLDSA65);

    // Direct FIPS 204 ML-DSA-65 with context helper accepts the trailing
    // ML-DSA-65 golden signature from Go crypto/mldsa.
    let mut ml_sig = [0u8; MLDSA65_SIG_LEN];
    ml_sig.copy_from_slice(&RULE_TABLE_SIG_PQ[MIN_SIG_LEN..]);
    assert!(verify_mldsa65_ctx(
        &RULE_TABLE_PUB_MLDSA65,
        PURPOSE_RULES.as_bytes(),
        &DEFAULT_TABLE,
        &ml_sig
    ));
    // Plain ML-DSA (empty context) and wrong context are different messages.
    assert!(!verify_mldsa65_ctx(
        &RULE_TABLE_PUB_MLDSA65,
        b"",
        &DEFAULT_TABLE,
        &ml_sig
    ));
    assert!(!verify_mldsa65_ctx(
        &RULE_TABLE_PUB_MLDSA65,
        b"qslims v1 not the rule table",
        &DEFAULT_TABLE,
        &ml_sig
    ));
    assert!(!verify_mldsa65_ctx(
        &RULE_TABLE_PUB_MLDSA65,
        &[b'x'; MAX_CONTEXT_LEN + 1],
        &DEFAULT_TABLE,
        &ml_sig
    ));

    // Both wire-level hybrid helpers + hybrid verifier accept it.
    assert_eq!(
        verify_signature_hybrid(
            &RULE_TABLE_PUB_ED,
            &RULE_TABLE_PUB_MLDSA65,
            PURPOSE_RULES.as_bytes(),
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_PQ
        ),
        Ok(())
    );
    assert_eq!(
        verify_rule_table_signature_hybrid(
            &RULE_TABLE_PUB_ED,
            &RULE_TABLE_PUB_MLDSA65,
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_PQ
        ),
        Ok(())
    );

    let v = hybrid_verifier();
    assert_eq!(v.public_key(), &RULE_TABLE_PUB_ED);
    assert_eq!(v.mldsa_public_key(), Some(&RULE_TABLE_PUB_MLDSA65));
    assert!(!v.require_pq());
    assert!(v.verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_PQ));
}

#[test]
fn tampered_table_or_signature_rejected() {
    let v = verifier();
    let vh = hybrid_verifier();

    // Tampered table byte with the original signature.
    let mut bad_table = DEFAULT_TABLE;
    bad_table[10] ^= 0x01;
    assert_eq!(
        verify_rule_table_signature(&RULE_TABLE_PUB_ED, &bad_table, &RULE_TABLE_SIG_ED),
        Err(SigError::Invalid)
    );
    assert!(!v.verify_rule_table(&bad_table, &RULE_TABLE_SIG_ED));
    assert_eq!(
        verify_rule_table_signature_hybrid(
            &RULE_TABLE_PUB_ED,
            &RULE_TABLE_PUB_MLDSA65,
            &bad_table,
            &RULE_TABLE_SIG_PQ
        ),
        Err(SigError::Invalid)
    );
    assert!(!vh.verify_rule_table(&bad_table, &RULE_TABLE_SIG_PQ));

    // Direct ML-DSA helper rejects tampered message.
    let mut ml_sig = [0u8; MLDSA65_SIG_LEN];
    ml_sig.copy_from_slice(&RULE_TABLE_SIG_PQ[MIN_SIG_LEN..]);
    assert!(!verify_mldsa65_ctx(
        &RULE_TABLE_PUB_MLDSA65,
        PURPOSE_RULES.as_bytes(),
        &bad_table,
        &ml_sig
    ));

    // Tampered classic signature byte.
    for idx in [1usize, 32, 64] {
        let mut bad_sig = RULE_TABLE_SIG_ED;
        bad_sig[idx] ^= 0x01;
        assert_eq!(
            verify_rule_table_signature(&RULE_TABLE_PUB_ED, &DEFAULT_TABLE, &bad_sig),
            Err(SigError::Invalid),
            "tampered sig byte {idx}"
        );
        assert!(!v.verify_rule_table(&DEFAULT_TABLE, &bad_sig));
        assert!(!vh.verify_rule_table(&DEFAULT_TABLE, &bad_sig));
    }

    // Signature scalar S with high bits set is non-canonical.
    let mut bad_s = RULE_TABLE_SIG_ED;
    bad_s[64] |= 0xe0;
    assert_eq!(
        verify_rule_table_signature(&RULE_TABLE_PUB_ED, &DEFAULT_TABLE, &bad_s),
        Err(SigError::Invalid)
    );

    // Tampered Ed25519 half of the hybrid signature: reject even though
    // the ML-DSA-65 half is untouched (no ignoring the PQ half).
    let mut bad_ed_hybrid = RULE_TABLE_SIG_PQ;
    bad_ed_hybrid[1] ^= 0x01;
    assert_eq!(
        verify_rule_table_signature_hybrid(
            &RULE_TABLE_PUB_ED,
            &RULE_TABLE_PUB_MLDSA65,
            &DEFAULT_TABLE,
            &bad_ed_hybrid
        ),
        Err(SigError::Invalid)
    );
    assert!(!vh.verify_rule_table(&DEFAULT_TABLE, &bad_ed_hybrid));

    // Tampered ML-DSA-65 half of the hybrid signature: reject even though
    // the Ed25519ctx half is untouched.
    for idx in [MIN_SIG_LEN, MIN_SIG_LEN + 32, HYBRID_SIG_LEN - 1] {
        let mut bad_ml_hybrid = RULE_TABLE_SIG_PQ;
        bad_ml_hybrid[idx] ^= 0x01;
        assert_eq!(
            verify_rule_table_signature_hybrid(
                &RULE_TABLE_PUB_ED,
                &RULE_TABLE_PUB_MLDSA65,
                &DEFAULT_TABLE,
                &bad_ml_hybrid
            ),
            Err(SigError::Invalid),
            "tampered hybrid ML byte {idx}"
        );
        assert!(!vh.verify_rule_table(&DEFAULT_TABLE, &bad_ml_hybrid));
    }

    // Classic-only wrapper cannot verify a hybrid signature (no ML key).
    assert_eq!(
        verify_rule_table_signature(&RULE_TABLE_PUB_ED, &DEFAULT_TABLE, &RULE_TABLE_SIG_PQ),
        Err(SigError::NoPqKey)
    );
    assert!(!v.verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_PQ));
}

#[test]
fn wrong_purpose_context_rejected() {
    // Classic signature made with a different purpose/context must not verify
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

    // Real Go hybrid signature under a different purpose/context rejects on
    // both halves, and verifies only under its own context.
    assert_eq!(
        verify_rule_table_signature_hybrid(
            &RULE_TABLE_PUB_ED,
            &RULE_TABLE_PUB_MLDSA65,
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_PQ_WRONG_PURPOSE
        ),
        Err(SigError::Invalid)
    );
    assert!(!hybrid_verifier().verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_PQ_WRONG_PURPOSE));
    assert_eq!(
        verify_signature_hybrid(
            &RULE_TABLE_PUB_ED,
            &RULE_TABLE_PUB_MLDSA65,
            b"qslims v1 not the rule table",
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_PQ_WRONG_PURPOSE
        ),
        Ok(())
    );
}

#[test]
fn wrong_ed_or_mldsa_key_rejected() {
    let mut wrong_ed = RULE_TABLE_PUB_ED;
    wrong_ed[31] ^= 0x80;
    let mut wrong_ml = RULE_TABLE_PUB_MLDSA65;
    wrong_ml[0] ^= 0x01;

    // Wrong Ed25519 key rejects classic and hybrid.
    assert_eq!(
        verify_rule_table_signature_hybrid(
            &wrong_ed,
            &RULE_TABLE_PUB_MLDSA65,
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_PQ
        ),
        Err(SigError::Invalid)
    );
    assert!(
        !RuleTableVerifier::new_hybrid(wrong_ed, RULE_TABLE_PUB_MLDSA65)
            .verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_PQ)
    );
    assert!(!RuleTableVerifier::new(wrong_ed).verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_ED));

    // Wrong ML-DSA-65 key rejects the hybrid signature even with the correct
    // Ed25519 key and valid Ed25519 half; classic-only signature stays valid
    // because ML-DSA is not part of a flags=0 wire signature.
    let mut ml_sig = [0u8; MLDSA65_SIG_LEN];
    ml_sig.copy_from_slice(&RULE_TABLE_SIG_PQ[MIN_SIG_LEN..]);
    assert!(!verify_mldsa65_ctx(
        &wrong_ml,
        PURPOSE_RULES.as_bytes(),
        &DEFAULT_TABLE,
        &ml_sig
    ));
    assert_eq!(
        verify_rule_table_signature_hybrid(
            &RULE_TABLE_PUB_ED,
            &wrong_ml,
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_PQ
        ),
        Err(SigError::Invalid)
    );
    let wrong_ml_verifier = RuleTableVerifier::new_hybrid(RULE_TABLE_PUB_ED, wrong_ml);
    assert!(!wrong_ml_verifier.verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_PQ));
    assert!(wrong_ml_verifier.verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_ED));
}

#[test]
fn bad_flags_and_malformed_wire_format_rejected() {
    let v = verifier();
    let vh = hybrid_verifier();
    let check = |sig: &[u8]| verify_rule_table_signature(&RULE_TABLE_PUB_ED, &DEFAULT_TABLE, sig);
    let check_hybrid = |sig: &[u8]| {
        verify_rule_table_signature_hybrid(
            &RULE_TABLE_PUB_ED,
            &RULE_TABLE_PUB_MLDSA65,
            &DEFAULT_TABLE,
            sig,
        )
    };

    // Too short / empty.
    assert_eq!(check(&[]), Err(SigError::Format));
    assert_eq!(check(&RULE_TABLE_SIG_ED[..64]), Err(SigError::Format));
    assert_eq!(check(&[0]), Err(SigError::Format));
    assert_eq!(check_hybrid(&[]), Err(SigError::Format));
    assert_eq!(
        check_hybrid(&RULE_TABLE_SIG_PQ[..64]),
        Err(SigError::Format)
    );
    for sig in [
        &[][..],
        &RULE_TABLE_SIG_ED[..64],
        &RULE_TABLE_SIG_PQ[..64],
        &RULE_TABLE_SIG_PQ[..HYBRID_SIG_LEN - 1],
        &RULE_TABLE_SIG_PQ[..MIN_SIG_LEN],
    ] {
        assert!(!vh.verify_rule_table(&DEFAULT_TABLE, sig));
    }

    // Unknown flags (0x02, 0x03, 0x04, 0x80, 0xff).
    for flag in [0x02u8, 0x03, 0x04, 0x80, 0xff] {
        let mut bad = RULE_TABLE_SIG_ED;
        bad[0] = flag;
        assert_eq!(check(&bad), Err(SigError::Format), "classic flag {flag:#x}");
        assert!(!v.verify_rule_table(&DEFAULT_TABLE, &bad));
        let mut bad_pq = RULE_TABLE_SIG_PQ;
        bad_pq[0] = flag;
        assert_eq!(
            check_hybrid(&bad_pq),
            Err(SigError::Format),
            "hybrid flag {flag:#x}"
        );
        assert!(!vh.verify_rule_table(&DEFAULT_TABLE, &bad_pq));
    }

    // Classic flag with trailing bytes (Go sig.Verify rejects rest != empty).
    let mut trailing = RULE_TABLE_SIG_ED.to_vec();
    trailing.push(0);
    assert_eq!(check(&trailing), Err(SigError::Format));
    assert!(!v.verify_rule_table(&DEFAULT_TABLE, &trailing));
    assert_eq!(check_hybrid(&trailing), Err(SigError::Format));
    assert!(!vh.verify_rule_table(&DEFAULT_TABLE, &trailing));

    // Hybrid signature truncated and trailing extra byte are malformed.
    assert_eq!(
        check_hybrid(&RULE_TABLE_SIG_PQ[..HYBRID_SIG_LEN - 1]),
        Err(SigError::Format)
    );
    assert_eq!(
        check_hybrid(&RULE_TABLE_SIG_PQ[..MIN_SIG_LEN]),
        Err(SigError::Format)
    );
    let mut trailing_pq = RULE_TABLE_SIG_PQ.to_vec();
    trailing_pq.push(0);
    assert_eq!(check_hybrid(&trailing_pq), Err(SigError::Format));
    assert!(!vh.verify_rule_table(&DEFAULT_TABLE, &trailing_pq));

    // PQ flag set on a classic-only 65-byte signature: no downgrade/accept.
    // With a pinned ML key it is malformed (no ML-DSA part); without one it
    // reports the missing ML key and both reject.
    let mut downgraded = RULE_TABLE_SIG_ED;
    downgraded[0] = FLAG_MLDSA65;
    assert_eq!(check(&downgraded), Err(SigError::NoPqKey));
    assert_eq!(check_hybrid(&downgraded), Err(SigError::Format));
    assert!(!v.verify_rule_table(&DEFAULT_TABLE, &downgraded));
    assert!(!vh.verify_rule_table(&DEFAULT_TABLE, &downgraded));

    // Classic flag on hybrid bytes leaves trailing bytes -> Format.
    let mut unflagged_pq = RULE_TABLE_SIG_PQ;
    unflagged_pq[0] = 0;
    assert_eq!(check_hybrid(&unflagged_pq), Err(SigError::Format));
    assert!(!vh.verify_rule_table(&DEFAULT_TABLE, &unflagged_pq));
}

#[test]
fn classic_signatures_and_pq_policy_notes() {
    let vh = hybrid_verifier();

    // Classic flags=0 is accepted with the default verifier policy
    // (requirePQ = false, matching Go sig.Verify(..., requirePQ=false)),
    // even when an ML-DSA-65 key is pinned.
    assert_eq!(
        verify_rule_table_signature_hybrid(
            &RULE_TABLE_PUB_ED,
            &RULE_TABLE_PUB_MLDSA65,
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_ED
        ),
        Ok(())
    );
    assert!(vh.verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_ED));

    // Strict PQ policy (Go requirePQ=true): classic-only rejected, hybrid ok.
    let strict = RuleTableVerifier::new_hybrid(RULE_TABLE_PUB_ED, RULE_TABLE_PUB_MLDSA65)
        .with_require_pq(true);
    assert!(strict.require_pq());
    assert!(!strict.verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_ED));
    assert!(strict.verify_rule_table(&DEFAULT_TABLE, &RULE_TABLE_SIG_PQ));
    assert_eq!(
        verify_signature_policy(
            &RULE_TABLE_PUB_ED,
            Some(&RULE_TABLE_PUB_MLDSA65),
            PURPOSE_RULES.as_bytes(),
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_ED,
            true
        ),
        Err(SigError::NeedPq)
    );
    assert_eq!(
        verify_signature_policy(
            &RULE_TABLE_PUB_ED,
            Some(&RULE_TABLE_PUB_MLDSA65),
            PURPOSE_RULES.as_bytes(),
            &DEFAULT_TABLE,
            &RULE_TABLE_SIG_PQ,
            true
        ),
        Ok(())
    );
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
        store.apply_signed(enc.as_slice(), &hybrid_verifier()),
        Err(TableError::SignatureRejected)
    );
    assert_eq!(store.table().unwrap(), &previous);

    // Hybrid PQ body: classic-only verifier rejects; hybrid verifier accepts.
    let (pq_table, pq_sig) = parse_signed_table(&SIGNED_BODY_GO_PQ).unwrap();
    assert_eq!(pq_table, &DEFAULT_TABLE[..]);
    assert_eq!(pq_sig, &RULE_TABLE_SIG_PQ[..]);
    assert_eq!(
        store.apply_signed(&SIGNED_BODY_GO_PQ, &verifier()),
        Err(TableError::SignatureRejected)
    );
    assert_eq!(store.table().unwrap(), &previous);

    // Tampered PQ body rejected even with hybrid verifier.
    let mut bad_pq_body = SIGNED_BODY_GO_PQ;
    bad_pq_body[2 + 10] ^= 0x01;
    assert_eq!(
        store.apply_signed(&bad_pq_body, &hybrid_verifier()),
        Err(TableError::SignatureRejected)
    );
    assert_eq!(store.table().unwrap(), &previous);

    // Wrong purpose / wrong ML key hybrid bodies rejected.
    let mut enc_pq_wrong = qslims_test_enc::Enc::new();
    enc_pq_wrong.bytes(&DEFAULT_TABLE);
    enc_pq_wrong.bytes(&RULE_TABLE_SIG_PQ_WRONG_PURPOSE);
    assert_eq!(
        store.apply_signed(enc_pq_wrong.as_slice(), &hybrid_verifier()),
        Err(TableError::SignatureRejected)
    );
    let mut wrong_ml = RULE_TABLE_PUB_MLDSA65;
    wrong_ml[0] ^= 0x01;
    assert_eq!(
        store.apply_signed(
            &SIGNED_BODY_GO_PQ,
            &RuleTableVerifier::new_hybrid(RULE_TABLE_PUB_ED, wrong_ml)
        ),
        Err(TableError::SignatureRejected)
    );
    assert_eq!(store.table().unwrap(), &previous);

    // Real Go-signed classic body accepted and applied.
    store
        .apply_signed(&SIGNED_BODY_GO, &hybrid_verifier())
        .unwrap();
    assert_eq!(store.table().unwrap().version(), 1);
    assert_eq!(store.table().unwrap().len(), 5);

    // Real Go-signed hybrid PQ body accepted and applied.
    let mut fresh = TableStore::new();
    fresh
        .apply_signed(&SIGNED_BODY_GO_PQ, &hybrid_verifier())
        .unwrap();
    assert_eq!(fresh.table().unwrap().version(), 1);
    assert_eq!(fresh.table().unwrap().len(), 5);
    assert_eq!(
        fresh.apply_signed(&SIGNED_BODY_GO_PQ, &verifier()),
        Err(TableError::SignatureRejected)
    );
}

#[test]
fn esp32_pinned_keys_and_embedded_signed_table_match_go_vectors() {
    assert_eq!(esp32_pin::PINNED_RULE_TABLE_ED25519, RULE_TABLE_PUB_ED);
    assert_eq!(esp32_pin::PINNED_RULE_TABLE_MLDSA65, RULE_TABLE_PUB_MLDSA65);
    let embedded = include_bytes!("../../esp32/table/default.qrul.signed");
    assert_eq!(embedded, &SIGNED_BODY_GO[..]);
    assert_eq!(embedded.len(), 141);

    // Boot verifier carries both pinned keys; embedded classic signed table
    // still verifies (classic-only behavior unchanged).
    let verifier = RuleTableVerifier::new_hybrid(
        esp32_pin::PINNED_RULE_TABLE_ED25519,
        esp32_pin::PINNED_RULE_TABLE_MLDSA65,
    );
    assert_eq!(
        verifier.mldsa_public_key(),
        Some(&esp32_pin::PINNED_RULE_TABLE_MLDSA65)
    );
    let mut store = TableStore::new();
    store.apply_signed(embedded, &verifier).unwrap();
    assert_eq!(store.table().unwrap().version(), 1);
    assert_eq!(store.table().unwrap().len(), 5);

    // Same pinned verifier also accepts the real Go hybrid PQ signed body.
    store.apply_signed(&SIGNED_BODY_GO_PQ, &verifier).unwrap();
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
