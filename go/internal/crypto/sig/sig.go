// Package sig: signatures for MMR roots, rule tables, node identities.
//
// spec: "it doesnt need to use pq-ds yet … add mldsa and later it will be
// turned on, make it a config option". so:
//
//	pq_signatures = false   Ed25519 only. ML-DSA keys still exist (generated
//	                        from the same seed) so flipping the switch later
//	                        needs no re-keying.
//	pq_signatures = true    every signature = Ed25519 ‖ ML-DSA-65, and BOTH
//	                        must verify (hybrid: safe if either one holds).
//
// signatures always carry a purpose context ("mmr-root", "rule-table", …) so
// a signature for one thing can never be replayed as another.
//
// wire: flags u8 | ed25519 sig [64] | (if flags&1) mldsa65 sig
package sig

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"

	"qslims/internal/crypto/qhash"
)

const (
	SeedSize = 32
	flagPQ   = 0x01
	edCtx    = "qslims v1 sig-seed ed25519"
	mlCtx    = "qslims v1 sig-seed mldsa65"
)

var (
	ErrInvalid = errors.New("sig: signature invalid")
	ErrNeedPQ  = errors.New("sig: policy requires an ML-DSA signature and none is present")
	ErrNoPQKey = errors.New("sig: signature has ML-DSA part but public key has no ML-DSA key")
	ErrFormat  = errors.New("sig: malformed signature")
	ErrContext = errors.New("sig: context too long")
)

type Signer struct {
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
	PQ bool // config pq_signatures
}

type PublicKey struct {
	Ed ed25519.PublicKey
	ML *mldsa.PublicKey // may be nil for legacy/classical-only peers
}

// FromSeed: one 32-byte seed → both keypairs, deterministically.
func FromSeed(seed []byte, pq bool) (*Signer, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("sig: seed must be %d bytes", SeedSize)
	}
	es := qhash.KDF(edCtx, ed25519.SeedSize, seed)
	ms := qhash.KDF(mlCtx, mldsa.PrivateKeySize, seed)
	defer clear(es)
	defer clear(ms)
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), ms)
	if err != nil {
		return nil, err
	}
	return &Signer{ed: ed25519.NewKeyFromSeed(es), ml: ml, PQ: pq}, nil
}

func (s *Signer) Public() PublicKey {
	return PublicKey{Ed: s.ed.Public().(ed25519.PublicKey), ML: s.ml.PublicKey()}
}

// Sign msg for a purpose. includes ML-DSA only if s.PQ.
func (s *Signer) Sign(purpose string, msg []byte) ([]byte, error) {
	if len(purpose) > 255 {
		return nil, ErrContext
	}
	es, err := s.ed.Sign(nil, msg, &ed25519.Options{Context: purpose})
	if err != nil {
		return nil, err
	}
	out := append([]byte{0}, es...)
	if s.PQ {
		ms, err := s.ml.Sign(nil, msg, &mldsa.Options{Context: purpose})
		if err != nil {
			return nil, err
		}
		out[0] |= flagPQ
		out = append(out, ms...)
	}
	return out, nil
}

// Verify checks sig. requirePQ = the VERIFIER's policy: when on, a signature
// without an ML-DSA part is rejected (no downgrade by stripping it). when off,
// an ML-DSA part is still checked if present: we never ignore a bad half.
func Verify(pub PublicKey, purpose string, msg, sig []byte, requirePQ bool) error {
	if len(sig) < 1+ed25519.SignatureSize || len(pub.Ed) != ed25519.PublicKeySize {
		return ErrFormat
	}
	flags := sig[0]
	if flags&^flagPQ != 0 {
		return ErrFormat
	}
	if err := ed25519.VerifyWithOptions(pub.Ed, msg, sig[1:1+ed25519.SignatureSize],
		&ed25519.Options{Context: purpose}); err != nil {
		return ErrInvalid
	}
	rest := sig[1+ed25519.SignatureSize:]
	switch {
	case flags&flagPQ == 0:
		if len(rest) != 0 {
			return ErrFormat
		}
		if requirePQ {
			return ErrNeedPQ
		}
		return nil
	case pub.ML == nil:
		return ErrNoPQKey
	}
	if err := mldsa.Verify(pub.ML, msg, rest, &mldsa.Options{Context: purpose}); err != nil {
		return ErrInvalid
	}
	return nil
}

// Bytes / ParsePublicKey: ed25519 pub [32] ‖ mldsa65 pub
func (p PublicKey) Bytes() []byte {
	b := append([]byte{}, p.Ed...)
	if p.ML != nil {
		b = append(b, p.ML.Bytes()...)
	}
	return b
}

func ParsePublicKey(b []byte) (PublicKey, error) {
	if len(b) < ed25519.PublicKeySize {
		return PublicKey{}, ErrFormat
	}
	p := PublicKey{Ed: ed25519.PublicKey(append([]byte{}, b[:ed25519.PublicKeySize]...))}
	if rest := b[ed25519.PublicKeySize:]; len(rest) > 0 {
		ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), rest)
		if err != nil {
			return PublicKey{}, err
		}
		p.ML = ml
	}
	return p, nil
}

var _ crypto.Signer = (*mldsa.PrivateKey)(nil)
