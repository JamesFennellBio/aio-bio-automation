// Package hybrid: ML-KEM-768 + X25519 hybrid KEM, and multi-recipient sealing.
//
// the spec: "Concatenate the shared secrets and hash the result in KDF BLAKE3".
// so:
//
//	ss = BLAKE3-derive_key("qslims v1 hybrid-kem",
//	        ss_mlkem ‖ ss_x25519 ‖ ct_mlkem ‖ eph_x25519_pub ‖ recipient_x25519_pub)
//
// the shared secrets come first, concatenated, as asked. the transcript after
// them binds the secret to THIS ciphertext and THIS recipient (same idea as
// X-Wing), so a ciphertext can't be replayed against another key. if either
// ML-KEM or X25519 holds, the derived key holds.
//
// a keypair can be derived from a 32-byte seed. that's what the Altar does:
// the seed is the eon master secret, the seed is what gets cut into runes, and
// any k bearers can regrow the exact same PK_EON private key from it.
package hybrid

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"

	"qslims/internal/crypto/qhash"
)

const (
	kemCtx    = "qslims v1 hybrid-kem"
	seedCtx   = "qslims v1 hybrid-seed-expand"
	wrapCtx   = "qslims v1 envelope dek-wrap"
	SeedSize  = 32
	KeyIDSize = 8

	mlkemPubSize = mlkem.EncapsulationKeySize768
	mlkemCTSize  = mlkem.CiphertextSize768
	xSize        = 32
	PublicSize   = mlkemPubSize + xSize
	CTSize       = mlkemCTSize + xSize
)

type PublicKey struct {
	mk *mlkem.EncapsulationKey768
	x  *ecdh.PublicKey
}

type PrivateKey struct {
	mk  *mlkem.DecapsulationKey768
	x   *ecdh.PrivateKey
	pub *PublicKey
}

// Generate a fresh random keypair (PK_SCI for scientists, node keys, …).
func Generate() (*PrivateKey, error) {
	var seed [SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	defer clear(seed[:])
	return FromSeed(seed[:])
}

// FromSeed deterministically derives a keypair. same seed → same keys, forever.
func FromSeed(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("hybrid: seed must be %d bytes", SeedSize)
	}
	exp := qhash.KDF(seedCtx, mlkem.SeedSize+xSize, seed)
	defer clear(exp)
	mk, err := mlkem.NewDecapsulationKey768(exp[:mlkem.SeedSize])
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().NewPrivateKey(exp[mlkem.SeedSize:])
	if err != nil {
		return nil, err
	}
	sk := &PrivateKey{mk: mk, x: x}
	sk.pub = &PublicKey{mk: mk.EncapsulationKey(), x: x.PublicKey()}
	return sk, nil
}

func (sk *PrivateKey) Public() *PublicKey { return sk.pub }

func (pk *PublicKey) Bytes() []byte {
	return append(pk.mk.Bytes(), pk.x.Bytes()...)
}

// KeyID: short public handle for "which recipient is this wrap for".
func (pk *PublicKey) KeyID() (id [KeyIDSize]byte) {
	h := qhash.Fast(pk.Bytes())
	copy(id[:], h[:])
	return id
}

func ParsePublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicSize {
		return nil, fmt.Errorf("hybrid: public key must be %d bytes, got %d", PublicSize, len(b))
	}
	mk, err := mlkem.NewEncapsulationKey768(b[:mlkemPubSize])
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().NewPublicKey(b[mlkemPubSize:])
	if err != nil {
		return nil, err
	}
	return &PublicKey{mk: mk, x: x}, nil
}

func combine(ssM, ssX, ctM, ephPub, recPub []byte) [32]byte {
	// concatenated secrets first (as specified), then transcript
	return qhash.KDF32(kemCtx, append(append([]byte{}, ssM...), ssX...), ctM, ephPub, recPub)
}

// Encapsulate: fresh shared key + ciphertext for pk.
func (pk *PublicKey) Encapsulate() (ct []byte, key [32]byte, err error) {
	ssM, ctM := pk.mk.Encapsulate()
	defer clear(ssM)
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, key, err
	}
	ssX, err := eph.ECDH(pk.x)
	if err != nil {
		return nil, key, err
	}
	defer clear(ssX)
	ephPub := eph.PublicKey().Bytes()
	key = combine(ssM, ssX, ctM, ephPub, pk.x.Bytes())
	return append(ctM, ephPub...), key, nil
}

// Decapsulate recovers the key from ct. ML-KEM decapsulation never "fails"
// (implicit rejection): a bad ct just yields a different key, which the AEAD
// in Open then rejects.
func (sk *PrivateKey) Decapsulate(ct []byte) (key [32]byte, err error) {
	if len(ct) != CTSize {
		return key, errors.New("hybrid: bad ciphertext size")
	}
	ctM, ephPub := ct[:mlkemCTSize], ct[mlkemCTSize:]
	ssM, err := sk.mk.Decapsulate(ctM)
	if err != nil {
		return key, err
	}
	defer clear(ssM)
	eph, err := ecdh.X25519().NewPublicKey(ephPub)
	if err != nil {
		return key, err
	}
	ssX, err := sk.x.ECDH(eph)
	if err != nil {
		return key, err
	}
	defer clear(ssX)
	return combine(ssM, ssX, ctM, ephPub, sk.pub.x.Bytes()), nil
}

// ── envelopes: one ciphertext, many recipients (PK_SCI(s) + PK_EON) ─────────
//
//	"QENV" ver u8 | nrec u16 | nrec × (keyid[8] | kem_ct[CTSize] | wrapped_dek[48]) |
//	nonce[24] | XChaCha20-Poly1305(dek, nonce, plaintext, aad=header‖caller aad)
//
// the whole header (incl. every recipient entry) is authenticated as AAD of the
// body, so nobody can strip or swap a recipient without breaking the tag.

const (
	envMagic   = "QENV"
	envVersion = 1
	wrapSize   = 32 + chacha20poly1305.Overhead
	recSize    = KeyIDSize + CTSize + wrapSize
)

var (
	ErrNotRecipient = errors.New("hybrid: this key is not a recipient of the envelope")
	ErrOpen         = errors.New("hybrid: envelope authentication failed")
)

// Seal encrypts plaintext to every recipient. aad is authenticated, not encrypted.
func Seal(plaintext, aad []byte, recipients ...*PublicKey) ([]byte, error) {
	if len(recipients) == 0 || len(recipients) > 0xffff {
		return nil, errors.New("hybrid: need 1..65535 recipients")
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	defer clear(dek)
	var hdr bytes.Buffer
	hdr.WriteString(envMagic)
	hdr.WriteByte(envVersion)
	_ = binary.Write(&hdr, binary.BigEndian, uint16(len(recipients)))
	for _, r := range recipients {
		ct, k, err := r.Encapsulate()
		if err != nil {
			return nil, err
		}
		id := r.KeyID()
		wk := qhash.KDF32(wrapCtx, k[:], id[:])
		clear(k[:])
		aead, _ := chacha20poly1305.New(wk[:])
		clear(wk[:])
		// fixed zero nonce is fine: wk is single-use (fresh KEM per recipient per envelope)
		wrapped := aead.Seal(nil, make([]byte, aead.NonceSize()), dek, id[:])
		hdr.Write(id[:])
		hdr.Write(ct)
		hdr.Write(wrapped)
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	hdr.Write(nonce)
	body, _ := chacha20poly1305.NewX(dek)
	h := hdr.Bytes()
	return body.Seal(h, nonce, plaintext, append(append([]byte{}, h...), aad...)), nil
}

// Recipients lists the key IDs an envelope is addressed to (public info).
func Recipients(env []byte) ([][KeyIDSize]byte, error) {
	n, err := envCount(env)
	if err != nil {
		return nil, err
	}
	ids := make([][KeyIDSize]byte, n)
	for i := range ids {
		copy(ids[i][:], env[7+i*recSize:])
	}
	return ids, nil
}

func envCount(env []byte) (int, error) {
	if len(env) < 7 || string(env[:4]) != envMagic || env[4] != envVersion {
		return 0, errors.New("hybrid: not an envelope")
	}
	n := int(binary.BigEndian.Uint16(env[5:7]))
	if len(env) < 7+n*recSize+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return 0, errors.New("hybrid: truncated envelope")
	}
	return n, nil
}

// Open decrypts an envelope with sk, if sk is one of its recipients.
func Open(env, aad []byte, sk *PrivateKey) ([]byte, error) {
	n, err := envCount(env)
	if err != nil {
		return nil, err
	}
	myID := sk.pub.KeyID()
	hdrEnd := 7 + n*recSize + chacha20poly1305.NonceSizeX
	for i := 0; i < n; i++ {
		rec := env[7+i*recSize : 7+(i+1)*recSize]
		if !bytes.Equal(rec[:KeyIDSize], myID[:]) {
			continue
		}
		k, err := sk.Decapsulate(rec[KeyIDSize : KeyIDSize+CTSize])
		if err != nil {
			return nil, err
		}
		wk := qhash.KDF32(wrapCtx, k[:], myID[:])
		clear(k[:])
		aead, _ := chacha20poly1305.New(wk[:])
		clear(wk[:])
		dek, err := aead.Open(nil, make([]byte, aead.NonceSize()), rec[KeyIDSize+CTSize:], myID[:])
		if err != nil {
			return nil, ErrOpen
		}
		body, _ := chacha20poly1305.NewX(dek)
		clear(dek)
		h := env[:hdrEnd]
		pt, err := body.Open(nil, h[hdrEnd-chacha20poly1305.NonceSizeX:], env[hdrEnd:], append(append([]byte{}, h...), aad...))
		if err != nil {
			return nil, ErrOpen
		}
		return pt, nil
	}
	return nil, ErrNotRecipient
}
