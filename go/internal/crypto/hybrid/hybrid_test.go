package hybrid

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestKEMRoundTrip(t *testing.T) {
	sk, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	ct, k1, err := sk.Public().Encapsulate()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := sk.Decapsulate(ct)
	if err != nil || k1 != k2 {
		t.Fatalf("decapsulate mismatch: %v", err)
	}
	// flip one bit of the ML-KEM part → implicit rejection → different key
	bad := append([]byte(nil), ct...)
	bad[10] ^= 1
	k3, _ := sk.Decapsulate(bad)
	if k3 == k1 {
		t.Fatal("tampered ML-KEM ct gave same key")
	}
	// flip the X25519 part → different key
	bad = append([]byte(nil), ct...)
	bad[len(bad)-1] ^= 1
	if k4, err := sk.Decapsulate(bad); err == nil && k4 == k1 {
		t.Fatal("tampered X25519 part gave same key")
	}
}

// the Altar property: same seed → same PK_EON, so k runes regrow the key
func TestSeedDeterministic(t *testing.T) {
	seed := make([]byte, SeedSize)
	rand.Read(seed)
	a, _ := FromSeed(seed)
	b, _ := FromSeed(seed)
	if !bytes.Equal(a.Public().Bytes(), b.Public().Bytes()) {
		t.Fatal("same seed, different public key")
	}
	seed[0] ^= 1
	c, _ := FromSeed(seed)
	if bytes.Equal(a.Public().Bytes(), c.Public().Bytes()) {
		t.Fatal("different seed, same public key")
	}
	ct, k, _ := a.Public().Encapsulate()
	if k2, _ := b.Decapsulate(ct); k2 != k {
		t.Fatal("regrown key cannot decapsulate")
	}
}

func TestPublicKeyParse(t *testing.T) {
	sk, _ := Generate()
	pk, err := ParsePublicKey(sk.Public().Bytes())
	if err != nil || pk.KeyID() != sk.Public().KeyID() {
		t.Fatalf("parse: %v", err)
	}
	if _, err := ParsePublicKey(make([]byte, 5)); err == nil {
		t.Fatal("accepted short key")
	}
}

// a log sealed to 2 scientists + PK_EON: each can open, an outsider can't
func TestEnvelopeMultiRecipient(t *testing.T) {
	sci1, _ := Generate()
	sci2, _ := Generate()
	eon, _ := Generate()
	outsider, _ := Generate()
	msg := []byte("BR-01 DO 41.2% < 45 → valve.o2 45%")
	aad := []byte("seq=48213")
	env, err := Seal(msg, aad, sci1.Public(), sci2.Public(), eon.Public())
	if err != nil {
		t.Fatal(err)
	}
	for _, sk := range []*PrivateKey{sci1, sci2, eon} {
		pt, err := Open(env, aad, sk)
		if err != nil || !bytes.Equal(pt, msg) {
			t.Fatalf("recipient could not open: %v", err)
		}
	}
	if _, err := Open(env, aad, outsider); !errors.Is(err, ErrNotRecipient) {
		t.Fatalf("outsider: %v", err)
	}
	if _, err := Open(env, []byte("seq=48214"), eon); !errors.Is(err, ErrOpen) {
		t.Fatalf("wrong aad accepted: %v", err)
	}
	ids, _ := Recipients(env)
	if len(ids) != 3 || ids[2] != eon.Public().KeyID() {
		t.Fatal("recipient list wrong")
	}
}

// every single byte of an envelope is protected
func TestEnvelopeTamper(t *testing.T) {
	sci, _ := Generate()
	eon, _ := Generate()
	env, _ := Seal([]byte("hello"), nil, sci.Public(), eon.Public())
	for i := range env {
		bad := append([]byte(nil), env...)
		bad[i] ^= 0x01
		if pt, err := Open(bad, nil, eon); err == nil {
			t.Fatalf("flip at byte %d/%d accepted: %q", i, len(env), pt)
		}
	}
}

// stripping the scientist's wrap (to hide a log from them) must break the envelope
func TestEnvelopeStripRecipient(t *testing.T) {
	sci, _ := Generate()
	eon, _ := Generate()
	env, _ := Seal([]byte("hello"), nil, sci.Public(), eon.Public())
	// rewrite header to claim 1 recipient and drop the first entry
	stripped := append([]byte{}, env[:5]...)
	stripped = append(stripped, 0, 1)
	stripped = append(stripped, env[7+recSize:]...)
	if _, err := Open(stripped, nil, eon); err == nil {
		t.Fatal("recipient stripping went undetected")
	}
}
