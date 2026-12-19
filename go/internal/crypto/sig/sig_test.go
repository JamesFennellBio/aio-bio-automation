package sig

import (
	"crypto/rand"
	"errors"
	"testing"
)

func newSigner(t *testing.T, pq bool) *Signer {
	seed := make([]byte, SeedSize)
	rand.Read(seed)
	s, err := FromSeed(seed, pq)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestClassical(t *testing.T) {
	s := newSigner(t, false)
	msg := []byte("mmr root 9f3a")
	sg, _ := s.Sign("mmr-root", msg)
	if len(sg) != 65 {
		t.Fatalf("classical sig should be 65 bytes, got %d", len(sg))
	}
	if err := Verify(s.Public(), "mmr-root", msg, sg, false); err != nil {
		t.Fatal(err)
	}
	// verifier with pq policy on refuses classical-only
	if err := Verify(s.Public(), "mmr-root", msg, sg, true); !errors.Is(err, ErrNeedPQ) {
		t.Fatalf("want ErrNeedPQ, got %v", err)
	}
}

func TestHybrid(t *testing.T) {
	s := newSigner(t, true)
	msg := []byte("rule table v17")
	sg, _ := s.Sign("rule-table", msg)
	for _, req := range []bool{false, true} {
		if err := Verify(s.Public(), "rule-table", msg, sg, req); err != nil {
			t.Fatalf("requirePQ=%v: %v", req, err)
		}
	}
	// broken ML-DSA half is rejected even when the verifier doesn't require PQ
	bad := append([]byte(nil), sg...)
	bad[len(bad)-5] ^= 1
	if err := Verify(s.Public(), "rule-table", msg, bad, false); err == nil {
		t.Fatal("bad ML-DSA half accepted")
	}
	// downgrade: strip the ML-DSA half and clear the flag
	strip := append([]byte{0}, sg[1:65]...)
	if err := Verify(s.Public(), "rule-table", msg, strip, true); !errors.Is(err, ErrNeedPQ) {
		t.Fatalf("downgrade not caught: %v", err)
	}
}

func TestContextSeparation(t *testing.T) {
	s := newSigner(t, true)
	sg, _ := s.Sign("mmr-root", []byte("x"))
	if err := Verify(s.Public(), "rule-table", []byte("x"), sg, false); err == nil {
		t.Fatal("signature replayed across purposes")
	}
	if err := Verify(s.Public(), "mmr-root", []byte("y"), sg, false); err == nil {
		t.Fatal("signature valid for different message")
	}
}

func TestPublicKeyRoundTrip(t *testing.T) {
	s := newSigner(t, true)
	p, err := ParsePublicKey(s.Public().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	sg, _ := s.Sign("x", []byte("m"))
	if err := Verify(p, "x", []byte("m"), sg, true); err != nil {
		t.Fatal(err)
	}
	// seed determinism: flipping pq later must not change the keys
	seed := make([]byte, SeedSize)
	a, _ := FromSeed(seed, false)
	b, _ := FromSeed(seed, true)
	if string(a.Public().Bytes()) != string(b.Public().Bytes()) {
		t.Fatal("turning on PQ changed the keys")
	}
}
