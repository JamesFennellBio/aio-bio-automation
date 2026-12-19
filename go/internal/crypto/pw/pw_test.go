package pw

import (
	"errors"
	"strings"
	"testing"
)

// cheap params so tests don't eat 1 GiB per call
var (
	tArgon  = Params{Alg: Argon2id, MemKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
	tScrypt = Params{Alg: Scrypt, LogN: 4, R: 8, P: 1, SaltLen: 16, KeyLen: 32}
)

func TestRoundTrip(t *testing.T) {
	for _, p := range []Params{tArgon, tScrypt} {
		h, err := Hash([]byte("correct horse"), p)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify([]byte("correct horse"), h); err != nil {
			t.Fatalf("%s: %v", p.Alg, err)
		}
		if err := Verify([]byte("correct horsf"), h); !errors.Is(err, ErrMismatch) {
			t.Fatalf("%s: wrong password got %v", p.Alg, err)
		}
		h2, _ := Hash([]byte("correct horse"), p)
		if h == h2 {
			t.Fatal("same hash twice: salt not random")
		}
	}
}

func TestFormat(t *testing.T) {
	h, _ := Hash([]byte("x"), tArgon)
	if !strings.HasPrefix(h, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("unexpected PHC string %q", h)
	}
	h, _ = Hash([]byte("x"), tScrypt)
	if !strings.HasPrefix(h, "$scrypt$ln=4,r=8,p=1$") {
		t.Fatalf("unexpected PHC string %q", h)
	}
}

// a forged stored hash must not be able to make us allocate 64 GiB
func TestCostCeiling(t *testing.T) {
	evil := "$argon2id$v=19$m=67108864,t=1,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaA"
	if err := Verify([]byte("x"), evil); !errors.Is(err, ErrTooCostly) {
		t.Fatalf("want ErrTooCostly, got %v", err)
	}
	evil = "$scrypt$ln=40,r=8,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaA"
	if err := Verify([]byte("x"), evil); !errors.Is(err, ErrTooCostly) {
		t.Fatalf("want ErrTooCostly, got %v", err)
	}
}

func TestMalformed(t *testing.T) {
	for _, s := range []string{"", "$argon2id$", "$md5$abc$def", "$argon2id$v=18$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaA",
		"$scrypt$ln=4,r=8,p=1$!!!$aGFzaA"} {
		if err := Verify([]byte("x"), s); err == nil {
			t.Fatalf("accepted malformed %q", s)
		}
	}
}

func TestNeedsRehash(t *testing.T) {
	h, _ := Hash([]byte("x"), tArgon)
	stronger := tArgon
	stronger.MemKiB = 128
	if !NeedsRehash(h, stronger) || NeedsRehash(h, tArgon) || !NeedsRehash(h, tScrypt) {
		t.Fatal("NeedsRehash wrong")
	}
}

// the real Full params, once, so we know 1 GiB actually works on this box.
// skipped with -short.
func TestFullParamsReal(t *testing.T) {
	if testing.Short() {
		t.Skip("1 GiB argon2id")
	}
	h, err := Hash([]byte("eon"), Full)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify([]byte("eon"), h); err != nil {
		t.Fatal(err)
	}
}
