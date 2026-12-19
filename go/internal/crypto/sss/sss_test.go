package sss

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

// reference GF(2^8) multiply (slow, obviously-correct) to check the constant-time one
func refMul(a, b byte) byte {
	var p uint16
	for i := 0; i < 8; i++ {
		if b&(1<<i) != 0 {
			p ^= uint16(a) << i
		}
	}
	for i := 15; i >= 8; i-- {
		if p&(1<<i) != 0 {
			p ^= 0x11b << (i - 8)
		}
	}
	return byte(p)
}

func TestGF(t *testing.T) {
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			if gfMul(byte(a), byte(b)) != refMul(byte(a), byte(b)) {
				t.Fatalf("gfMul(%d,%d)", a, b)
			}
		}
		if a != 0 && gfMul(byte(a), gfInv(byte(a))) != 1 {
			t.Fatalf("gfInv(%d)", a)
		}
	}
	// known AES-field answer: 0x53 * 0xCA = 0x01
	if gfMul(0x53, 0xca) != 1 {
		t.Fatal("0x53*0xca != 1")
	}
}

// every k-subset of n recovers; every (k-1)-subset does NOT.
func TestAllSubsets(t *testing.T) {
	secret := make([]byte, 32)
	rand.Read(secret)
	for _, kn := range [][2]int{{2, 2}, {2, 3}, {3, 5}, {4, 7}, {5, 5}} {
		k, n := kn[0], kn[1]
		sh, err := Split(secret, k, n)
		if err != nil {
			t.Fatal(err)
		}
		for mask := 0; mask < 1<<n; mask++ {
			var sub []Share
			for i := 0; i < n; i++ {
				if mask&(1<<i) != 0 {
					sub = append(sub, sh[i])
				}
			}
			if len(sub) < 2 {
				continue
			}
			got, err := Combine(sub)
			if err != nil {
				t.Fatal(err)
			}
			eq := bytes.Equal(got, secret)
			if len(sub) >= k && !eq {
				t.Fatalf("k=%d n=%d: %d shares failed to recover", k, n, len(sub))
			}
			if len(sub) < k && eq {
				t.Fatalf("k=%d n=%d: %d shares recovered the secret (!)", k, n, len(sub))
			}
		}
	}
}

func TestBadInput(t *testing.T) {
	if _, err := Split([]byte{1}, 1, 3); err != ErrParams {
		t.Fatal("k=1 accepted")
	}
	if _, err := Split([]byte{1}, 3, 2); err != ErrParams {
		t.Fatal("k>n accepted")
	}
	sh, _ := Split([]byte("abc"), 2, 3)
	if _, err := Combine([]Share{sh[0], sh[0]}); err != ErrDuplicate {
		t.Fatal("duplicate share accepted")
	}
}

func TestRunes(t *testing.T) {
	secret := make([]byte, 32)
	rand.Read(secret)
	bearers := []string{"Dr. Kynes", "Dr. Yueh", "Dr. Fenring", "Dr. Hawat", "Dr. Idaho"}
	runes, err := Carve(5, secret, 3, bearers)
	if err != nil {
		t.Fatal(err)
	}
	// text round trip, with a human's sloppy spacing and lowercase
	var parsed []Rune
	for _, r := range runes {
		txt := r.Text()
		sloppy := "  " + txt[:4] + string(bytes.ToLower([]byte(txt[4:]))) + "\n"
		p, err := ParseText(sloppy)
		if err != nil {
			t.Fatalf("parse %q: %v", txt, err)
		}
		if p.Fingerprint() != r.Fingerprint() || p.Bearer != r.Bearer {
			t.Fatal("rune changed in text round trip")
		}
		parsed = append(parsed, p)
	}
	got, err := Recover([]Rune{parsed[4], parsed[0], parsed[2]})
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("recover: %v", err)
	}
	// k-1 runes: refuse
	if _, err := Recover(parsed[:2]); !errors.Is(err, ErrShares) {
		t.Fatalf("2 of 3 should fail, got %v", err)
	}
	// a rune from another eon: refuse
	other, _ := Carve(6, secret, 3, bearers)
	if _, err := Recover([]Rune{parsed[0], parsed[1], other[2]}); err != ErrRuneMix {
		t.Fatalf("mixed eons should fail, got %v", err)
	}
	// corrupted share bytes that still pass the checksum (attacker, not bit-rot): commitment catches it
	evil := parsed[1]
	evil.Share.Y = append([]byte(nil), evil.Share.Y...)
	evil.Share.Y[0] ^= 1
	if _, err := Recover([]Rune{parsed[0], evil, parsed[2]}); err != ErrRuneCommit {
		t.Fatalf("tampered share should fail commitment, got %v", err)
	}
	// bit-rot in the text: checksum catches it
	b, _ := runes[0].MarshalBinary()
	b[20] ^= 0x40
	var r Rune
	if err := r.UnmarshalBinary(b); err != ErrRuneChecksum {
		t.Fatalf("bit flip should fail checksum, got %v", err)
	}
}
