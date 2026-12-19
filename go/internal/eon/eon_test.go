package eon

import (
	"errors"
	"path/filepath"
	"testing"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/crypto/sss"
)

var bearers = []string{"Dr. Kynes", "Dr. Yueh", "Dr. Fenring", "Dr. Hawat", "Dr. Idaho"}

func TestForgeRecover(t *testing.T) {
	m, runes, err := Forge(5, "The Long Sand", 3, bearers, []byte("3141592653"), "test-altar", true, "os+dice")
	if err != nil {
		t.Fatal(err)
	}
	// manifest round trip through disk, with integrity check on load
	p := filepath.Join(t.TempDir(), "eon-5.public.json")
	if err := m.Save(p); err != nil {
		t.Fatal(err)
	}
	m2, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	// runes travel as paper text
	var paper []sss.Rune
	for _, r := range runes {
		pr, err := sss.ParseText(r.Text())
		if err != nil {
			t.Fatal(err)
		}
		paper = append(paper, pr)
	}
	sk, err := Recover(m2, []sss.Rune{paper[4], paper[1], paper[2]})
	if err != nil {
		t.Fatal(err)
	}
	// the regrown key opens something sealed to the published PK_EON
	pk, _ := m2.PK()
	env, _ := hybrid.Seal([]byte("the logs"), nil, pk)
	if pt, err := hybrid.Open(env, nil, sk); err != nil || string(pt) != "the logs" {
		t.Fatalf("regrown PK_EON cannot open: %v", err)
	}
	if _, err := Recover(m2, paper[:2]); err == nil {
		t.Fatal("2 of 3 recovered")
	}
	// a rune from a different ceremony (even same eon number) is refused by fingerprint
	_, other, _ := Forge(5, "imposter", 3, bearers, nil, "x", true, "")
	if _, err := Recover(m2, []sss.Rune{paper[0], paper[1], other[2]}); !errors.Is(err, ErrUnpublished) {
		t.Fatalf("foreign rune: %v", err)
	}
	// wipe really zeroes
	Wipe(runes)
	for _, r := range runes {
		for _, b := range r.Share.Y {
			if b != 0 {
				t.Fatal("Wipe left share bytes")
			}
		}
	}
}

func TestTamperedManifest(t *testing.T) {
	m, _, _ := Forge(1, "x", 2, bearers[:3], nil, "a", true, "")
	m.KeyID = "0000000000000000"
	p := filepath.Join(t.TempDir(), "m.json")
	m.Save(p)
	if _, err := Load(p); err == nil {
		t.Fatal("manifest with mismatched key id accepted")
	}
}

// two ceremonies never produce the same key, even with identical inputs
func TestForgeFresh(t *testing.T) {
	a, _, _ := Forge(1, "x", 2, bearers[:2], []byte("same"), "a", true, "")
	b, _, _ := Forge(1, "x", 2, bearers[:2], []byte("same"), "a", true, "")
	if a.PublicKey == b.PublicKey {
		t.Fatal("identical PK_EON from two ceremonies: OS entropy not mixed in")
	}
}
