package diceware

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// the embedded list must never change silently
func TestWordlistPinned(t *testing.T) {
	h := sha256.Sum256([]byte(raw))
	if got := hex.EncodeToString(h[:]); got != "6d557f0693958fb5e650b68b5bee585eb82cf4da32965505c789e924743bc522" {
		t.Fatalf("wordlist changed: %s", got)
	}
	if len(Words) != Size || Words[0] != "abacus" || Words[Size-1] != "zoom" {
		t.Fatalf("%d words, %s..%s", len(Words), Words[0], Words[len(Words)-1])
	}
	seen := map[string]bool{}
	for _, w := range Words {
		if seen[w] {
			t.Fatal("duplicate word", w)
		}
		seen[w] = true
	}
}

func TestGenerate(t *testing.T) {
	for n := 6; n <= 8; n++ {
		p, err := Generate(n, 6)
		if err != nil || len(strings.Split(p, " ")) != n {
			t.Fatal(p, err)
		}
	}
	for _, c := range [][2]int{{5, 6}, {9, 6}, {6, 7}, {5, 3}} {
		if _, err := Generate(c[0], c[1]); err == nil {
			t.Errorf("Generate(%d, min %d) accepted", c[0], c[1])
		}
	}
	if b := Bits(7); b < 90.4 || b > 90.5 {
		t.Fatal(b)
	}
}

// coarse uniformity: 200k picks, every bucket of 1/16th of the list within 5%
func TestUniform(t *testing.T) {
	var buckets [16]int
	const n = 200000
	for i := 0; i < n; i++ {
		j, _ := pick()
		buckets[j*16/Size]++
	}
	for i, c := range buckets {
		if c < n/16*95/100 || c > n/16*105/100 {
			t.Fatalf("bucket %d: %d", i, c)
		}
	}
}
