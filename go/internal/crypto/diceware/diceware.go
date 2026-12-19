// Package diceware: CSPRNG passphrases from the EFF long wordlist.
//
// 7776 words → log2(7776) ≈ 12.925 bits per word. 6 words ≈ 77.5 bits,
// 8 words ≈ 103.4 bits. the words are picked with crypto/rand and rejection
// sampling, so every word is exactly equally likely (no modulo bias).
//
// wordlist: EFF's "large wordlist" (2016), CC BY 3.0 US, © Electronic Frontier
// Foundation. https://www.eff.org/dice — embedded, so no download, no dependency.
package diceware

import (
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"errors"
	"math"
	"strings"
)

//go:embed eff_large_wordlist.txt
var raw string

var Words = strings.Fields(raw)

const (
	Size     = 7776
	MinWords = 6 // the floor; the sysadmin group may raise it, never lower it
	MaxWords = 8
)

var BitsPerWord = math.Log2(Size)

var ErrCount = errors.New("diceware: word count must be between the group minimum and 8")

// pick: a uniform index in [0, 7776). 65536 - 65536%7776 = 62208 is the largest
// multiple of 7776 that fits in 16 bits; anything at or above it is re-rolled.
func pick() (int, error) {
	var b [2]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		if v := binary.BigEndian.Uint16(b[:]); v < 62208 {
			return int(v % Size), nil
		}
	}
}

// Generate returns n words joined with spaces. min is the group minimum.
func Generate(n, min int) (string, error) {
	if min < MinWords {
		min = MinWords
	}
	if n < min || n > MaxWords {
		return "", ErrCount
	}
	w := make([]string, n)
	for i := range w {
		j, err := pick()
		if err != nil {
			return "", err
		}
		w[i] = Words[j]
	}
	return strings.Join(w, " "), nil // not "-": some EFF words contain hyphens
}

func Bits(n int) float64 { return float64(n) * BitsPerWord }
