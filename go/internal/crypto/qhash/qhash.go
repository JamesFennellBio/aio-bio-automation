// Package qhash: the three hashes Q-SLIMS uses and what each is for.
//
//	BLAKE3   on-the-fly hashing (MMR nodes, ledger leaves) + the KDF
//	SHA-256  "secure"/public fingerprints (runes, haystack oracle, keyslots)
//	Argon2id passwords -> see package pw, not here
//
// every KDF call takes a context string. contexts are versioned
// ("qslims v1 …") and NEVER reused for a different purpose.
package qhash

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"lukechampine.com/blake3"
)

const Size = 32

type Sum [Size]byte

func (s Sum) Hex() string { return hex.EncodeToString(s[:]) }

// Short is for humans: 9f3a…c1e0
func (s Sum) Short() string { h := s.Hex(); return h[:4] + "…" + h[60:] }

// Fast = BLAKE3-256. the everyday hash.
func Fast(data []byte) Sum { return blake3.Sum256(data) }

// Secure = SHA-256. for fingerprints that get published / compared by other tools
// (sha256sum is on every machine, b3sum isn't).
func Secure(data []byte) Sum { return sha256.Sum256(data) }

// Fingerprint = hex SHA-256, the format runes and oracles are published in.
func Fingerprint(data []byte) string { s := Secure(data); return s.Hex() }

// KDF = BLAKE3 derive_key mode over the materials. each material is
// length-prefixed (u32 BE) before concatenation so ("ab","c") != ("a","bc").
// out is the number of bytes wanted.
func KDF(context string, out int, materials ...[]byte) []byte {
	n := 0
	for _, m := range materials {
		n += 4 + len(m)
	}
	buf := make([]byte, 0, n)
	for _, m := range materials {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(m)))
		buf = append(buf, m...)
	}
	key := make([]byte, out)
	blake3.DeriveKey(key, context, buf)
	Wipe(buf)
	return key
}

// KDF32 is KDF into a fixed array, the common case.
func KDF32(context string, materials ...[]byte) (k [32]byte) {
	b := KDF(context, 32, materials...)
	copy(k[:], b)
	Wipe(b)
	return k
}

// Wipe zeroes a buffer. best-effort: Go's GC may have copied it already,
// but there's no reason to leave the obvious copy lying around.
func Wipe(b []byte) {
	clear(b)
}
