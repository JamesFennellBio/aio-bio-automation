package sss

// Runes: what a bearer actually walks out of the Eon Ceremony holding.
//
// binary layout (all big endian):
//
//	"QRUNE" | ver u8 | eon u32 | k u8 | n u8 | x u8 | commit [32] |
//	bearerLen u8 | bearer | yLen u16 | y | check [4]
//
// commit = SHA-256(ctx ‖ eon ‖ secret). identical in every rune of an eon. lets
// Recover prove the reassembled key is THE key, not k-1 runes + a typo.
// check  = first 4 bytes of SHA-256 over everything before it (bit-rot/typos).
//
// text form (for paper / QR): "ᚱ1:" + base32, grouped in 5s with '-'.
// Fingerprint = hex SHA-256 of the binary form; that's what goes public.

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"qslims/internal/crypto/qhash"
)

const (
	runeMagic   = "QRUNE"
	runeVersion = 1
	commitCtx   = "qslims v1 eon commitment"
	textPrefix  = "ᚱ1:"
)

type Rune struct {
	Eon    uint32
	K, N   byte
	Share  Share
	Commit [32]byte
	Bearer string
}

var (
	ErrRuneFormat   = errors.New("rune: malformed")
	ErrRuneChecksum = errors.New("rune: checksum mismatch (typo or bit-rot)")
	ErrRuneMix      = errors.New("rune: runes are from different eons/ceremonies")
	ErrRuneCommit   = errors.New("rune: reassembled key does not match the eon commitment")
)

func commitment(eon uint32, secret []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(commitCtx))
	_ = binary.Write(h, binary.BigEndian, eon)
	h.Write(secret)
	var c [32]byte
	copy(c[:], h.Sum(nil))
	return c
}

// Carve splits the eon secret into n runes, threshold k, one per bearer.
func Carve(eon uint32, secret []byte, k int, bearers []string) ([]Rune, error) {
	shares, err := Split(secret, k, len(bearers))
	if err != nil {
		return nil, err
	}
	c := commitment(eon, secret)
	out := make([]Rune, len(shares))
	for i, s := range shares {
		if len(bearers[i]) > 255 {
			return nil, fmt.Errorf("rune: bearer name too long")
		}
		out[i] = Rune{Eon: eon, K: byte(k), N: byte(len(bearers)), Share: s, Commit: c, Bearer: bearers[i]}
	}
	return out, nil
}

// Recover reassembles the secret from >= k runes of the same eon and checks it
// against the commitment. never returns a wrong key silently.
func Recover(runes []Rune) ([]byte, error) {
	if len(runes) == 0 {
		return nil, ErrShares
	}
	r0 := runes[0]
	shares := make([]Share, 0, len(runes))
	for _, r := range runes {
		if r.Eon != r0.Eon || r.K != r0.K || r.N != r0.N || r.Commit != r0.Commit {
			return nil, ErrRuneMix
		}
		shares = append(shares, r.Share)
	}
	if len(shares) < int(r0.K) {
		return nil, fmt.Errorf("%w: have %d, need %d", ErrShares, len(shares), r0.K)
	}
	secret, err := Combine(shares)
	if err != nil {
		return nil, err
	}
	c := commitment(r0.Eon, secret)
	if subtle.ConstantTimeCompare(c[:], r0.Commit[:]) != 1 {
		clear(secret)
		return nil, ErrRuneCommit
	}
	return secret, nil
}

func (r Rune) MarshalBinary() ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(runeMagic)
	b.WriteByte(runeVersion)
	_ = binary.Write(&b, binary.BigEndian, r.Eon)
	b.Write([]byte{r.K, r.N, r.Share.X})
	b.Write(r.Commit[:])
	b.WriteByte(byte(len(r.Bearer)))
	b.WriteString(r.Bearer)
	_ = binary.Write(&b, binary.BigEndian, uint16(len(r.Share.Y)))
	b.Write(r.Share.Y)
	sum := sha256.Sum256(b.Bytes())
	b.Write(sum[:4])
	return b.Bytes(), nil
}

func (r *Rune) UnmarshalBinary(d []byte) error {
	if len(d) < 5+1+4+3+32+1+2+4 || string(d[:5]) != runeMagic {
		return ErrRuneFormat
	}
	body, chk := d[:len(d)-4], d[len(d)-4:]
	sum := sha256.Sum256(body)
	if subtle.ConstantTimeCompare(sum[:4], chk) != 1 {
		return ErrRuneChecksum
	}
	p := body[5:]
	if p[0] != runeVersion {
		return fmt.Errorf("%w: version %d", ErrRuneFormat, p[0])
	}
	p = p[1:]
	r.Eon = binary.BigEndian.Uint32(p)
	r.K, r.N, r.Share.X = p[4], p[5], p[6]
	copy(r.Commit[:], p[7:39])
	p = p[39:]
	bl := int(p[0])
	if len(p) < 1+bl+2 {
		return ErrRuneFormat
	}
	r.Bearer = string(p[1 : 1+bl])
	p = p[1+bl:]
	yl := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if len(p) != yl || r.Share.X == 0 || r.K < 2 || r.K > r.N {
		return ErrRuneFormat
	}
	r.Share.Y = append([]byte(nil), p...)
	return nil
}

// Fingerprint: public SHA-256 of the binary rune. published to the ledger at the ceremony.
func (r Rune) Fingerprint() string {
	b, _ := r.MarshalBinary()
	return qhash.Fingerprint(b)
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Text: paper/QR form. 5-char groups so a human can read it aloud.
func (r Rune) Text() string {
	b, _ := r.MarshalBinary()
	s := b32.EncodeToString(b)
	var g []string
	for len(s) > 5 {
		g = append(g, s[:5])
		s = s[5:]
	}
	return textPrefix + strings.Join(append(g, s), "-")
}

// ParseText accepts the paper form; spaces, dashes and case are forgiven.
func ParseText(s string) (Rune, error) {
	var r Rune
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, textPrefix) {
		return r, ErrRuneFormat
	}
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\n", "").Replace(s[len(textPrefix):]))
	b, err := b32.DecodeString(s)
	if err != nil {
		return r, ErrRuneFormat
	}
	return r, r.UnmarshalBinary(b)
}
