// Package eon: what an Eon Ceremony produces, and how an eon is recovered.
//
// the Altar (cmd/qslims-altar, airgapped) calls Forge. everything else only ever
// sees the PUBLIC manifest: PK_EON, the threshold, and each rune's SHA-256
// fingerprint. the private key exists in exactly two forms: briefly in the
// Altar's memory during the ceremony, and as k-of-n runes in bearers' hands.
//
//	seed     = BLAKE3-KDF("qslims v1 eon seed", OS CSPRNG 32B ‖ eon ‖ extra entropy)
//	PK_EON   = hybrid.FromSeed(seed)          (ML-KEM-768 + X25519)
//	runes    = Shamir(seed, k of n)           (sss.Carve, with eon commitment)
package eon

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/crypto/qhash"
	"qslims/internal/crypto/sss"
)

const (
	ManifestVersion = 1
	seedCtx         = "qslims v1 eon seed"
)

type RuneInfo struct {
	Index       int    `json:"index"` // 1-based, = Shamir x
	Bearer      string `json:"bearer"`
	Fingerprint string `json:"sha256"`
}

// Manifest is PUBLIC. publish it, print it, put it on the wall.
type Manifest struct {
	Version   int        `json:"version"`
	Eon       uint32     `json:"eon"`
	Name      string     `json:"name"`
	Threshold int        `json:"threshold"`
	Runes     []RuneInfo `json:"runes"`
	PublicKey string     `json:"pk_eon"` // hex, hybrid public key
	KeyID     string     `json:"pk_eon_id"`
	Created   time.Time  `json:"created"`
	Altar     string     `json:"altar"`
	Airgapped bool       `json:"airgapped"`
	Entropy   string     `json:"entropy"` // human description of the sources mixed in
}

var (
	ErrUnpublished = errors.New("eon: rune is not one of this eon's published runes")
	ErrWrongKey    = errors.New("eon: recovered key does not match the published PK_EON")
)

func (m *Manifest) PK() (*hybrid.PublicKey, error) {
	b, err := hex.DecodeString(m.PublicKey)
	if err != nil {
		return nil, err
	}
	return hybrid.ParsePublicKey(b)
}

func Load(path string) (*Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("eon manifest %s: %w", path, err)
	}
	if m.Version != ManifestVersion {
		return nil, fmt.Errorf("eon manifest %s: unsupported version %d", path, m.Version)
	}
	pk, err := m.PK()
	if err != nil {
		return nil, fmt.Errorf("eon manifest %s: bad pk_eon: %w", path, err)
	}
	id := pk.KeyID()
	if hex.EncodeToString(id[:]) != m.KeyID {
		return nil, fmt.Errorf("eon manifest %s: pk_eon_id does not match pk_eon", path)
	}
	return &m, nil
}

func (m *Manifest) Save(path string) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Forge: the heart of the ceremony. returns the public manifest and the runes.
// the seed and private key are wiped before returning; the runes are the only
// secret left, and the caller must hand them out and then Wipe them.
func Forge(eonNum uint32, name string, k int, bearers []string, extraEntropy []byte, altar string, airgapped bool, entropyDesc string) (*Manifest, []sss.Rune, error) {
	osRand := make([]byte, 32)
	if _, err := rand.Read(osRand); err != nil {
		return nil, nil, err
	}
	seed := qhash.KDF(seedCtx, hybrid.SeedSize, osRand, binary.BigEndian.AppendUint32(nil, eonNum), extraEntropy)
	clear(osRand)
	defer clear(seed)
	sk, err := hybrid.FromSeed(seed)
	if err != nil {
		return nil, nil, err
	}
	runes, err := sss.Carve(eonNum, seed, k, bearers)
	if err != nil {
		return nil, nil, err
	}
	pub := sk.Public()
	id := pub.KeyID()
	m := &Manifest{
		Version: ManifestVersion, Eon: eonNum, Name: name, Threshold: k,
		PublicKey: hex.EncodeToString(pub.Bytes()), KeyID: hex.EncodeToString(id[:]),
		Created: time.Now().UTC().Truncate(time.Second), Altar: altar, Airgapped: airgapped, Entropy: entropyDesc,
	}
	for i, r := range runes {
		m.Runes = append(m.Runes, RuneInfo{Index: i + 1, Bearer: r.Bearer, Fingerprint: r.Fingerprint()})
	}
	return m, runes, nil
}

// Wipe zeroes rune share bytes once they've been handed out.
func Wipe(runes []sss.Rune) {
	for i := range runes {
		clear(runes[i].Share.Y)
	}
}

// Recover regrows the PK_EON private key from >= k runes. every rune must be
// one of the PUBLISHED runes (fingerprint match) and the result must equal the
// published PK_EON. no silent wrong keys.
func Recover(m *Manifest, runes []sss.Rune) (*hybrid.PrivateKey, error) {
	published := map[string]bool{}
	for _, r := range m.Runes {
		published[r.Fingerprint] = true
	}
	for _, r := range runes {
		if !published[r.Fingerprint()] {
			return nil, fmt.Errorf("%w (bearer %q)", ErrUnpublished, r.Bearer)
		}
	}
	seed, err := sss.Recover(runes)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	sk, err := hybrid.FromSeed(seed)
	if err != nil {
		return nil, err
	}
	want, _ := hex.DecodeString(m.PublicKey)
	if subtle.ConstantTimeCompare(sk.Public().Bytes(), want) != 1 {
		return nil, ErrWrongKey
	}
	return sk, nil
}

// NetworkUp lists non-loopback interfaces that are up. an Altar must have none.
func NetworkUp() ([]string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var up []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
			up = append(up, i.Name)
		}
	}
	return up, nil
}

// Newest: the highest-numbered eon-*.public.json in dir (nil if none).
func Newest(dir string) (*Manifest, string, error) {
	ps, _ := filepath.Glob(filepath.Join(dir, "eon-*.public.json"))
	var best *Manifest
	var bestP string
	for _, p := range ps {
		m, err := Load(p)
		if err != nil {
			return nil, "", err
		}
		if best == nil || m.Eon > best.Eon {
			best, bestP = m, p
		}
	}
	return best, bestP, nil
}
