package mock

// DEV KEYS. the mock needs a "scientist" key and a "PK_EON" to seal ledger
// entries to, and needs them to survive hot reloads so old entries stay
// readable. they are stored IN THE CLEAR next to the dev ledger.
//
// this is a mock-only convenience. real keys come from the vault (phase 2)
// and the Eon Ceremony (Altar, phase 7). nothing here is ever used by a real binary.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"qslims/internal/crypto/hybrid"
)

const devKeyFile = "DEV-ONLY-INSECURE-mock-keys.bin"

type DevKeys struct {
	Sci, Eon *hybrid.PrivateKey
}

// LoadOrCreateDevKeys reads (or makes) 2 × 32-byte seeds in dir.
func LoadOrCreateDevKeys(dir string) (*DevKeys, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, devKeyFile)
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		b = make([]byte, 2*hybrid.SeedSize)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(b) != 2*hybrid.SeedSize {
		return nil, fmt.Errorf("%s: wrong size, delete it (and the dev ledger) to reset", p)
	}
	defer clear(b)
	sci, err := hybrid.FromSeed(b[:hybrid.SeedSize])
	if err != nil {
		return nil, err
	}
	eon, err := hybrid.FromSeed(b[hybrid.SeedSize:])
	if err != nil {
		return nil, err
	}
	return &DevKeys{Sci: sci, Eon: eon}, nil
}
