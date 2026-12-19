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
	"qslims/internal/crypto/qhash"
	"qslims/internal/crypto/sig"
)

const devKeyFile = "DEV-ONLY-INSECURE-mock-keys.bin"

type DevKeys struct {
	Sci, Eon         *hybrid.PrivateKey
	Signer, SignerPQ *sig.Signer // the operator's rule-push signing key (classic / hybrid PQ)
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
	ss := qhash.KDF("qslims v1 dev signer", sig.SeedSize, b[:hybrid.SeedSize])
	defer clear(ss)
	signer, err := sig.FromSeed(ss, false)
	if err != nil {
		return nil, err
	}
	signerPQ, err := sig.FromSeed(ss, true)
	if err != nil {
		return nil, err
	}
	return &DevKeys{Sci: sci, Eon: eon, Signer: signer, SignerPQ: signerPQ}, nil
}
