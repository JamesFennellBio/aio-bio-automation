// Package opkeys: a real opnode's keys, kept in the scientist's vault.
//
// one vault object holds two 32-byte seeds:
//
//	sci seed → PK_SCI (hybrid ML-KEM-768 + X25519): seals and reads the ledger
//	op seed  → operator rule-push signer (Ed25519, and the same seed with ML-DSA-65)
//
// the vault is opened through a password (or diceware) or keyfile keyslot. the
// passphrase is read from /dev/tty with echo off; seeds are wiped after use.
package opkeys

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/crypto/pw"
	"qslims/internal/crypto/sig"
	"qslims/internal/vault"
)

const (
	objName  = ".opnode-keys"
	objMagic = "QOPK0001"
	blobLen  = len(objMagic) + hybrid.SeedSize + sig.SeedSize
)

var (
	ErrIdentity   = errors.New("opkeys: vault identity object is corrupt")
	ErrPassphrase = errors.New("opkeys: passphrase must be at least 12 characters")
	ErrMismatch   = errors.New("opkeys: passphrases did not match")
	ErrNoSlot     = errors.New("opkeys: vault has no password/diceware or keyfile keyslot")
)

// Keys: what the opnode needs.
type Keys struct {
	Sci              *hybrid.PrivateKey
	Signer, SignerPQ *sig.Signer
}

func (k *Keys) Clear() {
	if k == nil {
		return
	}
	k.Sci, k.Signer, k.SignerPQ = nil, nil, nil
}

// Options: where the vault is and how to talk to the operator.
type Options struct {
	Dir     string    // DATA dir; vault is DIR/vault
	Keyfile string    // keyfile path for keyfile slots; empty = prompt; when no vault exists, make one here
	Params  pw.Params // KDF for a newly bootstrapped password slot (zero = pw.Default)
	// tests / no-tty overrides; defaults prompt on /dev/tty
	AskSecret func(label string) ([]byte, error)
	AskLine   func(label string) (string, error)
}

// Session: an unlocked vault and the derived keys. Close wipes both.
type Session struct {
	Keys                      *Keys
	Vault                     *vault.Vault
	Slot                      int
	CreatedVault, CreatedKeys bool
}

func (s *Session) Close() {
	if s == nil {
		return
	}
	if s.Vault != nil {
		s.Vault.Lock()
		s.Vault = nil
	}
	if s.Keys != nil {
		s.Keys.Clear()
		s.Keys = nil
	}
}

// Ensure opens DIR/vault (creating it and the identity on first run), unlocks
// it through a password/diceware or keyfile keyslot, and returns the keys.
func Ensure(o Options) (*Session, error) {
	if o.Dir == "" {
		return nil, errors.New("opkeys: need a data directory")
	}
	if o.Params == (pw.Params{}) {
		o.Params = pw.Default
	}
	if o.AskSecret == nil {
		o.AskSecret = askSecret
	}
	if o.AskLine == nil {
		o.AskLine = askLine
	}
	vdir := filepath.Join(o.Dir, "vault")
	s := &Session{Slot: -1}
	var v *vault.Vault
	if !vault.Exists(vdir) {
		var err error
		if v, err = createVault(vdir, o); err != nil {
			return nil, err
		}
		s.CreatedVault, s.Slot = true, 0
	} else {
		l, err := vault.Open(vdir)
		if err != nil {
			return nil, err
		}
		if v, s.Slot, err = unlock(l, o); err != nil {
			return nil, err
		}
	}
	ks, created, err := loadIdentity(v)
	if err != nil {
		v.Lock()
		return nil, err
	}
	s.Keys, s.Vault, s.CreatedKeys = ks, v, created
	return s, nil
}

func createVault(dir string, o Options) (*vault.Vault, error) {
	if o.Keyfile != "" {
		kf, err := vault.NewKeyfile(o.Keyfile)
		if err != nil {
			return nil, fmt.Errorf("opkeys: keyfile: %w", err)
		}
		defer clear(kf)
		return vault.Create(dir, vault.Keyfile, "keyfile", kf, pw.Params{})
	}
	pw1, err := o.AskSecret("new vault passphrase")
	if err != nil {
		return nil, err
	}
	defer clear(pw1)
	if len(pw1) < 12 {
		return nil, ErrPassphrase
	}
	pw2, err := o.AskSecret("again, to be sure")
	if err != nil {
		return nil, err
	}
	defer clear(pw2)
	if !bytes.Equal(pw1, pw2) {
		return nil, ErrMismatch
	}
	return vault.Create(dir, vault.Password, "password", pw1, o.Params)
}

func unlock(l *vault.Locked, o Options) (*vault.Vault, int, error) {
	var hasPW, hasKF bool
	for _, si := range l.Slots() {
		switch si.Kind {
		case vault.Password:
			hasPW = true
		case vault.Keyfile:
			hasKF = true
		}
	}
	var kind vault.Kind
	var secret []byte
	switch {
	case o.Keyfile != "":
		kind = vault.Keyfile
		b, err := os.ReadFile(o.Keyfile)
		if err != nil {
			return nil, -1, fmt.Errorf("opkeys: keyfile: %w", err)
		}
		secret = b
	case hasPW:
		kind = vault.Password
		b, err := o.AskSecret("vault passphrase")
		if err != nil {
			return nil, -1, err
		}
		secret = b
	case hasKF:
		kind = vault.Keyfile
		path, err := o.AskLine("keyfile path")
		if err != nil {
			return nil, -1, err
		}
		if path == "" {
			return nil, -1, errors.New("opkeys: empty keyfile path")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, -1, fmt.Errorf("opkeys: keyfile: %w", err)
		}
		secret = b
	default:
		return nil, -1, ErrNoSlot
	}
	defer clear(secret)
	v, n, err := l.Unlock(kind, secret)
	if err != nil {
		if kind == vault.Password && hasKF {
			return nil, -1, fmt.Errorf("%w (the vault also has a keyfile slot: pass -keyfile PATH)", err)
		}
		return nil, -1, err
	}
	return v, n, nil
}

func newIdentity() (*Keys, []byte, error) {
	seed := make([]byte, hybrid.SeedSize+sig.SeedSize)
	defer clear(seed)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	ks, err := keysFromSeeds(seed[:hybrid.SeedSize], seed[hybrid.SeedSize:])
	if err != nil {
		return nil, nil, err
	}
	return ks, append([]byte(objMagic), seed...), nil
}

func keysFromSeeds(sciSeed, opSeed []byte) (*Keys, error) {
	sci, err := hybrid.FromSeed(sciSeed)
	if err != nil {
		return nil, err
	}
	s1, err := sig.FromSeed(opSeed, false)
	if err != nil {
		return nil, err
	}
	s2, err := sig.FromSeed(opSeed, true)
	if err != nil {
		return nil, err
	}
	return &Keys{Sci: sci, Signer: s1, SignerPQ: s2}, nil
}

func loadIdentity(v *vault.Vault) (*Keys, bool, error) {
	data, err := v.Get(objName)
	if errors.Is(err, vault.ErrNotFound) {
		ks, blob, err := newIdentity()
		if err != nil {
			return nil, false, err
		}
		defer clear(blob)
		if _, err := v.Put(objName, blob); err != nil {
			ks.Clear()
			return nil, false, err
		}
		return ks, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer clear(data)
	if len(data) != blobLen || string(data[:len(objMagic)]) != objMagic {
		return nil, false, ErrIdentity
	}
	ks, err := keysFromSeeds(data[len(objMagic):len(objMagic)+hybrid.SeedSize], data[len(objMagic)+hybrid.SeedSize:])
	return ks, false, err
}
