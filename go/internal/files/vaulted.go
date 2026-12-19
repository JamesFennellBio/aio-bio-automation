package files

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"

	"qslims/internal/crypto/qhash"
	"qslims/internal/vault"
)

// Vaulted: documents encrypted at rest in a vault. plaintext exists only in
// memory and, while an editor has a document open, in a 0600 file on a RAM
// filesystem that is zeroed and removed when the editor exits.
type Vaulted struct {
	V      *vault.Vault
	mu     sync.Mutex
	faults []string
}

var _ Store = (*Vaulted)(nil)

func kind(name string) string { return Kinds[strings.ToLower(filepath.Ext(name))] }

func (s *Vaulted) Where() string   { return s.V.Dir() }
func (s *Vaulted) Encrypted() bool { return true }

func (s *Vaulted) Faults() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.faults...)
}

func (s *Vaulted) List() ([]Info, error) {
	ents, bad, err := s.V.List()
	if err != nil {
		return nil, err
	}
	var f []string
	for _, b := range bad {
		f = append(f, fmt.Sprintf("%s: %v (blake3 %s)", b.File, b.Err, b.Obj.Hex()[:12]))
	}
	s.mu.Lock()
	s.faults = f
	s.mu.Unlock()
	var out []Info
	for _, e := range ents {
		if ValidName(e.Name) != nil {
			continue
		}
		out = append(out, Info{Name: e.Name, Kind: kind(e.Name), Size: e.Size, Mod: e.Mod, Hash: e.Hash})
	}
	return out, nil
}

func (s *Vaulted) Stat(name string) (Info, error) {
	b, err := s.Read(name)
	if err != nil {
		return Info{}, err
	}
	defer clear(b)
	return Info{Name: name, Kind: kind(name), Size: int64(len(b)), Hash: qhash.Fast(b)}, nil
}

func (s *Vaulted) Read(name string) ([]byte, error) {
	if err := ValidName(name); err != nil {
		return nil, err
	}
	b, err := s.V.Get(name)
	if errors.Is(err, vault.ErrNotFound) {
		return nil, fmt.Errorf("%s: %w", name, os.ErrNotExist)
	}
	return b, err
}

func (s *Vaulted) put(name string, body []byte, create bool) (Info, error) {
	if err := ValidName(name); err != nil {
		return Info{}, err
	}
	if len(body) > MaxSize {
		return Info{}, ErrTooBig
	}
	if !utf8.Valid(body) {
		return Info{}, ErrBinary
	}
	if create && s.V.Has(name) {
		return Info{}, fmt.Errorf("%w: %s", ErrExists, name)
	}
	e, err := s.V.Put(name, body)
	if err != nil {
		return Info{}, err
	}
	return Info{Name: name, Kind: kind(name), Size: e.Size, Mod: e.Mod, Hash: e.Hash}, nil
}

func (s *Vaulted) Create(name string, body []byte) (Info, error) { return s.put(name, body, true) }
func (s *Vaulted) Write(name string, body []byte) (Info, error)  { return s.put(name, body, false) }

func (s *Vaulted) Delete(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	return s.V.Delete(name)
}

func (s *Vaulted) Rename(from, to string) error {
	if err := ValidName(from); err != nil {
		return err
	}
	if err := ValidName(to); err != nil {
		return err
	}
	err := s.V.Rename(from, to)
	if errors.Is(err, vault.ErrExists) {
		return fmt.Errorf("%w: %s", ErrExists, to)
	}
	return err
}

// RAMDir: a per-user directory on a RAM filesystem, if there is one.
// ok=false means only disk is available (the caller should warn).
func RAMDir() (string, bool) {
	for _, d := range []string{os.Getenv("XDG_RUNTIME_DIR"), "/dev/shm"} {
		if d == "" {
			continue
		}
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			return d, true
		}
	}
	return os.TempDir(), false
}

func (s *Vaulted) Checkout(name string) (string, func() error, error) {
	body, err := s.Read(name)
	if err != nil {
		return "", nil, err
	}
	before := qhash.Fast(body)
	base, _ := RAMDir()
	var r [8]byte
	rand.Read(r[:])
	dir := filepath.Join(base, "qslims-edit-"+hex.EncodeToString(r[:]))
	if err := os.Mkdir(dir, 0o700); err != nil {
		clear(body)
		return "", nil, err
	}
	p := filepath.Join(dir, name) // the real name, so the editor highlights it right
	err = os.WriteFile(p, body, 0o600)
	clear(body)
	wipe := func() {
		// overwrite every file the editor may have left, then remove the dir
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			fp := filepath.Join(dir, e.Name())
			if fi, err := os.Lstat(fp); err == nil && fi.Mode().IsRegular() {
				os.WriteFile(fp, make([]byte, fi.Size()), 0o600)
			}
		}
		os.RemoveAll(dir)
	}
	if err != nil {
		wipe()
		return "", nil, err
	}
	checkin := func() error {
		defer wipe()
		after, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		defer clear(after)
		if qhash.Fast(after) == before {
			return nil
		}
		_, err = s.Write(name, after)
		return err
	}
	return p, checkin, nil
}
