package server

// Scientist public keys (PK_SCI): the server seals every ledger entry to the
// eon key AND every registered scientist key, so each scientist can read the
// full log with their own key. keys live in DIR/scientists.json.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"qslims/internal/crypto/hybrid"
)

const scientistsFile = "scientists.json"

type Scientist struct {
	Name  string `json:"name"`
	Key   string `json:"key"` // hex, hybrid public key (ML-KEM-768 + X25519)
	KeyID string `json:"key_id"`
	Added string `json:"added"`
}

func loadScientists(dir string) ([]Scientist, error) {
	b, err := os.ReadFile(filepath.Join(dir, scientistsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []Scientist
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("server: %s: %w", scientistsFile, err)
	}
	return list, nil
}

func saveScientists(dir string, list []Scientist) error {
	if list == nil {
		list = []Scientist{}
	}
	j, _ := json.MarshalIndent(list, "", "  ")
	path := filepath.Join(dir, scientistsFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(j, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Scientists lists registered scientist keys.
func Scientists(dir string) ([]Scientist, error) { return loadScientists(dir) }

// AddScientist registers a PK_SCI (or replaces the named scientist with -replace).
func AddScientist(dir, name string, pub *hybrid.PublicKey, replace bool) (Scientist, error) {
	if name == "" || len(name) > 64 {
		return Scientist{}, errors.New("server: bad scientist name")
	}
	if pub == nil {
		return Scientist{}, errors.New("server: nil scientist key")
	}
	list, err := loadScientists(dir)
	if err != nil {
		return Scientist{}, err
	}
	id := pub.KeyID()
	s := Scientist{Name: name, Key: hex.EncodeToString(pub.Bytes()), KeyID: hex.EncodeToString(id[:]),
		Added: nowUTC()}
	for i, x := range list {
		if x.Name == name {
			if !replace {
				return Scientist{}, fmt.Errorf("server: scientist %q is already registered", name)
			}
			list[i] = s
			if err := saveScientists(dir, list); err != nil {
				return Scientist{}, err
			}
			return s, nil
		}
		if x.Key == s.Key {
			return Scientist{}, fmt.Errorf("server: that key is already registered for %q", x.Name)
		}
	}
	list = append(list, s)
	return s, saveScientists(dir, list)
}

// RemoveScientist unregisters a scientist by name.
func RemoveScientist(dir, name string) error {
	list, err := loadScientists(dir)
	if err != nil {
		return err
	}
	out := list[:0]
	found := false
	for _, x := range list {
		if x.Name == name {
			found = true
			continue
		}
		out = append(out, x)
	}
	if !found {
		return fmt.Errorf("server: scientist %q is not registered", name)
	}
	return saveScientists(dir, out)
}

// ScientistKeys returns parsed PK_SCI recipients for ledger sealing.
func ScientistKeys(dir string) ([]*hybrid.PublicKey, error) {
	list, err := loadScientists(dir)
	if err != nil {
		return nil, err
	}
	out := make([]*hybrid.PublicKey, 0, len(list))
	for _, x := range list {
		raw, err := hex.DecodeString(x.Key)
		if err != nil {
			return nil, fmt.Errorf("server: scientist %q: %w", x.Name, err)
		}
		pk, err := hybrid.ParsePublicKey(raw)
		if err != nil {
			return nil, fmt.Errorf("server: scientist %q: %w", x.Name, err)
		}
		out = append(out, pk)
	}
	return out, nil
}

// NewScientistSeed generates a fresh 32-byte hybrid seed for a scientist key.
func NewScientistSeed() ([]byte, error) {
	seed := make([]byte, hybrid.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return seed, nil
}

func nowUTC() string { return time.Now().UTC().Format(time.RFC3339) }
