package mock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"qslims/internal/crypto/pw"
	"qslims/internal/files"
	"qslims/internal/vault"
)

// the mock auto-unlocks its vault with a keyfile kept NEXT TO the vault: that
// is exactly as insecure as it sounds, and is for hot-reload dev only. a real
// opnode keeps keyfiles on removable media and asks for the passphrase.
const DevKeyfile = "DEV-ONLY-INSECURE-vault.keyfile"

func (s *Sim) openVault(data string) {
	s.VaultDir = filepath.Join(data, "vault")
	kfPath := filepath.Join(data, DevKeyfile)
	if s.faults == nil {
		s.faults = map[string]bool{}
	}
	if !vault.Exists(s.VaultDir) {
		kf, err := vault.NewKeyfile(kfPath)
		if errors.Is(err, os.ErrExist) {
			kf, err = os.ReadFile(kfPath)
		}
		if err != nil {
			s.Err = err
			return
		}
		v, err := vault.Create(s.VaultDir, vault.Keyfile, "dev keyfile (INSECURE)", kf, pw.Params{})
		clear(kf)
		if err != nil {
			s.Err = err
			return
		}
		s.attach(v, 0, "created")
		s.importPlain(filepath.Join(data, "files"))
		return
	}
	kf, err := os.ReadFile(kfPath)
	if err != nil {
		s.AddLeaf("⌂", "vault locked: no dev keyfile · :unlock")
		return
	}
	defer clear(kf)
	l, err := vault.Open(s.VaultDir)
	if err != nil {
		s.Err = err
		return
	}
	v, n, err := l.Unlock(vault.Keyfile, kf)
	if err != nil {
		s.Err = fmt.Errorf("vault: %w", err)
		s.AddLeaf("⌂", "vault stays locked: "+err.Error())
		return
	}
	how := "unlocked"
	if l.Repaired {
		how = "unlocked (primary header was damaged: restored from backup)"
	}
	s.attach(v, n, how)
}

// attach: an unlocked vault becomes the document store.
func (s *Sim) attach(v *vault.Vault, slot int, how string) {
	s.Vault = v
	s.Files = &files.Vaulted{V: v}
	s.refreshDocs()
	label := ""
	for _, si := range v.Slots() {
		if si.N == slot {
			label = fmt.Sprintf("%s %q", si.Kind, si.Label)
		}
	}
	h := v.HeaderHash()
	s.AddLeaf("⌂", fmt.Sprintf("vault %s via slot %d (%s) · %d/%d slots · header blake3 %s",
		how, slot, label, len(v.Slots()), vault.Slots, h.Hex()[:16]))
	s.logDocs("vault " + v.UUID()[:8])
}

// importPlain moves the old plaintext documents into a brand-new vault. the
// plaintext directory is renamed, not deleted: checking it and deleting it is
// the scientist's call, and the UI says so.
func (s *Sim) importPlain(dir string) {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		for _, d := range seedDocs {
			s.Files.Create(d.name, []byte(d.body))
		}
		s.refreshDocs()
		return
	}
	old, _, err := files.Open(dir)
	if err != nil {
		s.Err = err
		return
	}
	docs, _ := old.List()
	n := 0
	for _, d := range docs {
		b, err := old.Read(d.Name)
		if err == nil {
			_, err = s.Files.Create(d.Name, b)
			clear(b)
		}
		if err != nil {
			s.Err = fmt.Errorf("import %s: %w", d.Name, err)
			return // keep the plaintext where it is
		}
		n++
	}
	moved := fmt.Sprintf("%s.plaintext-imported-%d", dir, time.Now().Unix())
	if err := os.Rename(dir, moved); err != nil {
		s.Err = err
	}
	s.PlainLeft = moved
	s.refreshDocs()
	s.AddLeaf("⌂", fmt.Sprintf("imported %d plaintext documents into the vault · the plaintext copy is still at %s", n, moved))
}

// Lock wipes the master key. the documents are unreadable until :unlock.
func (s *Sim) Lock() {
	if s.Vault == nil {
		return
	}
	s.Vault.Lock()
	s.Vault, s.Files, s.Docs = nil, nil, nil
	s.LastOp = map[string]Event{}
	s.AddLeaf("⌂", "vault locked: master key wiped from memory")
}

// Unlock: the result of a successful vault.Locked.Unlock, run off the UI thread.
func (s *Sim) Unlocked(v *vault.Vault, slot int) { s.attach(v, slot, "unlocked") }

func (s *Sim) SlotAdded(n int, how string) {
	if s.Vault == nil {
		return
	}
	for _, si := range s.Vault.Slots() {
		if si.N == n {
			h := s.Vault.HeaderHash()
			s.AddLeaf("⌂", fmt.Sprintf("vault slot %d added: %s %q · %s%s · header blake3 %s",
				n, si.Kind, si.Label, si.KDF, how, h.Hex()[:16]))
		}
	}
}

func (s *Sim) RemoveSlot(n int) error {
	if s.Vault == nil {
		return vault.ErrLocked
	}
	var gone vault.SlotInfo
	for _, si := range s.Vault.Slots() {
		if si.N == n {
			gone = si
		}
	}
	if err := s.Vault.RemoveSlot(n); err != nil {
		return err
	}
	h := s.Vault.HeaderHash()
	s.AddLeaf("⌂", fmt.Sprintf("vault slot %d removed (was %s %q) · header blake3 %s", n, gone.Kind, gone.Label, h.Hex()[:16]))
	return nil
}

// HasPassword: a vault opened only by a keyfile is one lost USB stick from gone.
func (s *Sim) HasPassword() bool {
	if s.Vault == nil {
		return false
	}
	for _, si := range s.Vault.Slots() {
		if si.Kind == vault.Password {
			return true
		}
	}
	return false
}
