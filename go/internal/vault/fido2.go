package vault

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"qslims/internal/crypto/pw"
	"qslims/internal/fido2"
	"qslims/internal/flock"
)

const fido2StoreFile = "vault.fido2.json"

// ErrFIDO2Slot: a FIDO2 slot's host-side credential descriptor is missing or bad.
var ErrFIDO2Slot = errors.New("vault: FIDO2 slot credential descriptor missing or invalid")

type fido2SlotCred struct {
	Credential fido2.Credential `json:"credential"`
	Salt       []byte           `json:"salt"`
}

type fido2Store struct {
	Slots map[string]fido2SlotCred `json:"slots"`
}

// Test seams: tests replace these with a fake token.
var (
	createFIDO2Credential = fido2.CreateCredential
	deriveFIDO2Secret     = fido2.DeriveSecret
)

func loadFIDO2Store(dir string) (fido2Store, error) {
	st := fido2Store{Slots: map[string]fido2SlotCred{}}
	b, err := os.ReadFile(filepath.Join(dir, fido2StoreFile))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("%w: %v", ErrFIDO2Slot, err)
	}
	if st.Slots == nil {
		st.Slots = map[string]fido2SlotCred{}
	}
	return st, nil
}

func (v *Vault) saveFIDO2Slot(n int, cred fido2.Credential, salt []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	st, err := loadFIDO2Store(v.dir)
	if err != nil {
		return err
	}
	st.Slots[strconv.Itoa(n)] = fido2SlotCred{Credential: cred, Salt: append([]byte(nil), salt...)}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(v.dir, fido2StoreFile), b, 0o600)
}

// AddFIDO2Slot creates a hmac-secret credential on the token, derives the
// slot secret with a fresh random 32-byte salt, and adds a Kind FIDO2 slot.
func (v *Vault) AddFIDO2Slot(label string, opts fido2.Options) (int, error) {
	cred, err := createFIDO2Credential(opts)
	if err != nil {
		return -1, err
	}
	salt := make([]byte, fido2.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return -1, err
	}
	secret, err := deriveFIDO2Secret(cred, salt, fido2.AssertOptions{PIN: opts.PIN, Device: opts.Device})
	if err != nil {
		return -1, err
	}
	defer clear(secret)
	n, err := v.AddSlot(FIDO2, label, secret, pw.Params{})
	if err != nil {
		return -1, err
	}
	if err := v.saveFIDO2Slot(n, cred, salt); err != nil {
		_ = v.RemoveSlot(n)
		return -1, err
	}
	return n, nil
}

// UnlockFIDO2 derives the secret for each FIDO2 slot from its credential
// descriptor and tries to open the vault. PIN/UV state matches enrollment.
func (l *Locked) UnlockFIDO2(pin, device string) (*Vault, int, error) {
	st, err := loadFIDO2Store(l.dir)
	if err != nil {
		return nil, -1, err
	}
	found := false
	fail := ErrLocked
	for n := range l.v.slots {
		if l.v.slots[n].kind != FIDO2 {
			continue
		}
		found = true
		sc, ok := st.Slots[strconv.Itoa(n)]
		if !ok || len(sc.Salt) != fido2.SaltLen {
			fail = fmt.Errorf("%w: slot %d", ErrFIDO2Slot, n)
			continue
		}
		if err := sc.Credential.Validate(); err != nil {
			fail = fmt.Errorf("%w: slot %d: %v", ErrFIDO2Slot, n, err)
			continue
		}
		sec, err := deriveFIDO2Secret(sc.Credential, sc.Salt, fido2.AssertOptions{PIN: pin, Device: device})
		if err != nil {
			if errors.Is(err, fido2.ErrUnsupported) || errors.Is(err, fido2.ErrPINRequired) ||
				errors.Is(err, fido2.ErrPINInvalid) || errors.Is(err, fido2.ErrNoDevice) ||
				errors.Is(err, fido2.ErrExtension) || errors.Is(err, fido2.ErrTimeout) {
				return nil, -1, err
			}
			fail = err
			continue
		}
		v, err := l.UnlockSlot(n, sec)
		clear(sec)
		if err == nil {
			return v, n, nil
		}
		if errors.Is(err, ErrHeader) || errors.Is(err, flock.ErrInUse) {
			return nil, -1, err
		}
		fail = err
	}
	if !found {
		return nil, -1, ErrLocked
	}
	return nil, -1, fail
}
