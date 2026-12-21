package vault

import (
	"errors"
	"fmt"

	"qslims/internal/crypto/pw"
)

// Haystack recovery secrets are the postimage of a recovery drive's Dal
// Segno chain. A KindHaystack slot wraps the vault master key under one.
const (
	MinHaystackSecretLen = 32
	MaxHaystackSecretLen = 4096
)

var ErrHaystackSecret = errors.New("vault: haystack secret must be 32..4096 bytes")

// ValidHaystackSecret reports whether a recovered haystack secret can key a
// KindHaystack slot.
func ValidHaystackSecret(secret []byte) error {
	if len(secret) < MinHaystackSecretLen || len(secret) > MaxHaystackSecretLen {
		return fmt.Errorf("%w: got %d bytes", ErrHaystackSecret, len(secret))
	}
	return nil
}

// AddHaystackSlot wraps MK in a new KindHaystack slot under a recovered
// haystack secret.
func (v *Vault) AddHaystackSlot(label string, secret []byte) (int, error) {
	if err := ValidHaystackSecret(secret); err != nil {
		return -1, err
	}
	return v.AddSlot(Haystack, label, secret, pw.Params{})
}

// UnlockHaystack tries every KindHaystack slot with a recovered haystack secret.
func (l *Locked) UnlockHaystack(secret []byte) (*Vault, int, error) {
	if err := ValidHaystackSecret(secret); err != nil {
		return nil, -1, err
	}
	return l.Unlock(Haystack, secret)
}
