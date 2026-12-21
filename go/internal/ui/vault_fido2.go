package ui

import (
	"errors"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/fido2"
	"qslims/internal/vault"
)

const fido2BuildHint = "fido2 support is not built in — rebuild with -tags fido2 (CGO_ENABLED=1 and system libfido2)"

// fido2ErrText turns token/FIDO2 errors into something a human can act on.
func fido2ErrText(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, fido2.ErrUnsupported):
		return fido2BuildHint
	case errors.Is(err, fido2.ErrNoDevice):
		return "no FIDO2 security key found — plug one in and retry"
	case errors.Is(err, fido2.ErrPINRequired):
		return "the security key requires a PIN — retry and type it in the hidden prompt"
	case errors.Is(err, fido2.ErrPINInvalid):
		return "the security key rejected that PIN"
	case errors.Is(err, fido2.ErrExtension):
		return "this security key does not support the FIDO2 hmac-secret extension"
	case errors.Is(err, fido2.ErrTimeout):
		return "timed out waiting for a touch on the security key"
	case errors.Is(err, fido2.ErrAuth):
		return "the security key rejected the request"
	case errors.Is(err, fido2.ErrCredential):
		return "the FIDO2 credential is invalid"
	case errors.Is(err, vault.ErrFIDO2Slot):
		return "FIDO2 slot credential descriptor is missing or corrupt (vault.fido2.json)"
	}
	return err.Error()
}

func unlockErrText(err error, how string) string {
	if how == "fido2" && errors.Is(err, vault.ErrLocked) {
		return "no FIDO2 slot opened the vault — use the same token, PIN/UV mode and credential as enrollment"
	}
	return fido2ErrText(err)
}

func addFIDO2SlotCmd(v *vault.Vault, label, pin string) tea.Cmd {
	return func() tea.Msg {
		n, err := v.AddFIDO2Slot(label, fido2.Options{PIN: pin})
		return slotDoneMsg{n: n, err: err, how: " · FIDO2 hmac-secret passkey"}
	}
}

func unlockFIDO2Cmd(dir, pin string) tea.Cmd {
	return func() tea.Msg {
		l, err := vault.Open(dir)
		if err != nil {
			return unlockMsg{err: err, how: "fido2"}
		}
		v, n, err := l.UnlockFIDO2(pin, "")
		return unlockMsg{v: v, slot: n, err: err, how: "fido2"}
	}
}

func (m *Model) fido2AddPrompt(v *vault.Vault, label string) {
	m.askSecret("FIDO2 PIN for the new passkey (blank if none; Esc cancels)", false, func(sec []byte) tea.Cmd {
		pin := string(sec)
		clear(sec)
		m.busyStart("creating FIDO2 passkey — touch your security key")
		return addFIDO2SlotCmd(v, label, pin)
	})
}

func (m *Model) fido2UnlockPrompt(dir string) {
	m.askSecret("FIDO2 PIN to unlock the vault (blank if none; Esc cancels)", false, func(sec []byte) tea.Cmd {
		pin := string(sec)
		clear(sec)
		m.busyStart("deriving FIDO2 hmac-secret — touch your security key")
		return unlockFIDO2Cmd(dir, pin)
	})
}
