package ui

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"qslims/internal/crypto/pw"
	"qslims/internal/fido2"
	"qslims/internal/vault"
)

func TestVaultFIDO2ErrorText(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{fido2.ErrUnsupported, "-tags fido2"},
		{fmt.Errorf("wrapped: %w", fido2.ErrUnsupported), "-tags fido2"},
		{fido2.ErrNoDevice, "no FIDO2 security key"},
		{fido2.ErrPINRequired, "requires a PIN"},
		{fido2.ErrPINInvalid, "rejected that PIN"},
		{fido2.ErrExtension, "hmac-secret"},
		{fido2.ErrTimeout, "touch"},
		{fido2.ErrAuth, "rejected the request"},
		{fido2.ErrCredential, "credential is invalid"},
		{vault.ErrFIDO2Slot, "descriptor"},
	}
	for _, c := range cases {
		if got := fido2ErrText(c.err); !strings.Contains(got, c.want) {
			t.Errorf("fido2ErrText(%v) = %q, want %q", c.err, got, c.want)
		}
	}
	if got := fido2ErrText(vault.ErrLocked); got != vault.ErrLocked.Error() {
		t.Errorf("generic error changed: %q", got)
	}
	if got := unlockErrText(vault.ErrLocked, "fido2"); !strings.Contains(got, "FIDO2 slot") {
		t.Errorf("fido2 locked text: %q", got)
	}
	if got := unlockErrText(vault.ErrLocked, ""); got != vault.ErrLocked.Error() {
		t.Errorf("non-fido locked text: %q", got)
	}
	if got := unlockErrText(fido2.ErrUnsupported, "fido2"); !strings.Contains(got, "-tags fido2") {
		t.Errorf("fido2 unsupported text: %q", got)
	}
}

// vaultMsg translates async errors from either build, including the stub's ErrUnsupported.
func TestVaultFIDO2AsyncErrorsFriendly(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	m := newTestModelAt(t, false, t.TempDir(), nil)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 45})
	m.busy = "testing"
	m.Update(slotDoneMsg{n: -1, err: fmt.Errorf("create: %w", fido2.ErrUnsupported)})
	if m.busy != "" || !strings.Contains(m.flash, "-tags fido2") {
		t.Fatalf("slot ErrUnsupported flash=%q busy=%q", m.flash, m.busy)
	}
	m.Update(unlockMsg{err: fmt.Errorf("derive: %w", fido2.ErrUnsupported), how: "fido2"})
	if !strings.Contains(m.flash, "-tags fido2") {
		t.Fatalf("unlock ErrUnsupported flash=%q", m.flash)
	}
	m.Update(unlockMsg{err: vault.ErrLocked, how: "fido2"})
	if !strings.Contains(m.flash, "no FIDO2 slot opened") {
		t.Fatalf("unlock locked flash=%q", m.flash)
	}
	// PIN errors are reported without the PIN.
	m.Update(slotDoneMsg{n: -1, err: fido2.ErrPINInvalid})
	if !strings.Contains(m.flash, "rejected that PIN") {
		t.Fatalf("PIN invalid flash=%q", m.flash)
	}
}

func TestVaultFIDO2StubCommands(t *testing.T) {
	if fido2Compiled {
		t.Skip("built with -tags fido2: stub preflight path only exists in the default build")
	}
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	dir := t.TempDir()
	m := newTestModelAt(t, false, dir, nil)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 45})

	nSlots := len(m.Sim.Vault.Slots())
	cmdline(m, ":slot add fido2 yubikey")
	if m.secret != nil {
		t.Fatal("stub build should not open a PIN prompt")
	}
	if !strings.Contains(m.flash, "-tags fido2") {
		t.Fatalf(":slot add fido2 flash=%q", m.flash)
	}
	if len(m.Sim.Vault.Slots()) != nSlots {
		t.Fatal("stub build added a slot")
	}

	// usage mentions fido2
	cmdline(m, ":slot")
	if !strings.Contains(m.flash, "fido2") {
		t.Fatalf("slot usage: %q", m.flash)
	}

	// locked vault: need() reports locked first, then unlock fido2 explains the build
	cmdline(m, ":lock")
	cmdline(m, ":slot add fido2")
	if !strings.Contains(m.flash, "vault is locked") {
		t.Fatalf("locked slot add flash=%q", m.flash)
	}
	cmdline(m, ":unlock fido2")
	if m.secret != nil || m.Sim.Vault != nil {
		t.Fatal("stub build unlocked/opened prompt")
	}
	if !strings.Contains(m.flash, "-tags fido2") {
		t.Fatalf(":unlock fido2 flash=%q", m.flash)
	}
}

func TestVaultFIDO2DisplayHints(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	m := newTestModelAt(t, false, t.TempDir(), nil)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 45})
	secret := bytes.Repeat([]byte{0x5a}, fido2.SecretLen)
	n, err := m.Sim.Vault.AddSlot(vault.FIDO2, "yubikey", secret, pw.Params{})
	if err != nil || n < 1 {
		t.Fatalf("raw FIDO2 slot: n=%d err=%v", n, err)
	}
	m.Tab = TFiles
	out := ansi.Strip(m.View())
	for _, want := range []string{"fido2", "yubikey", ":unlock fido2", ":slot add fido2"} {
		if !strings.Contains(out, want) {
			t.Fatalf("unlocked FILES view missing %q:\n%s", want, out)
		}
	}
	rows := strings.Split(m.View(), "\n")
	if len(rows) != 45 {
		t.Fatalf("%d rows", len(rows))
	}
	for i, r := range rows {
		if w := ansi.StringWidth(r); w != 140 {
			t.Fatalf("row %d width %d: %q", i, w, ansi.Strip(r))
		}
	}
	// locked view advertises both the command and the build tag requirement
	cmdline(m, ":lock")
	out = ansi.Strip(m.View())
	for _, want := range []string{"VAULT LOCKED", ":unlock fido2", "-tags fido2"} {
		if !strings.Contains(out, want) {
			t.Fatalf("locked FILES view missing %q:\n%s", want, out)
		}
	}
}

func TestVaultFIDO2Prompts(t *testing.T) {
	if !fido2Compiled {
		t.Skip("stub build: preflight blocks FIDO2 prompts (covered by TestVaultFIDO2StubCommands)")
	}
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	m := newTestModelAt(t, false, t.TempDir(), nil)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 45})

	// :slot add fido2 [label] opens a hidden PIN prompt; no token is touched on Esc.
	cmdline(m, ":slot add fido2 lab key")
	if m.secret == nil || !m.secret.mask || !strings.Contains(m.secret.label, "FIDO2 PIN") {
		t.Fatalf("add prompt: %+v", m.secret)
	}
	runes(m, "123456")
	if strings.Contains(m.secretLine(), "123456") || !strings.Contains(m.secretLine(), "•") {
		t.Fatalf("PIN not hidden: %q", m.secretLine())
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.secret != nil || len(m.Sim.Vault.Slots()) != 1 {
		t.Fatal("Esc did not cancel add prompt cleanly")
	}

	// Already unlocked: :unlock fido2 says so without prompting.
	cmdline(m, ":unlock fido2")
	if m.secret != nil || !strings.Contains(m.flash, "already unlocked") {
		t.Fatalf("unlock while unlocked: %q", m.flash)
	}

	// Locked: inline PIN is refused; PIN belongs in the hidden prompt.
	cmdline(m, ":lock")
	cmdline(m, ":unlock fido2 123456")
	if m.secret != nil || !strings.Contains(m.flash, "hidden prompt") {
		t.Fatalf("inline pin: secret=%v flash=%q", m.secret != nil, m.flash)
	}

	// :unlock fido2 opens a hidden PIN prompt; Esc cancels without touching hardware.
	cmdline(m, ":unlock fido2")
	if m.secret == nil || !m.secret.mask || !strings.Contains(m.secret.label, "FIDO2 PIN") {
		t.Fatalf("unlock prompt: %+v", m.secret)
	}
	runes(m, "999999")
	if strings.Contains(m.secretLine(), "999999") {
		t.Fatal("PIN visible in unlock prompt")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.secret != nil || m.Sim.Vault != nil || !strings.Contains(m.flash, "cancelled") {
		t.Fatalf("unlock cancel: secret=%v vault=%v flash=%q", m.secret != nil, m.Sim.Vault != nil, m.flash)
	}
}

func TestVaultFIDO2UnsupportedWrapped(t *testing.T) {
	// guards against error-wrapping regressions in errors.Is mapping
	wrapped := fmt.Errorf("underlying: %w", fido2.ErrUnsupported)
	if !errors.Is(wrapped, fido2.ErrUnsupported) || !strings.Contains(fido2ErrText(wrapped), "-tags fido2") {
		t.Fatalf("wrapped unsupported: %q", fido2ErrText(wrapped))
	}
}
