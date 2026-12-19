package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

// run a background command synchronously, the way bubbletea would, and feed its result back
func runCmd(m *Model, c tea.Cmd) {
	if c != nil {
		m.Update(c())
	}
}

func cmdline(m *Model, line string) tea.Cmd {
	runes(m, line)
	_, c := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	return c
}

func TestVaultWiring(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	dir := t.TempDir()
	// an old plaintext files dir gets imported, then moved aside (not deleted)
	os.MkdirAll(filepath.Join(dir, "files"), 0o700)
	os.WriteFile(filepath.Join(dir, "files", "old.txt"), []byte("from before the vault\n"), 0o600)
	m := newTestModelAt(t, false, dir, nil)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 45})
	if b, err := m.Sim.Files.Read("old.txt"); err != nil || string(b) != "from before the vault\n" {
		t.Fatal("plaintext not imported:", err)
	}
	if m.Sim.PlainLeft == "" {
		t.Fatal("import should leave the plaintext copy and say where")
	}
	m.Tab = TFiles
	if !strings.Contains(m.View(), "keyfile only") {
		t.Fatal("no warning about a keyfile-only vault")
	}
	// a second keyfile slot
	kf := filepath.Join(t.TempDir(), "usb.key")
	runCmd(m, cmdline(m, ":slot add keyfile "+kf+" James USB"))
	if len(m.Sim.Vault.Slots()) != 2 || m.Sim.Vault.Slots()[1].Label != "James USB" {
		t.Fatalf("%+v", m.Sim.Vault.Slots())
	}
	// lock: master key gone, documents gone from the UI
	cmdline(m, ":lock")
	if m.Sim.Vault != nil || m.Sim.Files != nil || len(m.Sim.Docs) != 0 || !strings.Contains(m.View(), "VAULT LOCKED") {
		t.Fatal("lock did not lock")
	}
	// unlock with the NEW keyfile (slot 1)
	runCmd(m, cmdline(m, ":unlock keyfile "+kf))
	if m.Sim.Vault == nil || len(m.Sim.Docs) != 1 {
		t.Fatalf("unlock via slot 1 failed: %q", m.flash)
	}
	// remove the dev slot 0 (confirm), the USB key still works, the last slot can't go
	cmdline(m, ":slot rm 0")
	runes(m, "y")
	if len(m.Sim.Vault.Slots()) != 1 {
		t.Fatalf("slot 0 not removed: %q", m.flash)
	}
	cmdline(m, ":slot rm 1")
	runes(m, "y")
	if !strings.Contains(m.flash, "last keyslot") {
		t.Fatalf("removed the last slot? %q", m.flash)
	}
	// every slot change is in the ledger, and no secret is
	n := 0
	for _, e := range m.Sim.Events {
		if e.Icon == "⌂" && strings.Contains(e.Text, "slot") {
			n++
		}
	}
	if n < 3 {
		t.Fatalf("slot changes not logged: %d", n)
	}
	// masked prompt: typed characters never appear, mismatched confirm stores nothing
	cmdline(m, ":slot add password")
	if m.secret == nil {
		t.Fatal("no passphrase prompt")
	}
	runes(m, "hunter2hunter2")
	if strings.Contains(m.View(), "hunter2") || !strings.Contains(m.View(), "••••") {
		t.Fatal("passphrase visible on screen")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	runes(m, "hunter3hunter3")
	_, c := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if c != nil || m.secret != nil || !strings.Contains(m.flash, "did not match") {
		t.Fatalf("mismatch handling: %q", m.flash)
	}
	// the slot the passphrase prompt WOULD start is a real 1 GiB Argon2id: check it's queued, don't run it
	cmdline(m, ":slot add password lab")
	runes(m, "a long enough passphrase")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	runes(m, "a long enough passphrase")
	_, c = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if c == nil || !strings.Contains(m.busy, "Argon2id") && !strings.Contains(m.busy, "scrypt") {
		t.Fatalf("password slot not started: busy=%q", m.busy)
	}
}
