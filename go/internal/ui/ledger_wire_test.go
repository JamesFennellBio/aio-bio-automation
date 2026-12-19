package ui

import (
	"os"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/crypto/qhash"
	"qslims/internal/ledger"
	"qslims/internal/mock"
)

func openAt(t *testing.T, dir string) (*Model, *ledger.Ledger) {
	k, err := mock.LoadOrCreateDevKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dir, k.Sci.Public(), k.Eon.Public())
	if err != nil {
		t.Fatal(err)
	}
	l.Sync = false
	m := New(false, "", mock.New(l, k.Sci))
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	return m, l
}

func key(m *Model, k string) {
	switch k {
	case "f5":
		m.Update(tea.KeyMsg{Type: tea.KeyF5})
	case "f4":
		m.Update(tea.KeyMsg{Type: tea.KeyF4})
	case "enter":
		m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	}
}

// keypresses → real sealed entries → provable → survive a restart
func TestRealLedgerWiring(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	dir := t.TempDir()
	m, l := openAt(t, dir)
	start := l.Len() // 1: "session open"
	key(m, "f4")     // view → FILES   (ui.local entry)
	key(m, "enter")  // open run_014.csv (file.op entry)
	if got := l.Len() - start; got != 2 {
		t.Fatalf("2 actions should make 2 entries, got %d", got)
	}
	if l.Leaves() != 2*l.Len() {
		t.Fatal("every entry must be exactly 2 leaves")
	}
	if !strings.Contains(m.flash, "sealed as seq") {
		t.Fatalf("file open flash: %q", m.flash)
	}
	// FILES view shows the REAL hashes of that entry
	op := m.fileOps["run_014.csv"]
	oh, ch, _ := l.Hashes(op.Seq)
	if op.OpenHash != oh || op.CipherHash != ch || oh == (qhash.Sum{}) {
		t.Fatal("file view hashes are not the ledger's hashes")
	}
	if !strings.Contains(m.View(), oh.Hex()[:40]) {
		t.Fatal("FILES view does not display the real open hash")
	}
	// status bar shows the real root
	if !strings.Contains(m.View(), l.Root().Hex()[:4]+"…") {
		t.Fatal("status bar root is not the ledger root")
	}
	// LEDGER: enter = real inclusion proof of the selected leaf
	key(m, "f5")
	key(m, "enter")
	if !strings.Contains(m.flash, "PROVEN") {
		t.Fatalf("proof flash: %q", m.flash)
	}
	root, n := l.Root(), l.Len()
	l.Close()

	// "hot reload": reopen the same dir. history decrypts back into the event list.
	m2, l2 := openAt(t, dir)
	defer l2.Close()
	if l2.Len() != n+1 { // +1 = the new "session open"
		t.Fatalf("reopen: %d entries, want %d", l2.Len(), n+1)
	}
	found := false
	for _, e := range m2.Sim.Events {
		if strings.Contains(e.Text, "file.open run_014.csv") && e.Icon == "✎" && e.OpenHash == oh {
			found = true
		}
	}
	if !found {
		t.Fatal("file.open entry did not decrypt back after restart")
	}
	if ok, err := l2.VerifyEntry(op.Seq); !ok || err != nil {
		t.Fatalf("old entry no longer provable after restart: %v", err)
	}
	if l2.Root() == root {
		t.Fatal("root should have moved: a new session entry was appended")
	}
}
