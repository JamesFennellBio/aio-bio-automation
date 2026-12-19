package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/crypto/qhash"
	"qslims/internal/ledger"
	"qslims/internal/mock"
)

func openAt(t *testing.T, dir string) (*Model, *ledger.Ledger, *mock.DevKeys) {
	m := newTestModelAt(t, false, dir, nil)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	k, _ := mock.LoadOrCreateDevKeys(filepath.Join(dir, "ledger"))
	return m, m.Sim.L, k
}

func key(m *Model, k string) {
	switch k {
	case "f5":
		m.Update(tea.KeyMsg{Type: tea.KeyF5})
	case "f4":
		m.Update(tea.KeyMsg{Type: tea.KeyF4})
	case "enter":
		m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	default:
		runes(m, k)
	}
}

// keypresses → real files → real sealed entries (with content) → provable → survive a restart
func TestRealLedgerWiring(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	os.Setenv("EDITOR", "true") // the edit itself is simulated below
	dir := t.TempDir()
	m, l, k := openAt(t, dir)
	if len(m.Sim.Docs) != 4 {
		t.Fatalf("fresh data dir should be seeded with 4 documents, got %d", len(m.Sim.Docs))
	}
	start := l.Len()
	key(m, "f4")
	key(m, ":new lab-notes.md")
	key(m, "enter")
	if _, err := m.Sim.Files.Read("lab-notes.md"); err != nil {
		t.Fatal(":new did not create the document:", err)
	}
	op, ok := m.Sim.LastOp["lab-notes.md"]
	if !ok || !strings.Contains(op.Text, "file.create lab-notes.md") {
		t.Fatalf("no file.create entry: %+v", op)
	}
	if l.Leaves() != 2*l.Len() || l.Len()-start != 3 { // view + :cmd + file.create
		t.Fatalf("entries %d leaves %d", l.Len()-start, l.Leaves())
	}
	// the editor ran on the decrypted RAM copy and the scientist wrote something
	before, _ := m.Sim.Files.Stat("lab-notes.md")
	p, checkin, err := m.Sim.Files.Checkout("lab-notes.md")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, []byte("# lab notes\nBR-01 looked hungry at 02:00\n"), 0o600)
	m.Update(editedMsg{name: "lab-notes.md", editor: "true", before: before, checkin: checkin})
	op = m.Sim.LastOp["lab-notes.md"]
	if !strings.Contains(op.Text, "file.edit lab-notes.md") {
		t.Fatalf("edit not logged: %q", op.Text)
	}
	// the content itself is sealed in the ledger, readable with the scientist key
	e, err := l.Decrypt(op.Seq, k.Sci)
	if err != nil || !strings.Contains(string(e.Body), "BR-01 looked hungry") {
		t.Fatalf("content not in the ledger entry: %v %q", err, e.Body)
	}
	oh, ch, _ := l.Hashes(op.Seq)
	if op.OpenHash != oh || op.CipherHash != ch || oh == (qhash.Sum{}) {
		t.Fatal("file view hashes are not the ledger's hashes")
	}
	if !strings.Contains(m.View(), op.CipherHash.Hex()[:40]) {
		t.Fatal("FILES view does not display the real cipher hash of the last op")
	}
	// nothing the scientist wrote is on disk in the clear, anywhere in the data dir
	filepath.Walk(dir, func(p string, fi os.FileInfo, _ error) error {
		if fi != nil && fi.Mode().IsRegular() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), "looked hungry") || strings.Contains(string(b), "Fed-batch") {
				t.Errorf("plaintext on disk: %s", p)
			}
		}
		return nil
	})
	// delete: confirm dialog, then gone from disk, last content still in the ledger
	for i, d := range m.Sim.Docs {
		if d.Name == "lab-notes.md" {
			m.cursor = i
		}
	}
	key(m, "D")
	if !strings.Contains(m.View(), "Delete lab-notes.md?") {
		t.Fatal("no confirm dialog for delete")
	}
	key(m, "y")
	if _, err := m.Sim.Files.Read("lab-notes.md"); err == nil {
		t.Fatal("document not deleted")
	}
	// somebody tampers with an encrypted document: caught on the next scan, logged once
	objs, _ := filepath.Glob(filepath.Join(dir, "vault", "objects", "*.qe"))
	b, _ := os.ReadFile(objs[0])
	b[len(b)-3] ^= 1
	os.WriteFile(objs[0], b, 0o600)
	for i := 0; i < 16; i++ {
		m.Update(tickMsg{})
	}
	faults := 0
	for _, e := range m.Sim.Events {
		if e.Icon == "✖" && strings.Contains(e.Text, "failed authentication") {
			faults++
		}
	}
	if faults != 1 {
		t.Fatalf("tampered object: %d fault entries, want exactly 1", faults)
	}
	if !strings.Contains(m.View(), "✖ ") {
		t.Fatal("tampered object not shown in the FILES view")
	}
	// LEDGER: enter = real inclusion proof of the selected leaf
	key(m, "f5")
	key(m, "enter")
	if !strings.Contains(m.flash, "PROVEN") {
		t.Fatalf("proof flash: %q", m.flash)
	}
	editSeq, root, n := op.Seq, l.Root(), l.Len()
	l.Close()

	// "hot reload": reopen the same dir. history decrypts back into the event list.
	m2, l2, _ := openAt(t, dir)
	defer l2.Close()
	if l2.Len() <= n {
		t.Fatalf("reopen: %d entries, want > %d", l2.Len(), n)
	}
	found := false
	for _, e := range m2.Sim.Events {
		if strings.HasPrefix(e.Text, "file.edit lab-notes.md") && e.Icon == "✎" {
			found = true
			if strings.Contains(e.Text, "hungry") {
				t.Fatal("file content leaked into the event list text")
			}
		}
	}
	if !found {
		t.Fatal("file.edit entry did not decrypt back after restart")
	}
	if ok, err := l2.VerifyEntry(editSeq); !ok || err != nil {
		t.Fatalf("old entry no longer provable after restart: %v", err)
	}
	if l2.Root() == root {
		t.Fatal("root should have moved")
	}
	if len(m2.Sim.Docs) != 3 { // seeded 4, +1 created, -1 deleted, 1 tampered (reported, not listed)
		t.Fatalf("restart re-seeded or lost files: %d", len(m2.Sim.Docs))
	}
}
