package ui

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"qslims/internal/ring"
)

func TestRingWiring(t *testing.T) {
	dir := t.TempDir()
	m := newTestModelAt(t, false, dir, nil)
	rg, err := ring.Open(filepath.Join(dir, "ring"), ring.Options{Capacity: 256 << 10, SegmentSize: 64 << 10, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer rg.Close()
	if _, err := ring.MirrorLedger(rg, m.Sim.L, 0); err != nil {
		t.Fatal("mirror:", err)
	}
	m.Sim.Ring = rg
	n0 := m.Sim.L.Len()
	// a new ledger entry is mirrored automatically (blind cipher only)
	m.Sim.AddLeaf("⌨", "ring wire test leaf")
	if m.Sim.L.Len() != n0+1 {
		t.Fatal("ledger did not grow")
	}
	st := rg.Stats()
	if st.Records != m.Sim.L.Len() {
		t.Fatalf("ring records %d, ledger entries %d", st.Records, m.Sim.L.Len())
	}
	env, err := m.Sim.L.Cipher(n0)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := rg.Read(st.Newest)
	if err != nil || !bytes.Equal(rec, env) {
		t.Fatal("ring record is not the sealed cipher envelope:", err)
	}
	if bytes.Contains(rec, []byte("ring wire test leaf")) {
		t.Fatal("plaintext leaked into ring")
	}
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 45})
	m.Tab = TLink
	out := ansi.Strip(m.View())
	if !strings.Contains(out, "blind PK_EON ring") || !strings.Contains(out, "sealed records") {
		t.Fatalf("LINK view missing ring status:\n%s", out)
	}
	for i, row := range strings.Split(m.View(), "\n") {
		if w := ansi.StringWidth(row); w != 140 {
			t.Fatalf("row %d width %d", i, w)
		}
	}
}
