package ui

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/ledger"
	"qslims/internal/ring"
)

func attachRing(t *testing.T, m *Model) *ring.Ring {
	t.Helper()
	rg, err := ring.Open(filepath.Join(t.TempDir(), "ring"), ring.Options{Capacity: 1 << 20, SegmentSize: 64 << 10, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rg.Close() })
	if _, err := ring.MirrorLedger(rg, m.Sim.L, 0); err != nil {
		t.Fatal(err)
	}
	m.Sim.Ring = rg
	return rg
}

func TestUIBatchCoalesce(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	dir := t.TempDir()
	m := newTestModelAt(t, false, dir, nil)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	rg := attachRing(t, m)
	l := m.Sim.L
	k, err := devKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	checkRing := func(tag string) {
		t.Helper()
		if st := rg.Stats(); st.Records != l.Len() {
			t.Fatalf("%s: ring records %d, ledger entries %d", tag, st.Records, l.Len())
		}
	}

	// three view changes in one batched KeyMsg -> ONE ui.local entry, all actions present
	start, ev0 := l.Len(), len(m.Sim.Events)
	st0 := rg.Stats()
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("lll")})
	if got := l.Len() - start; got != 1 {
		t.Fatalf("burst: %d entries, want 1", got)
	}
	if got := len(m.Sim.Events) - ev0; got != 1 {
		t.Fatalf("burst: %d events, want 1", got)
	}
	if got := rg.Stats().Records - st0.Records; got != 1 {
		t.Fatalf("burst: %d ring records, want 1", got)
	}
	e, err := l.Decrypt(start, k.Sci)
	if err != nil {
		t.Fatal(err)
	}
	if e.Kind != "ui.local" {
		t.Fatalf("entry kind %q", e.Kind)
	}
	for _, want := range []string{"local: view → REACTORS", "local: view → RULES", "local: view → FILES"} {
		if !strings.Contains(string(e.Body), want) {
			t.Fatalf("coalesced body missing %q:\n%s", want, e.Body)
		}
	}
	ev := m.Sim.Events[len(m.Sim.Events)-1]
	if ev.Icon != "⌨" || ev.Seq != start || ev.Text != "local: view → REACTORS" {
		t.Fatalf("coalesced event: %+v", ev)
	}
	oh, ch, err := l.Hashes(start)
	if err != nil || ev.OpenHash != oh || ev.CipherHash != ch {
		t.Fatal("event hashes do not match the ledger receipt")
	}
	env, err := l.Cipher(start)
	if err != nil {
		t.Fatal(err)
	}
	if rec, err := rg.Read(rg.Stats().Newest); err != nil || !bytes.Equal(rec, env) {
		t.Fatal("ring mirror does not hold the coalesced envelope:", err)
	}
	checkRing("burst")

	// cmd + mode change in one Enter -> one entry with both lines
	start = l.Len()
	cmdline(m, ":mode pro")
	if got := l.Len() - start; got != 1 {
		t.Fatalf("cmd+mode: %d entries, want 1", got)
	}
	e, err = l.Decrypt(start, k.Sci)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"local: cmd :mode pro", "local: mode → Pro"} {
		if !strings.Contains(string(e.Body), want) {
			t.Fatalf("cmd+mode body missing %q:\n%s", want, e.Body)
		}
	}
	checkRing("cmd+mode")

	// flush on tick
	start = l.Len()
	m.leaf("pending tick")
	m.Update(tickMsg{})
	if len(m.local) != 0 {
		t.Fatal("tick did not flush local buffer")
	}
	e, err = l.Decrypt(start, k.Sci)
	if err != nil || !strings.Contains(string(e.Body), "local: pending tick") {
		t.Fatalf("tick flush: %v %q", err, e.Body)
	}
	checkRing("tick")

	// flush on blur
	start = l.Len()
	m.leaf("pending blur")
	m.Update(tea.BlurMsg{})
	if len(m.local) != 0 || l.Len() != start+1 {
		t.Fatalf("blur flush: local=%d entries=%d", len(m.local), l.Len()-start)
	}
	e, err = l.Decrypt(start, k.Sci)
	if err != nil || !strings.Contains(string(e.Body), "local: pending blur") {
		t.Fatalf("blur flush: %v %q", err, e.Body)
	}
	checkRing("blur")

	// flush on quit (q -> session closed)
	start = l.Len()
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if cmd == nil || len(m.local) != 0 || l.Len() != start+1 {
		t.Fatalf("quit flush: cmd=%v local=%d entries=%d", cmd != nil, len(m.local), l.Len()-start)
	}
	e, err = l.Decrypt(start, k.Sci)
	if err != nil || !strings.Contains(string(e.Body), "local: session closed") {
		t.Fatalf("quit flush: %v %q", err, e.Body)
	}
	checkRing("quit")
}

func TestSimAddEntries(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	dir := t.TempDir()
	m := newTestModelAt(t, false, dir, nil)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	rg := attachRing(t, m)
	l := m.Sim.L
	start, ev0 := l.Len(), len(m.Sim.Events)
	st0 := rg.Stats()

	if rs := m.Sim.AddEntries(nil); rs != nil || l.Len() != start {
		t.Fatal("empty batch should be a no-op")
	}
	in := []ledger.Entry{
		{Kind: "ui.local", Body: []byte("local: one\nlocal: two")},
		{Kind: "fault", Body: []byte("boom\nmore")},
	}
	rs := m.Sim.AddEntries(in)
	if len(rs) != 2 || rs[0].Seq != start || rs[1].Seq != start+1 {
		t.Fatalf("receipts: %+v", rs)
	}
	if l.Len() != start+2 || len(m.Sim.Events) != ev0+2 {
		t.Fatalf("batch: entries=%d events=%d", l.Len()-start, len(m.Sim.Events)-ev0)
	}
	if in[0].Origin != "" || in[0].Actor != "" {
		t.Fatal("AddEntries mutated caller entries")
	}
	e0, e1 := m.Sim.Events[ev0], m.Sim.Events[ev0+1]
	if e0.Seq != start || e0.Icon != "⌨" || e0.Text != "local: one" || e0.Leaf != rs[0].Leaves {
		t.Fatalf("event 0: %+v", e0)
	}
	if e1.Seq != start+1 || e1.Icon != "✖" || e1.Text != "boom" || e1.Leaf != rs[1].Leaves {
		t.Fatalf("event 1: %+v", e1)
	}
	if st := rg.Stats(); st.Records-st0.Records != 2 || st.Records != l.Len() {
		t.Fatalf("ring records %d (delta %d), ledger %d", st.Records, st.Records-st0.Records, l.Len())
	}
	for i := 0; i < 2; i++ {
		env, err := l.Cipher(start + uint64(i))
		if err != nil {
			t.Fatal(err)
		}
		rec, err := rg.Read(rg.Stats().Newest - 1 + uint64(i))
		if err != nil || !bytes.Equal(rec, env) {
			t.Fatalf("ring record %d does not mirror seq %d: %v", i, start+uint64(i), err)
		}
	}

	// a non-local append flushes pending local notes first, preserving order
	start = l.Len()
	m.leaf("before nonlocal")
	m.Sim.AddLeaf("✖", "nonlocal")
	if l.Len() != start+2 {
		t.Fatalf("order flush: %d entries, want 2", l.Len()-start)
	}
	k, err := devKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	e, err := l.Decrypt(start, k.Sci)
	if err != nil || !strings.Contains(string(e.Body), "local: before nonlocal") {
		t.Fatalf("pending local not flushed first: %v %q", err, e.Body)
	}
	e, err = l.Decrypt(start+1, k.Sci)
	if err != nil || !strings.Contains(string(e.Body), "nonlocal") || e.Kind != "fault" {
		t.Fatalf("nonlocal entry: %v %q %q", err, e.Kind, e.Body)
	}
	if st := rg.Stats(); st.Records != l.Len() {
		t.Fatalf("ring records %d, ledger %d", st.Records, l.Len())
	}
}
