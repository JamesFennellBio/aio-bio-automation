package ui

import (
	"os"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func runes(m *Model, s string) {
	for _, r := range s {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
}

// hjkl, gg, G and :commands behave identically in all five modes
func TestVimKeysEverywhere(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	for md := Boomer; md <= Vim; md++ {
		m := newTestModel(t, false)
		m.Update(tea.WindowSizeMsg{Width: 140, Height: 45})
		m.Mode, m.Tab = md, TDash
		runes(m, "l")
		if m.Tab != TReactors {
			t.Fatalf("%s: l should go to next view, tab=%d", md, m.Tab)
		}
		runes(m, "h")
		if m.Tab != TDash {
			t.Fatalf("%s: h should go back, tab=%d", md, m.Tab)
		}
		runes(m, "jj")
		if m.cursor != 2 || m.sel != 2 {
			t.Fatalf("%s: jj should select reactor 3, cursor=%d", md, m.cursor)
		}
		runes(m, "k")
		if m.cursor != 1 {
			t.Fatalf("%s: k should move up", md)
		}
		runes(m, "G")
		if m.cursor != len(m.Sim.Reactors)-1 {
			t.Fatalf("%s: G should go to last", md)
		}
		runes(m, "gg")
		if m.cursor != 0 {
			t.Fatalf("%s: gg should go to first", md)
		}
		runes(m, ":ledger")
		m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		if m.Tab != TLedger {
			t.Fatalf("%s: :ledger should open LEDGER, tab=%d", md, m.Tab)
		}
		runes(m, ":theme matrix")
		m.Update(tea.KeyMsg{Type: tea.KeyEnter})
		if m.S.T.Name != "matrix" {
			t.Fatalf("%s: :theme matrix", md)
		}
		runes(m, ":q")
		if _, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter}); cmd == nil {
			t.Fatalf("%s: :q should quit", md)
		}
	}
}
