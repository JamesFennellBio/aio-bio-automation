package ui

import (
	"fmt"
	"os"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"

	"qslims/internal/ledger"
	"qslims/internal/mock"
)

// a model over a REAL ledger in a temp dir, sync off for speed
func newTestModel(t testing.TB, lite bool) *Model {
	dir := t.TempDir()
	k, err := mock.LoadOrCreateDevKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dir, k.Sci.Public(), k.Eon.Public())
	if err != nil {
		t.Fatal(err)
	}
	l.Sync = false
	t.Cleanup(func() { l.Close() })
	return New(lite, "", mock.New(l, k.Sci))
}

// every tab × every mode × a few sizes: every row must be EXACTLY the terminal width
// and there must be exactly h rows. otherwise the frame tears and it looks vibecoded.
func TestFrameIntegrity(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	for _, sz := range [][2]int{{90, 28}, {120, 40}, {200, 60}} {
		for md := Boomer; md <= Vim; md++ {
			for tab := 0; tab < nTabs; tab++ {
				for _, lite := range []bool{false, true} {
					m := newTestModel(t, lite)
					m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
					m.Mode, m.Tab = md, tab
					for i := 0; i < 30; i++ { // run some ticks so eon/haystack advance
						m.Update(tickMsg{})
					}
					m.eonStep, m.hsStep = 3, tab%5
					out := m.View()
					rows := strings.Split(out, "\n")
					name := fmt.Sprintf("%dx%d/%s/%s/lite=%v", sz[0], sz[1], md, tabNames[tab], lite)
					if len(rows) != sz[1] {
						t.Errorf("%s: %d rows, want %d", name, len(rows), sz[1])
					}
					for i, r := range rows {
						if w := ansi.StringWidth(r); w != sz[0] {
							t.Errorf("%s: row %d width %d want %d: %q", name, i, w, sz[0], ansi.Strip(r))
							break
						}
					}
				}
			}
		}
	}
}

// QSLIMS_DUMP=1 go test -run Dump ./internal/ui  → prints plain-text screens (used for MOCKUPS.txt)
func TestDump(t *testing.T) {
	if os.Getenv("QSLIMS_DUMP") == "" {
		t.Skip()
	}
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	if os.Getenv("QSLIMS_DUMP_ANSI") != "" {
		lipgloss.SetColorProfile(termenv.TrueColor)
	}
	w, h := 120, 40
	if os.Getenv("QSLIMS_DUMP_W") != "" {
		fmt.Sscan(os.Getenv("QSLIMS_DUMP_W"), &w)
		fmt.Sscan(os.Getenv("QSLIMS_DUMP_H"), &h)
	}
	for _, md := range []Mode{Normal, Boomer, Guided, Pro, Vim} {
		for tab := 0; tab < nTabs; tab++ {
			if md != Normal && tab != TDash {
				continue
			}
			m := newTestModel(t, false)
			m.Update(tea.WindowSizeMsg{Width: w, Height: h})
			m.Mode, m.Tab = md, tab
			for i := 0; i < 60; i++ {
				m.Update(tickMsg{})
			}
			if tab == TEon {
				m.eonStep, m.eonRune, m.eonChars = 3, 2, 999
			}
			if tab == THaystack {
				m.hsStep = 1
			}
			if dir := os.Getenv("QSLIMS_DUMP_ANSI"); dir != "" {
				// raw truecolor frames, one file per screen (for the PNG renderer)
				name := fmt.Sprintf("%s/%s-%s.ans", dir, strings.ReplaceAll(md.String(), " ", ""), tabNames[tab])
				os.WriteFile(name, []byte(m.View()), 0o644)
				continue
			}
			fmt.Printf("\n━━━ %s · %s ━━━\n%s\n", md, tabNames[tab], ansi.Strip(m.View()))
		}
	}
}

// regression: bubbletea batches fast-typed runes into one KeyMsg (":q").
func TestBatchedRunesQuit(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	m := newTestModel(t, false)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.Mode = Vim
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(":q")})
	if !m.cmdOn || m.cmdBuf != "q" {
		t.Fatalf("cmdline not opened from batched runes: on=%v buf=%q", m.cmdOn, m.cmdBuf)
	}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal(":q did not produce a quit command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatalf("expected tea.QuitMsg, got %T", cmd())
	}
}
