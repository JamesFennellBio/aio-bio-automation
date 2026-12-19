package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"

	"qslims/internal/eon"
	"qslims/internal/ledger"
	"qslims/internal/mock"
)

var testManifest = func() *eon.Manifest {
	m, runes, err := eon.Forge(5, "The Long Sand", 3, []string{"Dr. Kynes", "Dr. Yueh", "Dr. Fenring", "Dr. Hawat", "Dr. Idaho"}, nil, "altar-test", true, "os-csprng")
	if err != nil {
		panic(err)
	}
	eon.Wipe(runes)
	return m
}()

// a model over a REAL ledger, rulebook and file dir in a temp dir, sync off for speed
func newTestModel(t testing.TB, lite bool) *Model {
	return newTestModelAt(t, lite, t.TempDir(), nil)
}

func newTestModelAt(t testing.TB, lite bool, dir string, man *eon.Manifest) *Model {
	k, err := mock.LoadOrCreateDevKeys(filepath.Join(dir, "ledger"))
	if err != nil {
		t.Fatal(err)
	}
	pk := k.Eon.Public()
	if man != nil {
		pk, _ = man.PK()
	}
	l, err := ledger.Open(filepath.Join(dir, "ledger"), k.Sci.Public(), pk)
	if err != nil {
		t.Fatal(err)
	}
	l.Sync = false
	t.Cleanup(func() { l.Close() })
	return New(lite, "", mock.New(mock.Config{L: l, Reader: k.Sci, Signer: k.Signer, SignerPQ: k.SignerPQ,
		Dir: dir, Manifest: man, ManPath: filepath.Join(dir, "eon", "eon-x.public.json")}))
}

// every tab × every mode × a few sizes: every row must be EXACTLY the terminal width
// and there must be exactly h rows. otherwise the frame tears and it looks vibecoded.
func TestFrameIntegrity(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	for _, sz := range [][2]int{{90, 28}, {120, 40}, {200, 60}} {
		for md := Boomer; md <= Vim; md++ {
			for tab := 0; tab < nTabs; tab++ {
				for _, lite := range []bool{false, true} {
					var man *eon.Manifest
					if tab == TEon && lite { // the eon view, both with and without a ceremony held
						man = testManifest
					}
					m := newTestModelAt(t, lite, t.TempDir(), man)
					m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
					m.Mode, m.Tab = md, tab
					for i := 0; i < 30; i++ { // run some ticks so eon/haystack advance
						m.Update(tickMsg{})
					}
					m.hsStep = tab % 5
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
			var man *eon.Manifest
			if tab == TEon && os.Getenv("QSLIMS_DUMP_NOEON") == "" {
				man = testManifest
			}
			m := newTestModelAt(t, false, t.TempDir(), man)
			m.Update(tea.WindowSizeMsg{Width: w, Height: h})
			m.Mode, m.Tab = md, tab
			for i := 0; i < 60; i++ {
				m.Update(tickMsg{})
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
