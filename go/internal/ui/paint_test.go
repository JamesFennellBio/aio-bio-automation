package ui

import (
	"os"
	"regexp"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

var sgrRe = regexp.MustCompile(`\x1b\[([0-9;]*)m`)

// unpainted returns the first character drawn with no background colour set,
// i.e. a hole in the parchment (an empty/zero style somewhere).
func unpainted(frame string) (line int, ch string, ok bool) {
	for li, l := range strings.Split(frame, "\n") {
		bg := false
		pos := 0
		for _, m := range sgrRe.FindAllStringSubmatchIndex(l, -1) {
			for _, r := range l[pos:m[0]] {
				if !bg {
					return li, string(r), true
				}
			}
			params := l[m[2]:m[3]]
			switch {
			case params == "" || params == "0":
				bg = false
			case strings.Contains(params, "48;2;"):
				bg = true
			}
			pos = m[1]
		}
		for _, r := range l[pos:] {
			if !bg {
				return li, string(r), true
			}
		}
	}
	return 0, "", false
}

func TestNoHolesInTheParchment(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	lipgloss.SetColorProfile(termenv.TrueColor)
	defer lipgloss.SetColorProfile(termenv.Ascii)
	for ti := range Builtin {
		for md := Boomer; md <= Vim; md++ {
			for tab := 0; tab < nTabs; tab++ {
				m := newTestModel(t, false)
				m.setTheme(ti)
				m.Update(tea.WindowSizeMsg{Width: 140, Height: 45})
				m.Mode, m.Tab = md, tab
				m.Update(tickMsg{})
				if li, ch, bad := unpainted(m.View()); bad {
					t.Fatalf("theme %s / %s / %s: unpainted %q on line %d",
						Builtin[ti].Name, md, tabNames[tab], ch, li)
				}
			}
		}
	}
}
