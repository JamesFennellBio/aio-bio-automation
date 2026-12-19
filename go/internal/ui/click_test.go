package ui

import (
	"os"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

func click(m *Model, x, y int) {
	m.Update(tea.MouseMsg{X: x, Y: y, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft})
}

// every clickable tab and every mode stage, in every non-vim mode, at two widths:
// the click must do what the thing under the cursor says.
func TestClickZonesHitWhatIsDrawn(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	for _, w := range []int{100, 160} {
		for _, start := range []Mode{Boomer, Guided, Normal, Pro} {
			m := newTestModel(t, false)
			m.Update(tea.WindowSizeMsg{Width: w, Height: 40})
			// tabs
			for tab := 0; tab < nTabs; tab++ {
				m.Mode = start
				for _, z := range m.zones() {
					if z.act != "tab:"+string(rune('1'+tab)) {
						continue
					}
					if start == Boomer && z.y%3 != 2 {
						continue // big buttons: check the middle (label) row
					}
					m.Tab = (tab + 1) % nTabs
					click(m, z.x0+m.edgeW, z.y)
					if m.Tab != tab {
						t.Fatalf("w=%d %s: clicking tab %d zone landed on tab %d", w, start, tab, m.Tab)
					}
					// and the label drawn under that zone really is this tab
					row := ansi.Strip(strings.Split(m.View(), "\n")[z.y])
					under := string([]rune(row)[z.x0+m.edgeW : z.x1+m.edgeW])
					if !strings.Contains(strings.ToLower(under), strings.ToLower(tabNames[tab][:3])) &&
						!strings.Contains(strings.ToLower(under), strings.ToLower(tabNice[tab][:3])) &&
						!strings.Contains(strings.ToLower(under), strings.ToLower(tabBoomer[tab][:3])) &&
						!strings.Contains(under, "F") && !strings.Contains(under, tabHotkey[tab]) {
						t.Fatalf("w=%d %s: zone for tab %d is drawn over %q", w, start, tab, under)
					}
					break
				}
			}
			// the 5-stage switch
			for md := Boomer; md <= Vim; md++ {
				m.Mode = start
				var hit bool
				for _, z := range m.zones() {
					if z.act == "mode:"+string(rune('0'+md)) {
						row := ansi.Strip(strings.Split(m.View(), "\n")[z.y])
						under := string([]rune(row)[z.x0+m.edgeW : z.x1+m.edgeW])
						if !strings.Contains(under, stageNum[md]) {
							t.Fatalf("w=%d %s: mode %d zone drawn over %q", w, start, md, under)
						}
						click(m, z.x0+m.edgeW+1, z.y)
						hit = true
						break
					}
				}
				if !hit || m.Mode != md {
					t.Fatalf("w=%d from %s: clicking stage %d gave mode %s (zone found: %v)", w, start, md, m.Mode, hit)
				}
			}
		}
	}
}
