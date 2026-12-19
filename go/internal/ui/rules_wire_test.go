package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/mock"
	"qslims/internal/rules"
)

// the rules on screen are the rules the VM runs, and editing them is real
func TestRulesWiring(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	dir := t.TempDir()
	m := newTestModelAt(t, false, dir, nil)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 45})
	br1, br3 := m.Sim.Reactors[0], m.Sim.Reactors[2]
	do := br1.M("DO")
	do.Data[len(do.Data)-1] = 35 // starved, whatever the sim's wave was doing
	m.Update(tickMsg{})          // first live tick = first control period
	// BR-01 is starved of O₂: the deployed R7 must have fired and opened the valve
	if br1.Actuator(rules.Valve) <= 30 {
		t.Fatalf("R7 did not act on BR-01: valve %.1f", br1.Actuator(rules.Valve))
	}
	logged := false
	for _, e := range m.Sim.Events {
		logged = logged || (strings.HasPrefix(e.Text, "R7 BR-01 DO") && strings.Contains(e.Text, "(DO < 45) → valve.o2 30→35"))
	}
	if !logged {
		t.Fatal("R7 fire not logged with its condition and actuator change")
	}
		// BR-03 lost its heartbeat 41 s ago: R9 must have put it in SAFE_STATE
	if !br3.Safe {
		t.Fatal("R9 did not trip BR-03 into safe state")
	}
	// write a new rule through the command line
	m.Tab = TRules
	runes(m, ":rule R12 IF pH > 7.5 THEN pump.base = 0")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !m.Sim.Dirty() {
		t.Fatal("new rule should make the draft differ from the nodes")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "rules.txt"))
	if !strings.Contains(string(b), "R12: IF pH > 7.5 THEN pump.base = 0") {
		t.Fatalf("rules.txt not saved:\n%s", b)
	}
	if !strings.Contains(m.View(), "0x0c => if ph>750 {base=0}") {
		t.Fatal("compiled switch for R12 not shown")
	}
	// a typo is refused and handed back to fix
	runes(m, ":rule R13 IF pH >> 7 THEN pump.base = 0")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(m.flash, "unknown comparison") || !m.cmdOn {
		t.Fatalf("bad rule: flash %q cmdOn %v", m.flash, m.cmdOn)
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	// push: signed, deployed, logged with the table bytes
	old := m.Sim.Pushed.Hash
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.Sim.Dirty() || m.Sim.Pushed.Hash == old || m.Sim.Pushed.Sig != "Ed25519" {
		t.Fatalf("push: dirty=%v sig=%s", m.Sim.Dirty(), m.Sim.Pushed.Sig)
	}
	k := m.Sim // decrypt the push entry and check the table + signature are in it
	ks, _ := devKeys(dir)
	e, err := k.L.Decrypt(m.Sim.Pushed.Seq, ks.Sci)
	if err != nil || !strings.Contains(string(e.Body), "table=5152554c") || !strings.Contains(string(e.Body), "sig=") {
		t.Fatalf("push entry: %v %q", err, e.Body)
	}
	// PQ setting: the next push is hybrid-signed
	m.pqSig = true
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.Sim.Pushed.Sig != "Ed25519+ML-DSA-65" {
		t.Fatalf("pq push: %s", m.Sim.Pushed.Sig)
	}
	// retire R12 via D + confirm
	for i, r := range m.Sim.Rules {
		if r.ID == "R12" {
			m.cursor = i
		}
	}
	runes(m, "D")
	runes(m, "y")
	for _, r := range m.Sim.Rules {
		if r.ID == "R12" {
			t.Fatal("R12 not retired")
		}
	}
	// clear BR-03's safe state from the reactors view
	m.Tab, m.sel, m.cursor = TReactors, 2, 2
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	runes(m, "y")
	if br3.Safe {
		t.Fatal("safe state not cleared")
	}
}

func devKeys(dir string) (*mock.DevKeys, error) {
	return mock.LoadOrCreateDevKeys(filepath.Join(dir, "ledger"))
}
