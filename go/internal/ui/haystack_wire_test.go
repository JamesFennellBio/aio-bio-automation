package ui

import (
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"qslims/internal/crypto/qhash"
	"qslims/internal/haystack"
)

func TestHaystackWizardWiring(t *testing.T) {
	dir := t.TempDir()
	m := newTestModelAt(t, false, dir, nil)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 45})
	m.Tab = THaystack
	drive := filepath.Join(dir, "hay-drive")
	m.hsDir = drive
	small := haystack.Config{Needles: 64, Rounds: 3, ArgonMemKiB: 64, ArgonTime: 1, ArgonThreads: 1, KeyLen: 32}
	m.hsCfgOverride = &small
	m.hsOracle = true
	m.hsPin = true
	m.hsPIN = "123"
	m.hsStep = 2

	cmd := m.hsAction("enter")
	if cmd == nil {
		t.Fatal("entering step 3 did not start real haystack creation")
	}
	msg := cmd() // blocks until the background create completes
	if _, ok := msg.(hsDoneMsg); !ok {
		t.Fatalf("completion message type %T", msg)
	}
	m.Update(msg)
	if m.hsStep != 4 || m.hsCreated.Needle == "" || m.hsErr != "" {
		t.Fatalf("after create: step=%d needle=%q err=%q", m.hsStep, m.hsCreated.Needle, m.hsErr)
	}
	out := ansi.Strip(m.View())
	if !strings.Contains(out, m.hsCreated.Needle) || !strings.Contains(out, "Haystack sealed") {
		t.Fatalf("sealed view missing real needle/status:\n%s", out)
	}
	if strings.Contains(out, "tundra-pelican") {
		t.Fatal("old fake needle still shown")
	}
	for i, row := range strings.Split(m.View(), "\n") {
		if w := ansi.StringWidth(row); w != 140 {
			t.Fatalf("row %d width %d", i, w)
		}
	}
	// the real drive recovers with the shown needle + PIN to the sealed secret
	secret, err := haystack.Recover(drive, m.hsCreated.Needle, "123")
	if err != nil {
		t.Fatal("recover real drive:", err)
	}
	if got := qhash.Secure(secret).Hex(); got != m.hsSecretFP {
		t.Fatalf("recovered secret hash %s, want %s", got, m.hsSecretFP)
	}
	// ledger got the seal event (without leaking the needle or secret)
	found := false
	for _, e := range m.Sim.Events {
		if strings.Contains(e.Text, "haystack drive sealed") {
			found = true
			if strings.Contains(e.Text, m.hsCreated.Needle) {
				t.Fatal("ledger event leaked the needle filename")
			}
		}
	}
	if !found {
		t.Fatal("haystack seal not logged to ledger")
	}
	// wrong PIN fails
	if _, err := haystack.Recover(drive, m.hsCreated.Needle, "999"); err == nil {
		t.Fatal("wrong PIN recovered")
	}
}

func TestHaystackCancel(t *testing.T) {
	dir := t.TempDir()
	m := newTestModelAt(t, false, dir, nil)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m.Tab = THaystack
	m.hsDir = filepath.Join(dir, "cancelled-drive")
	small := haystack.Config{Needles: 10000, Rounds: 100, ArgonMemKiB: 64, ArgonTime: 1, ArgonThreads: 1, KeyLen: 32}
	m.hsCfgOverride = &small
	m.hsStep = 2
	cmd := m.hsAction("enter")
	if cmd == nil {
		t.Fatal("no start command")
	}
	// cancel immediately and go back
	m.hsAction("back")
	if m.hsStep != 2 || m.hsJob != nil {
		t.Fatal("cancel did not return to step 2 / clear job")
	}
	_ = cmd // in-flight goroutine observes ctx cancellation
}
