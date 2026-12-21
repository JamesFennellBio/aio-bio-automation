package ui

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"qslims/internal/crypto/qhash"
	"qslims/internal/haystack"
	"qslims/internal/vault"
)

func checkRcFrame(t *testing.T, m *Model, w, h int, tag string) {
	t.Helper()
	rows := strings.Split(m.View(), "\n")
	if len(rows) != h {
		t.Fatalf("%s: %d rows, want %d", tag, len(rows), h)
	}
	for i, r := range rows {
		if got := ansi.StringWidth(r); got != w {
			t.Fatalf("%s: row %d width %d want %d: %q", tag, i, got, w, ansi.Strip(r))
		}
	}
}

func TestHaystackRecoverTUI(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	dir := t.TempDir()
	m := newTestModelAt(t, false, dir, nil)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 45})
	small := haystack.Config{Needles: 64, Rounds: 3, ArgonMemKiB: 64, ArgonTime: 1, ArgonThreads: 1, KeyLen: 32}
	secret := []byte("0123456789abcdef0123456789abcdef")
	created, err := haystack.Create(filepath.Join(dir, "usb"), secret,
		haystack.CreateOpts{Config: small, PIN: "123", Oracle: true})
	if err != nil {
		t.Fatal(err)
	}

	// :haystack recover DIR opens step 1 (drive already chosen)
	cmdline(m, ":haystack recover "+created.Dir)
	if m.Tab != THaystack || !m.hsRecover || m.rcStep != 1 || m.rcDir != created.Dir {
		t.Fatalf("recover command: tab=%d on=%v step=%d dir=%q", m.Tab, m.hsRecover, m.rcStep, m.rcDir)
	}
	if out := ansi.Strip(m.View()); !strings.Contains(out, "HAYSTACK RECOVERY") || !strings.Contains(out, "needle filename") {
		t.Fatalf("step 1 view:\n%s", out)
	}
	checkRcFrame(t, m, 140, 45, "step1")

	// step 1 → needle line prompt
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.secret == nil || m.secret.mask {
		t.Fatal("needle prompt not opened / unexpectedly masked")
	}
	runes(m, created.Needle)
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.secret != nil || m.rcStep != 2 || m.rcNeedle != created.Needle || m.rcErr != "" {
		t.Fatalf("after needle: step=%d needle=%q err=%q secret=%v", m.rcStep, m.rcNeedle, m.rcErr, m.secret != nil)
	}
	checkRcFrame(t, m, 140, 45, "step2")

	// step 2 → masked optional PIN
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.secret == nil || !m.secret.mask {
		t.Fatal("PIN prompt not opened / not masked")
	}
	runes(m, "123")
	if strings.Contains(m.secretLine(), "123") {
		t.Fatal("PIN visible in prompt")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.secret != nil || m.rcStep != 3 || m.rcPIN != "123" || m.rcErr != "" {
		t.Fatalf("after PIN: step=%d pin=%q err=%q", m.rcStep, m.rcPIN, m.rcErr)
	}
	out := ansi.Strip(m.View())
	if !strings.Contains(out, "Recover from this drive?") || !strings.Contains(out, "checked SHA-256 before") {
		t.Fatalf("review view:\n%s", out)
	}
	checkRcFrame(t, m, 140, 45, "step3")

	// step 3 → background recovery, cmd blocks until done
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil || m.rcStep != 4 || m.rcJob == nil {
		t.Fatalf("recovery not started: cmd=%v step=%d job=%v", cmd != nil, m.rcStep, m.rcJob != nil)
	}
	checkRcFrame(t, m, 140, 45, "step4")
	msg := cmd()
	if _, ok := msg.(rcDoneMsg); !ok {
		t.Fatalf("completion message type %T", msg)
	}
	m.Update(msg)
	if m.rcStep != 5 || m.rcErr != "" || !bytes.Equal(m.rcSecret, secret) || m.rcFP != qhash.Secure(secret).Hex() {
		t.Fatalf("after recovery: step=%d err=%q secret=%x fp=%q", m.rcStep, m.rcErr, m.rcSecret, m.rcFP)
	}
	checkRcFrame(t, m, 140, 45, "step5")
	hexSec := hex.EncodeToString(secret)
	out = ansi.Strip(m.View())
	if !strings.Contains(out, "Haystack recovered") || !strings.Contains(out, "NOT stored") || strings.Contains(out, hexSec) {
		t.Fatalf("recovered view:\n%s", out)
	}
	// ledger: fingerprint present, never needle or secret
	okLog, badLog := false, false
	for _, e := range m.Sim.Events {
		if strings.Contains(e.Text, "haystack recovery OK") {
			okLog = true
			if !strings.Contains(e.Text, m.rcFP[:16]) {
				t.Fatalf("ledger missing fingerprint: %q", e.Text)
			}
		}
		if strings.Contains(e.Text, created.Needle) || strings.Contains(e.Text, hexSec) || strings.Contains(e.Text, string(secret)) {
			badLog = true
		}
	}
	if !okLog || badLog {
		t.Fatalf("ledger ok=%v leaked=%v", okLog, badLog)
	}

	// reveal once via s, dismissed by Enter
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	if m.reveal != hexSec || !strings.Contains(ansi.Strip(m.View()), "SHOWN ONCE") || !strings.Contains(ansi.Strip(m.View()), hexSec) {
		t.Fatalf("reveal failed: reveal=%q", m.reveal)
	}
	checkRcFrame(t, m, 140, 45, "reveal")
	m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if m.reveal != "" || strings.Contains(ansi.Strip(m.View()), hexSec) {
		t.Fatal("reveal not dismissed")
	}
	if !bytes.Equal(m.rcSecret, secret) {
		t.Fatal("dismissing reveal wiped linkable secret")
	}

	// explicit 0600 file write + ledger fp
	outFile := filepath.Join(t.TempDir(), "recovered-secret.bin")
	cmdline(m, ":haystack out "+outFile)
	b, err := os.ReadFile(outFile)
	if err != nil || !bytes.Equal(b, secret) {
		t.Fatalf("out file: %v %x", err, b)
	}
	fi, err := os.Stat(outFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("out perms: %v %v", err, fi.Mode().Perm())
	}
	if !strings.Contains(ansi.Strip(m.View()), "written 0600 "+outFile) {
		t.Fatal("written file not shown")
	}
	writeLog := false
	for _, e := range m.Sim.Events {
		if strings.Contains(e.Text, "written to "+outFile) {
			writeLog = true
			if !strings.Contains(e.Text, m.rcFP[:16]) || strings.Contains(e.Text, hexSec) {
				t.Fatalf("write ledger entry bad: %q", e.Text)
			}
		}
	}
	if !writeLog {
		t.Fatal("write not logged with fingerprint")
	}

	// link recovered secret into the unlocked vault as a KindHaystack slot
	runCmd(m, cmdline(m, ":haystack link cast"))
	found := false
	for _, si := range m.Sim.Vault.Slots() {
		if si.Kind == vault.Haystack && si.Label == "cast" {
			found = true
		}
	}
	if !found || m.busy != "" {
		t.Fatalf("haystack slot not added: busy=%q slots=%+v", m.busy, m.Sim.Vault.Slots())
	}
	// :slot add haystack uses the same recovered secret
	runCmd(m, cmdline(m, ":slot add haystack alt"))
	hsSlots := 0
	for _, si := range m.Sim.Vault.Slots() {
		if si.Kind == vault.Haystack {
			hsSlots++
		}
	}
	if hsSlots != 2 || m.busy != "" {
		t.Fatalf(":slot add haystack: %d haystack slots busy=%q", hsSlots, m.busy)
	}

	// lock, then unlock via the same recovered secret (v / :haystack link)
	cmdline(m, ":lock")
	if m.Sim.Vault != nil {
		t.Fatal("vault not locked")
	}
	runCmd(m, cmdline(m, ":haystack link"))
	if m.Sim.Vault == nil || !strings.Contains(m.flash, "unlocked via slot") {
		t.Fatalf("vault not unlocked via haystack: %q", m.flash)
	}
	slotOK := false
	for _, si := range m.Sim.Vault.Slots() {
		if si.Kind == vault.Haystack {
			slotOK = true
		}
	}
	if !slotOK {
		t.Fatalf("unlocked without haystack slot: %+v", m.Sim.Vault.Slots())
	}
	// :unlock haystack works too
	cmdline(m, ":lock")
	runCmd(m, cmdline(m, ":unlock haystack"))
	if m.Sim.Vault == nil || !strings.Contains(m.flash, "unlocked via slot") {
		t.Fatalf(":unlock haystack failed: %q", m.flash)
	}

	// leaving recovery wipes the RAM secret
	cmdline(m, ":haystack")
	if m.hsRecover || m.rcSecret != nil || m.rcFP != "" {
		t.Fatalf("exit did not wipe: on=%v secret=%v fp=%q", m.hsRecover, m.rcSecret != nil, m.rcFP)
	}
}

func TestHaystackRecoverOracleAndErrors(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	dir := t.TempDir()
	m := newTestModelAt(t, false, dir, nil)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	small := haystack.Config{Needles: 64, Rounds: 3, ArgonMemKiB: 64, ArgonTime: 1, ArgonThreads: 1, KeyLen: 32}
	secret := []byte("fedcba9876543210fedcba9876543210")
	created, err := haystack.Create(filepath.Join(dir, "drv"), secret,
		haystack.CreateOpts{Config: small, PIN: "123", Oracle: true})
	if err != nil {
		t.Fatal(err)
	}

	// wrong needle fails auth after the chain, no secret in memory/logs
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter}) // not a prompt; harmless
	_ = cmd
	cmd = cmdline(m, ":haystack recover "+created.Dir+" not-a-needle 123")
	if cmd == nil || m.rcStep != 4 {
		t.Fatalf("direct recover start: cmd=%v step=%d", cmd != nil, m.rcStep)
	}
	m.Update(cmd())
	if m.rcStep != 3 || m.rcSecret != nil || m.rcFP != "" || !strings.Contains(m.rcErr, "wrong needle or PIN") {
		t.Fatalf("wrong needle: step=%d err=%q secret=%v", m.rcStep, m.rcErr, m.rcSecret != nil)
	}
	if out := ansi.Strip(m.View()); !strings.Contains(out, "wrong needle or PIN") {
		t.Fatalf("error not shown:\n%s", out)
	}
	checkRcFrame(t, m, 120, 40, "error")

	// bit-rot in any needle: oracle mismatch reported first (fast)
	files, _ := filepath.Glob(filepath.Join(created.Dir, "needles", "*", "*"))
	if len(files) == 0 {
		t.Fatal("no needle files")
	}
	target := files[0]
	b, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	b[0] ^= 1
	if err := os.WriteFile(target, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd = cmdline(m, ":haystack recover "+created.Dir+" not-a-needle 123")
	if cmd == nil {
		t.Fatal("start after tamper")
	}
	m.Update(cmd())
	if m.rcStep != 3 || m.rcSecret != nil || !strings.Contains(m.rcErr, "oracle mismatch") {
		t.Fatalf("oracle tamper: step=%d err=%q", m.rcStep, m.rcErr)
	}
	failLog := false
	for _, e := range m.Sim.Events {
		if strings.Contains(e.Text, "haystack recovery FAILED") && strings.Contains(e.Text, "oracle mismatch") {
			failLog = true
		}
		if strings.Contains(e.Text, "not-a-needle") {
			t.Fatal("failed recovery leaked needle to ledger")
		}
	}
	if !failLog {
		t.Fatal("oracle failure not logged")
	}
}

func TestHaystackRecoverCancel(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	dir := t.TempDir()
	m := newTestModelAt(t, false, dir, nil)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	small := haystack.Config{Needles: 64, Rounds: 80, ArgonMemKiB: 64, ArgonTime: 1, ArgonThreads: 1, KeyLen: 32}
	secret := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	created, err := haystack.Create(filepath.Join(dir, "slow"), secret,
		haystack.CreateOpts{Config: small, PIN: "123", Oracle: true})
	if err != nil {
		t.Fatal(err)
	}
	cmd := cmdline(m, ":haystack recover "+created.Dir+" x 123")
	if cmd == nil || m.rcStep != 4 {
		t.Fatal("recovery did not start")
	}
	// Backspace / back cancels: in-flight job invalidated, nothing recovered yet
	m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	if m.rcStep != 3 || m.rcJob != nil || m.rcCancel != nil || m.rcSecret != nil || !strings.Contains(m.flash, "cancelled") {
		t.Fatalf("cancel: step=%d job=%v secret=%v flash=%q", m.rcStep, m.rcJob != nil, m.rcSecret != nil, m.flash)
	}
	// stale completion (canceled error or late secret) must be discarded
	msg := cmd()
	m.Update(msg)
	if m.rcStep != 3 || m.rcSecret != nil || m.rcFP != "" {
		t.Fatalf("stale done applied: step=%d secret=%v fp=%q", m.rcStep, m.rcSecret != nil, m.rcFP)
	}
}

func TestHaystackRecoverFrameIntegrity(t *testing.T) {
	os.Setenv("QSLIMS_THEME_DIR", t.TempDir())
	for _, sz := range [][2]int{{90, 28}, {120, 40}, {200, 60}} {
		for md := Boomer; md <= Vim; md++ {
			for step := 0; step <= 5; step++ {
				m := newTestModelAt(t, false, t.TempDir(), nil)
				m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
				m.Mode, m.Tab = md, THaystack
				m.hsRecover, m.rcStep = true, step
				if step >= 1 {
					m.rcDir, m.rcNeedle = "/tmp/usb-drive", strings.Repeat("ab", 16)
				}
				if step >= 2 {
					m.rcPIN = "123"
				}
				if step >= 3 {
					m.rcDrive = &haystack.Drive{Dir: m.rcDir, Config: haystack.Config{Needles: 1000000, Rounds: 1000},
						PINProtected: true, HasOracle: true, OracleHex: strings.Repeat("cd", 32)}
					m.rcErr = "oracle mismatch (bit rot or tampering)"
				}
				if step >= 4 {
					m.rcProgress = hsProgressState{ok: true, p: haystack.Progress{Phase: haystack.PhaseRound, Round: 500, Rounds: 1000}}
				}
				if step == 5 {
					m.rcSecret = []byte("0123456789abcdef0123456789abcdef")
					m.rcFP = qhash.Secure(m.rcSecret).Hex()
					m.rcOut = "/tmp/usb-drive/haystack-recovered-secret.bin"
				}
				tag := "frame"
				checkRcFrame(t, m, sz[0], sz[1], tag)
			}
		}
	}
}
