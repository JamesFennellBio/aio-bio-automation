package ui

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/crypto/qhash"
	"qslims/internal/haystack"
	"qslims/internal/vault"
)

// ── real Haystack recovery (background job + progress-polled) ───────────────

type rcJob struct {
	mu    sync.Mutex
	state hsProgressState
	ch    chan rcDoneMsg
}

func (j *rcJob) set(p haystack.Progress) {
	j.mu.Lock()
	j.state = hsProgressState{p: p, ok: true}
	j.mu.Unlock()
}

func (j *rcJob) snapshot() hsProgressState {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.state
}

type rcDoneMsg struct {
	run    int
	secret []byte
	err    error
}

func waitRcDone(ch chan rcDoneMsg) tea.Cmd {
	return func() tea.Msg { return <-ch }
}

func (m *Model) rcClearSecret() {
	clear(m.rcSecret)
	m.rcSecret = nil
	m.rcFP = ""
}

func (m *Model) rcCancelRun() {
	if m.rcCancel != nil {
		m.rcCancel()
		m.rcCancel = nil
	}
	m.rcJob = nil
	m.rcRun++
	m.rcProgress = hsProgressState{}
}

func (m *Model) rcExit() {
	m.rcCancelRun()
	m.rcClearSecret()
	m.hsRecover = false
	m.rcStep = 0
	m.rcDir, m.rcNeedle, m.rcPIN, m.rcOut, m.rcErr = "", "", "", "", ""
	m.rcDrive = nil
}

func (m *Model) rcOpen(dir, needle, pin string, step int, start bool) tea.Cmd {
	m.rcCancelRun()
	m.rcClearSecret()
	m.hsRecover = true
	m.rcStep = step
	m.rcDir, m.rcNeedle, m.rcPIN = dir, needle, pin
	m.rcErr, m.rcOut, m.rcDrive = "", "", nil
	if dir != "" {
		if d, err := haystack.OpenDrive(dir); err == nil {
			m.rcDrive = d
		}
	}
	if start {
		m.rcStep = 3
		return m.rcStart()
	}
	return nil
}

func (m *Model) rcCommand(f []string) tea.Cmd {
	dir := m.hsTargetDir()
	needle, pin := "", ""
	step, start := 0, false
	if len(f) >= 3 {
		dir, step = f[2], 1
	}
	if len(f) >= 4 {
		needle, step = f[3], 2
	}
	if len(f) >= 5 {
		pin, step, start = f[4], 3, true
	}
	return m.rcOpen(dir, needle, pin, step, start)
}

func (m *Model) rcCheckDrive() error {
	d, err := haystack.OpenDrive(m.rcDir)
	if err != nil {
		return err
	}
	m.rcDrive = d
	return nil
}

func (m *Model) rcStart() tea.Cmd {
	m.rcClearSecret()
	m.rcOut = ""
	if err := m.rcCheckDrive(); err != nil {
		m.rcErr = err.Error()
		m.say("✖ " + err.Error())
		return nil
	}
	if err := haystack.ValidateNeedleName(m.rcNeedle); err != nil {
		m.rcErr = err.Error()
		m.say("✖ " + err.Error())
		return nil
	}
	if err := haystack.ValidatePIN(m.rcPIN); err != nil {
		m.rcErr = err.Error()
		m.say("✖ " + err.Error())
		return nil
	}
	if m.rcCancel != nil {
		m.rcCancel()
	}
	m.rcErr = ""
	m.rcProgress = hsProgressState{}
	m.rcRun++
	run := m.rcRun
	ctx, cancel := context.WithCancel(context.Background())
	m.rcCancel = cancel
	job := &rcJob{ch: make(chan rcDoneMsg, 1)}
	m.rcJob = job
	m.rcStep = 4
	dir, needle, pin := m.rcDir, m.rcNeedle, m.rcPIN
	go func() {
		secret, err := haystack.RecoverContext(ctx, dir, needle, pin, job.set)
		job.ch <- rcDoneMsg{run: run, secret: secret, err: err}
	}()
	return waitRcDone(job.ch)
}

func (m *Model) rcDone(msg rcDoneMsg) tea.Cmd {
	if msg.run != m.rcRun {
		clear(msg.secret)
		return nil
	}
	m.rcJob, m.rcCancel = nil, nil
	if msg.err != nil {
		clear(msg.secret)
		m.rcClearSecret()
		m.rcErr = msg.err.Error()
		m.rcStep = 3
		m.say("✖ haystack recover: " + msg.err.Error())
		m.Sim.AddLeaf("⌕", "haystack recovery FAILED: "+msg.err.Error())
		return nil
	}
	m.rcSecret = msg.secret
	m.rcFP = qhash.Secure(msg.secret).Hex()
	m.rcErr, m.rcOut = "", ""
	m.rcStep = 5
	oracle := "not included"
	if m.rcDrive != nil && m.rcDrive.HasOracle {
		oracle = "verified first"
	}
	m.Sim.AddLeaf("⌕", fmt.Sprintf("haystack recovery OK · %s · oracle %s · secret sha256 %s… · secret not stored",
		m.rcDir, oracle, m.rcFP[:16]))
	m.say("⌕ recovered · secret sha256 " + m.rcFP[:16] + "… · s reveal once · o save 0600 · v link vault")
	return nil
}

func (m *Model) rcAction(a string) tea.Cmd {
	switch a {
	case "enter", "right":
		switch m.rcStep {
		case 0:
			m.askLine("Haystack recovery drive directory", m.rcDir, func(b []byte) tea.Cmd {
				defer clear(b)
				dir := strings.TrimSpace(string(b))
				if dir == "" {
					m.say("✖ recovery drive directory is required")
					return nil
				}
				d, err := haystack.OpenDrive(dir)
				if err != nil {
					m.rcErr = err.Error()
					m.say("✖ " + err.Error())
					return nil
				}
				m.rcDir, m.rcDrive, m.rcErr = dir, d, ""
				m.rcStep = 1
				m.leaf("haystack recovery: drive opened")
				return nil
			})
		case 1:
			m.askLine("Needle filename (remembered from creation)", m.rcNeedle, func(b []byte) tea.Cmd {
				defer clear(b)
				name := strings.TrimSpace(string(b))
				if err := haystack.ValidateNeedleName(name); err != nil {
					m.rcErr = err.Error()
					m.say("✖ " + err.Error())
					return nil
				}
				m.rcNeedle, m.rcErr = name, ""
				m.rcStep = 2
				m.leaf("haystack recovery: needle entered")
				return nil
			})
		case 2:
			m.askSecret("3-digit PIN for Haystack recovery (blank = none; Esc cancels)", false, func(b []byte) tea.Cmd {
				defer clear(b)
				pin := strings.TrimSpace(string(b))
				if err := haystack.ValidatePIN(pin); err != nil {
					m.rcErr = err.Error()
					m.say("✖ " + err.Error())
					return nil
				}
				if err := m.rcCheckDrive(); err != nil {
					m.rcErr = err.Error()
					m.say("✖ " + err.Error())
					return nil
				}
				m.rcPIN, m.rcErr = pin, ""
				m.rcStep = 3
				m.leaf("haystack recovery: PIN set")
				return nil
			})
		case 3:
			return m.rcStart()
		case 4:
			m.say("haystack recovery is running… (⌫ cancels)")
		case 5:
			return m.rcReveal()
		}
	case "back", "left":
		switch m.rcStep {
		case 4:
			m.rcCancelRun()
			m.rcErr = ""
			m.rcStep = 3
			m.say("haystack recovery cancelled. nothing was recovered.")
			m.Sim.AddLeaf("⌕", "haystack recovery cancelled")
		case 0:
			m.rcExit()
			m.say("recovery closed. no secret is held in RAM.")
		case 5:
			m.rcClearSecret()
			m.rcOut, m.rcErr = "", ""
			m.rcStep = 3
		default:
			m.rcErr = ""
			m.rcStep--
		}
	}
	return nil
}

func (m *Model) rcReveal() tea.Cmd {
	if len(m.rcSecret) == 0 {
		m.say("no recovered haystack secret is in memory")
		return nil
	}
	m.reveal = hex.EncodeToString(m.rcSecret)
	m.revealTitle = " ⚠ RECOVERED SECRET — SHOWN ONCE "
	m.revealHead = "recovered haystack secret (hex):"
	m.revealNote = "sha256 " + m.rcFP[:16] + "… · not stored or logged by Q-SLIMS · shown once"
	return nil
}

func (m *Model) rcSavePrompt() tea.Cmd {
	if len(m.rcSecret) == 0 {
		m.say("no recovered haystack secret to write")
		return nil
	}
	p := m.rcOut
	if p == "" {
		base := m.Sim.DataDir()
		if base == "" {
			base = "."
		}
		p = filepath.Join(base, "haystack-recovered-secret.bin")
	}
	m.askLine("Write recovered secret to file (0600, must not exist)", p, func(b []byte) tea.Cmd {
		defer clear(b)
		return m.rcSave(strings.TrimSpace(string(b)))
	})
	return nil
}

func (m *Model) rcSave(path string) tea.Cmd {
	if len(m.rcSecret) == 0 {
		m.say("no recovered haystack secret to write")
		return nil
	}
	if path == "" {
		m.say("usage: :haystack out FILE")
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		m.say("✖ " + err.Error())
		return nil
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		m.say("✖ " + err.Error())
		return nil
	}
	if _, err := f.Write(m.rcSecret); err != nil {
		m.say("✖ " + err.Error())
		return nil
	}
	if err := f.Sync(); err != nil {
		m.say("✖ " + err.Error())
		return nil
	}
	if err := f.Close(); err != nil {
		m.say("✖ " + err.Error())
		return nil
	}
	ok = true
	m.rcOut = path
	m.Sim.AddLeaf("⌕", fmt.Sprintf("haystack recovered secret written to %s (0600) · sha256 %s…", path, m.rcFP[:16]))
	m.say("wrote recovered secret to " + path + " (mode 0600)")
	return nil
}

func haystackSlotCmd(v *vault.Vault, label string, secret []byte) tea.Cmd {
	return func() tea.Msg {
		defer clear(secret)
		n, err := v.AddHaystackSlot(label, secret)
		return slotDoneMsg{n: n, err: err, how: " · recovered Haystack drive"}
	}
}

func (m *Model) rcLink(label string) tea.Cmd {
	if len(m.rcSecret) == 0 {
		m.say("recover a haystack secret first")
		return nil
	}
	if err := vault.ValidHaystackSecret(m.rcSecret); err != nil {
		m.say("✖ " + err.Error())
		return nil
	}
	label = strings.TrimSpace(label)
	if label == "" {
		label = "haystack"
	}
	sec := append([]byte(nil), m.rcSecret...)
	if m.Sim.Vault != nil {
		m.busyStart("wrapping vault master key into a haystack keyslot")
		return haystackSlotCmd(m.Sim.Vault, label, sec)
	}
	m.busyStart("unlocking vault via haystack keyslot")
	return unlockCmd(m.Sim.VaultDir, vault.Haystack, sec)
}

func (m *Model) rcProgressText() string {
	st := m.rcProgress
	if !st.ok {
		return "starting…"
	}
	p := st.p
	switch p.Phase {
	case haystack.PhaseOracle:
		if p.Total > 0 && p.Done >= p.Total {
			return "oracle verified ✓"
		}
		return "oracle   hashing needles (SHA-256)"
	case haystack.PhaseRound:
		return fmt.Sprintf("argon2id round %d / %d", p.Round, p.Rounds)
	case haystack.PhaseKeyslot:
		return "keyslot  unwrapping with XChaCha20-Poly1305"
	case haystack.PhaseDone:
		return "done"
	}
	return p.Phase
}

func (m *Model) rcProgressFrac() float64 {
	st := m.rcProgress
	if !st.ok {
		return 0
	}
	p := st.p
	if p.Phase == haystack.PhaseRound && p.Rounds > 0 {
		return float64(p.Round) / float64(p.Rounds)
	}
	if p.Total > 0 {
		return float64(p.Done) / float64(p.Total)
	}
	return 0
}

// ── recovery view ───────────────────────────────────────────────────────────

func (m *Model) viewHaystackRecover(w, h int) Lines {
	s := m.S
	bw := min(w-4, 84)
	in := bw - 2
	labels := []string{"dir", "needle", "pin", "start", "run", "secret"}
	step := max(0, min(m.rcStep, len(labels)-1))
	var body Lines
	switch m.rcStep {
	case 0:
		body = Lines{
			s.Bold.Render(" Pick the Haystack recovery drive (directory with haystack.json):"), "",
			s.Sel.Render(" ▸ ") + s.fit(m.rcDir, in-4), "",
			s.Dim.Render(" Layout: haystack.json · keyslot.qhsl · oracle.sha256 · needles/00..ff/"),
			s.Dim.Render(" The needle filename is NOT stored on the drive. You must remember it."),
			s.Dim.Render(" ⏎ enter directory · ⌫ leave recovery"),
		}
	case 1:
		body = Lines{
			s.Bold.Render(" Drive: ") + s.fit(m.rcDir, in-9), "",
			s.Bold.Render(" Type the needle filename you memorized:"), "",
			s.Sel.Render(" ▸ ") + s.fit(m.rcNeedle, in-4), "",
			s.Warn.Render(" ⚠ A wrong needle costs the full Argon2id chain and fails authentication."),
			s.Dim.Render(" ⏎ enter needle · ⌫ back"),
		}
	case 2:
		pin := "none (blank)"
		if m.rcPIN != "" {
			pin = "••• (set)"
		}
		body = Lines{
			s.Bold.Render(" Optional 3-digit PIN (blank = no PIN):"), "",
			s.Sel.Render(" ▸ ") + s.fit(pin, in-4), "",
			s.Dim.Render(" PIN is mixed into every Argon2id round; it is never stored on the drive."),
			s.Dim.Render(" ⏎ enter PIN / keep blank · ⌫ back"),
		}
	case 3:
		oracle := "not included · verify offline fingerprint yourself"
		rounds, needles := 0, 0
		if d := m.rcDrive; d != nil {
			rounds, needles = d.Config.Rounds, d.Config.Needles
			if d.HasOracle {
				oracle = "included · checked SHA-256 before the Argon2id chain (" + d.OracleHex[:min(16, len(d.OracleHex))] + "…)"
			}
		}
		pin := "none"
		if m.rcPIN != "" {
			pin = "3 digits (set)"
		}
		body = Lines{
			s.Bold.Render(" Recover from this drive?"), "",
			s.Base.Render(" drive    ") + s.fit(m.rcDir, in-12),
			s.Base.Render(" needle   ") + s.fit(m.rcNeedle, in-12),
			s.Base.Render(" PIN      ") + s.fit(pin, in-12),
			s.Base.Render(" oracle   ") + s.fit(oracle, in-12),
			s.Dim.Render(fmt.Sprintf(" config   %d needles · %d rounds · Argon2id", needles, rounds)), "",
			s.Warn.Render(" Recovery takes minutes to hours with spec defaults; nothing leaves this machine."),
			s.Dim.Render(" ⏎ start recovery · ⌫ back"),
		}
	case 4:
		text := m.rcProgressText()
		bwBar := max(4, in-34)
		body = Lines{
			s.Bold.Render(" Unlocking the Haystack drive…"), "",
			s.Base.Render(" target    ") + s.fit(m.rcDir, in-14),
			s.Base.Render(" needle    ") + s.fit(m.rcNeedle, in-14),
			s.Base.Render(" phase     ") + s.Bar(m.rcProgressFrac(), bwBar) + s.Base.Render(" ") +
				s.fit(text, max(8, in-bwBar-16)), "",
			s.Dim.Render(" Oracle (if present) is verified first; then the Dal Segno chain runs off the UI thread."),
			s.Dim.Render(" Spec defaults take minutes to hours. ⌫ cancels safely; nothing is stored."),
		}
	case 5:
		if len(m.rcSecret) == 0 {
			body = Lines{s.Dim.Render(" no recovered secret is held in memory.")}
			break
		}
		body = Lines{
			s.Ok.Render(" ✓ Haystack recovered · oracle checked before the chain."), "",
			s.Base.Render(" drive     ") + s.fit(m.rcDir, in-14),
			s.Dim.Render(" secret fp ") + s.fit("sha256 "+m.rcFP, in-14),
			s.Dim.Render(" memory    ") + s.fit(fmt.Sprintf("%d bytes · RAM only until you leave", len(m.rcSecret)), in-14), "",
			s.Warn.Render(" The secret is NOT stored or logged by Q-SLIMS."),
			s.Dim.Render(" s reveal once · o write 0600 file · v link vault keyslot · ⌫ back"),
		}
		if m.rcOut != "" {
			body = append(body, s.Ok.Render(" ✓ written 0600 ")+s.fit(m.rcOut, in-15))
		}
		if m.Sim.Vault != nil {
			body = append(body, s.Dim.Render(fmt.Sprintf(" vault unlocked · %d/%d slots · v adds a KindHaystack slot", len(m.Sim.Vault.Slots()), vault.Slots)))
		} else {
			body = append(body, s.Dim.Render(" vault locked · v unlocks it via a KindHaystack slot"))
		}
	}
	if m.rcErr != "" {
		body = append(body, "", s.Err.Render(" ✖ ")+s.fit(m.rcErr, in-4))
	}
	rtitle := s.Acc.Render(fmt.Sprintf("step %d/6 · %s", step+1, labels[step]))
	box := s.Box(Heavy, s.Acc.Render("⌕ HAYSTACK RECOVERY"), rtitle, body, bw, min(h, len(body)+2))
	var out Lines
	for _, l := range box {
		out = append(out, s.center(l, w))
	}
	return out
}
