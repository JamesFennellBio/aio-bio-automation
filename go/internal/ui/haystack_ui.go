package ui

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/crypto/qhash"
	"qslims/internal/haystack"
)

// ── real Haystack drive creation (background, progress-polled) ───────────────

type hsProgressState struct {
	p  haystack.Progress
	ok bool
}

type hsJob struct {
	mu    sync.Mutex
	state hsProgressState
	ch    chan hsDoneMsg
}

func (j *hsJob) set(p haystack.Progress) {
	j.mu.Lock()
	j.state = hsProgressState{p: p, ok: true}
	j.mu.Unlock()
}

func (j *hsJob) snapshot() hsProgressState {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.state
}

type hsDoneMsg struct {
	run     int
	created haystack.Created
	err     error
}

func waitHsDone(ch chan hsDoneMsg) tea.Cmd {
	return func() tea.Msg {
		return <-ch
	}
}

// hsTargetDir: where the wizard writes the drive. Defaults to DATA/haystack-drive;
// override with `:haystack /path/to/usb`.
func (m *Model) hsTargetDir() string {
	if m.hsDir != "" {
		return m.hsDir
	}
	base := m.Sim.DataDir()
	if base == "" || base == "DATA" {
		base = os.TempDir()
	}
	return filepath.Join(base, "haystack-drive")
}

func (m *Model) hsConfig() haystack.Config {
	if m.hsCfgOverride != nil {
		return *m.hsCfgOverride
	}
	cfg := haystack.DefaultConfig()
	i := m.hsNeedle
	if i < 0 || i >= len(haystack.StandardNeedleCounts) {
		i = 2
	}
	cfg.Needles = haystack.StandardNeedleCounts[i]
	return cfg
}

// hsStart begins forging the drive in a goroutine and returns the completion
// command. Progress is stored on the job and polled from hsTick (UI thread).
func (m *Model) hsStart() tea.Cmd {
	dir := m.hsTargetDir()
	cfg := m.hsConfig()
	opts := haystack.CreateOpts{Config: cfg, PIN: m.hsPIN, Oracle: m.hsOracle}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		m.hsErr = "entropy: " + err.Error()
		return nil
	}
	sum := qhash.Secure(secret)
	m.hsSecretFP = sum.Hex()
	m.hsErr = ""
	m.hsCreated = haystack.Created{}
	m.hsProgress = hsProgressState{}
	m.hsRun++
	run := m.hsRun
	ctx, cancel := context.WithCancel(context.Background())
	m.hsCancel = cancel
	job := &hsJob{ch: make(chan hsDoneMsg, 1)}
	m.hsJob = job
	go func() {
		defer clear(secret)
		created, err := haystack.CreateContext(ctx, dir, secret, opts, job.set)
		job.ch <- hsDoneMsg{run: run, created: created, err: err}
	}()
	return waitHsDone(job.ch)
}

func (m *Model) hsCancelRun() {
	if m.hsCancel != nil {
		m.hsCancel()
		m.hsCancel = nil
	}
	m.hsJob = nil
	m.hsRun++
}

func (m *Model) hsDone(msg hsDoneMsg) tea.Cmd {
	if msg.run != m.hsRun {
		return nil
	}
	m.hsJob, m.hsCancel = nil, nil
	if msg.err != nil {
		m.hsErr = msg.err.Error()
		m.say("✖ haystack: " + msg.err.Error())
		return nil
	}
	m.hsCreated = msg.created
	m.hsErr = ""
	m.hsStep = 4
	oracle := "none (store fingerprint offline!)"
	if msg.created.OracleHex != "" {
		oracle = msg.created.OracleHex[:16] + "…"
	}
	m.Sim.AddLeaf("⌕", fmt.Sprintf("haystack drive sealed · %s · %d needles × 32 B · %d rounds · oracle %s · secret sha256 %s…",
		msg.created.Dir, msg.created.Config.Needles, msg.created.Config.Rounds, oracle, m.hsSecretFP[:16]))
	return nil
}

// hsProgressLine renders the live phase for step 3.
func (m *Model) hsProgressText() string {
	st := m.hsProgress
	if !st.ok {
		return "starting workers…"
	}
	p := st.p
	switch p.Phase {
	case haystack.PhaseNeedles:
		return fmt.Sprintf("needles  %d / %d", p.Done, p.Total)
	case haystack.PhaseOracle:
		return "oracle   hashing all needles (SHA-256)"
	case haystack.PhaseRound:
		return fmt.Sprintf("argon2id round %d / %d", p.Round, p.Rounds)
	case haystack.PhaseKeyslot:
		return "keyslot  sealing with XChaCha20-Poly1305"
	case haystack.PhaseDone:
		return "done"
	}
	return p.Phase
}

func (m *Model) hsProgressFrac() float64 {
	st := m.hsProgress
	if !st.ok || st.p.Total <= 0 {
		return 0
	}
	return float64(st.p.Done) / float64(st.p.Total)
}
