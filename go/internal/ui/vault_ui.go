package ui

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/crypto/diceware"
	"qslims/internal/crypto/pw"
	"qslims/internal/vault"
)

// ── masked secret prompt ────────────────────────────────────────────────────

type secretPrompt struct {
	label   string
	buf     []byte
	first   []byte // set after the first entry when confirm is on
	confirm bool
	mask    bool
	done    func(secret []byte) tea.Cmd // owns secret: must wipe it
}

func (m *Model) askSecret(label string, confirm bool, done func([]byte) tea.Cmd) {
	m.secret = &secretPrompt{label: label, confirm: confirm, mask: true, done: done}
}

func (m *Model) askLine(label, initial string, done func([]byte) tea.Cmd) {
	m.secret = &secretPrompt{label: label, buf: []byte(initial), done: done}
}

func (m *Model) secretKey(msg tea.KeyMsg) tea.Cmd {
	p := m.secret
	switch msg.Type {
	case tea.KeyEsc, tea.KeyCtrlC:
		clear(p.buf)
		clear(p.first)
		m.secret = nil
		m.say("cancelled. nothing was stored.")
	case tea.KeyBackspace:
		if len(p.buf) > 0 {
			_, n := lastRune(p.buf)
			clear(p.buf[len(p.buf)-n:])
			p.buf = p.buf[:len(p.buf)-n]
		}
	case tea.KeyEnter:
		if p.confirm && p.first == nil {
			p.first, p.buf = p.buf, nil
			p.label = "again, to be sure"
			return nil
		}
		if p.confirm && string(p.first) != string(p.buf) {
			clear(p.buf)
			clear(p.first)
			m.secret = nil
			m.say("✖ the two entries did not match. nothing was stored.")
			return nil
		}
		clear(p.first)
		s := p.buf
		m.secret = nil
		return p.done(s)
	case tea.KeySpace:
		p.buf = append(p.buf, ' ')
	case tea.KeyRunes:
		p.buf = append(p.buf, string(msg.Runes)...)
	}
	return nil
}

func lastRune(b []byte) (rune, int) {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i]&0xC0 != 0x80 {
			return 0, len(b) - i
		}
	}
	return 0, len(b)
}

func (m *Model) secretLine() string {
	s := m.S
	val := string(m.secret.buf)
	if m.secret.mask {
		val = strings.Repeat("•", min(len([]rune(val)), 40))
		return s.Warn.Render(" ⚿ "+m.secret.label+": ") + s.Base.Render(val) + s.Sel.Render(" ") + s.Dim.Render("   (hidden · Esc cancels)")
	}
	return s.Warn.Render(" ✎ "+m.secret.label+": ") + s.Base.Render(val) + s.Sel.Render(" ") + s.Dim.Render("   (Enter accepts · Esc cancels)")
}

// ── background vault work (KDFs take ~1 s and 1 GiB: never on the UI thread) ─

type slotDoneMsg struct {
	n   int
	err error
	how string
}

type unlockMsg struct {
	v    *vault.Vault
	slot int
	err  error
	how  string // "" or "fido2" (context for friendlier errors)
}

func (m *Model) busyStart(what string) { m.busy = what }

func addSlotCmd(v *vault.Vault, kind vault.Kind, label string, secret []byte, p pw.Params, how string) tea.Cmd {
	return func() tea.Msg {
		defer clear(secret)
		n, err := v.AddSlot(kind, label, secret, p)
		return slotDoneMsg{n, err, how}
	}
}

func unlockCmd(dir string, kind vault.Kind, secret []byte) tea.Cmd {
	return func() tea.Msg {
		defer clear(secret)
		l, err := vault.Open(dir)
		if err != nil {
			return unlockMsg{err: err}
		}
		var v *vault.Vault
		var n int
		if kind == vault.Haystack {
			v, n, err = l.UnlockHaystack(secret)
		} else {
			v, n, err = l.Unlock(kind, secret)
		}
		return unlockMsg{v: v, slot: n, err: err}
	}
}

func kdfName(p pw.Params) string {
	if p.Alg == pw.Argon2id {
		return fmt.Sprintf("Argon2id %d MiB", p.MemKiB>>10)
	}
	return fmt.Sprintf("scrypt N=2^%d", p.LogN)
}

// vaultCmd: :lock, :unlock, :slot …   ok=false → not ours
func (m *Model) vaultCmd(f []string) (tea.Cmd, bool) {
	sim := m.Sim
	need := func() bool {
		if sim.Vault == nil {
			m.say("vault is locked: :unlock first")
			return false
		}
		return true
	}
	label := func(i int, def string) string {
		if len(f) > i {
			return strings.Join(f[i:], " ")
		}
		return def
	}
	switch f[0] {
	case "lock":
		sim.Lock()
		m.docCache = map[string]docPrev{}
		m.say("⌂ vault locked. master key wiped. :unlock to open it again.")
		return nil, true
	case "unlock":
		if sim.Vault != nil {
			m.say("already unlocked")
			return nil, true
		}
		if len(f) >= 2 && f[1] == "fido2" {
			if !fido2Compiled {
				m.say("✖ " + fido2BuildHint)
				return nil, true
			}
			if len(f) > 2 {
				m.say("✖ the PIN is asked in a hidden prompt; don't type it on the command line (commands are logged)")
				return nil, true
			}
			m.fido2UnlockPrompt(sim.VaultDir)
			return nil, true
		}
		if len(f) >= 2 && f[1] == "haystack" {
			if len(m.rcSecret) == 0 {
				m.say("no recovered haystack secret: :haystack recover DIR first")
				return nil, true
			}
			m.busyStart("unlocking vault via haystack slot")
			return unlockCmd(sim.VaultDir, vault.Haystack, append([]byte(nil), m.rcSecret...)), true
		}
		if len(f) >= 3 && f[1] == "keyfile" {
			kf, err := os.ReadFile(f[2])
			if err != nil {
				m.say("✖ " + err.Error())
				return nil, true
			}
			m.busyStart("trying keyfile slots")
			return unlockCmd(sim.VaultDir, vault.Keyfile, kf), true
		}
		m.askSecret("vault passphrase", false, func(sec []byte) tea.Cmd {
			m.busyStart("deriving key: " + kdfName(pw.Default) + " per password slot")
			return unlockCmd(sim.VaultDir, vault.Password, sec)
		})
		return nil, true
	case "slots":
		m.setTab(TFiles)
		return nil, true
	case "slot":
		if len(f) < 2 {
			m.say("usage: :slot add password|diceware|keyfile PATH|haystack|fido2 [label] · :slot rm N")
			return nil, true
		}
		if !need() {
			return nil, true
		}
		switch {
		case f[1] == "add" && len(f) >= 3 && f[2] == "fido2":
			if !fido2Compiled {
				m.say("✖ " + fido2BuildHint)
				return nil, true
			}
			m.fido2AddPrompt(sim.Vault, label(3, "fido2 passkey"))
		case f[1] == "add" && len(f) >= 3 && f[2] == "haystack":
			if len(m.rcSecret) == 0 {
				m.say("no recovered haystack secret: :haystack recover DIR first")
				return nil, true
			}
			sec := append([]byte(nil), m.rcSecret...)
			if err := vault.ValidHaystackSecret(sec); err != nil {
				clear(sec)
				m.say("✖ " + err.Error())
				return nil, true
			}
			m.busyStart("wrapping vault master key into a haystack keyslot")
			return haystackSlotCmd(sim.Vault, label(3, "haystack"), sec), true
		case f[1] == "add" && len(f) >= 3 && f[2] == "password":
			lbl := label(3, "password")
			m.askSecret("new vault passphrase", true, func(sec []byte) tea.Cmd {
				if len(sec) < 12 {
					clear(sec)
					m.say("✖ at least 12 characters. or let the machine pick: :slot add diceware")
					return nil
				}
				m.busyStart("deriving key: " + kdfName(pw.Default))
				return addSlotCmd(sim.Vault, vault.Password, lbl, sec, pw.Default, "")
			})
		case f[1] == "add" && len(f) >= 3 && f[2] == "diceware":
			phrase, err := diceware.Generate(m.dicewords, m.minWords)
			if err != nil {
				m.say("✖ " + err.Error())
				return nil, true
			}
			m.reveal = phrase
			m.revealTitle, m.revealHead, m.revealNote = "", "", ""
			m.busyStart("deriving key: " + kdfName(pw.Default))
			return addSlotCmd(sim.Vault, vault.Password, label(3, fmt.Sprintf("diceware %d words", m.dicewords)),
				[]byte(phrase), pw.Default, fmt.Sprintf(" · %d-word diceware ≈ %.0f bits", m.dicewords, diceware.Bits(m.dicewords))), true
		case f[1] == "add" && len(f) >= 4 && f[2] == "keyfile":
			kf, err := vault.NewKeyfile(f[3])
			if err != nil {
				m.say("✖ " + err.Error() + "  (an existing keyfile is never overwritten)")
				return nil, true
			}
			m.busyStart("wrapping master key")
			return addSlotCmd(sim.Vault, vault.Keyfile, label(4, "keyfile"), kf, pw.Params{}, " · keyfile written to "+f[3]), true
		case (f[1] == "rm" || f[1] == "remove") && len(f) == 3:
			if _, err := strconv.Atoi(f[2]); err != nil {
				m.say("usage: :slot rm N")
				return nil, true
			}
			m.confirm = "slot:rm:" + f[2]
		default:
			m.say("usage: :slot add password|diceware|keyfile PATH|haystack|fido2 [label] · :slot rm N")
		}
		return nil, true
	}
	return nil, false
}

func (m *Model) vaultMsg(msg tea.Msg) {
	switch msg := msg.(type) {
	case slotDoneMsg:
		m.busy = ""
		if msg.err != nil {
			m.reveal = ""
			m.say("✖ " + fido2ErrText(msg.err))
			return
		}
		m.Sim.SlotAdded(msg.n, msg.how)
		m.say(fmt.Sprintf("⌂ keyslot %d added · sealed in the ledger (the secret is not)", msg.n))
	case unlockMsg:
		m.busy = ""
		if msg.err != nil {
			detail := unlockErrText(msg.err, msg.how)
			m.say("✖ " + detail)
			m.Sim.AddLeaf("⌂", "vault unlock FAILED: "+detail)
			return
		}
		m.Sim.Unlocked(msg.v, msg.slot)
		m.say(fmt.Sprintf("⌂ unlocked via slot %d", msg.slot))
	}
}

// the generated passphrase, shown exactly once
func (m *Model) revealBox(w int) Lines {
	s := m.S
	in := min(w-4, 76)
	title := " ⚠ WRITE THIS DOWN NOW "
	head := "your new vault passphrase (EFF diceware, CSPRNG):"
	note := fmt.Sprintf("%d words ≈ %.0f bits · it is NOT stored anywhere and will not be shown again",
		len(strings.Fields(m.reveal)), diceware.Bits(len(strings.Fields(m.reveal))))
	btn := " ⏎ I HAVE WRITTEN IT DOWN "
	if m.revealHead != "" {
		title, head, note, btn = m.revealTitle, m.revealHead, m.revealNote, " ⏎ I HAVE IT — HIDE "
	}
	return s.Box(Thick, s.Warn.Render(title), "", Lines{
		"", s.center(s.Base.Render(head), in-2), "",
		s.center(s.Rune.Render(m.reveal), in-2), "",
		s.center(s.Dim.Render(note), in-2), "",
		s.center(s.Button(btn, true), in-2), "",
	}, in, 11)
}

// vaultPanel: the slot table, for the FILES view
func (m *Model) vaultPanel(lw int) Lines {
	s := m.S
	sim := m.Sim
	if sim.Vault == nil {
		return Lines{
			s.Err.Render(" ⌂ VAULT LOCKED"),
			s.Base.Render(s.fit(" :unlock  (or :unlock fido2 · :unlock keyfile PATH · :unlock haystack)", lw-2)),
			s.Dim.Render(s.fit(" passkey unlock:  :unlock fido2  (touch + hidden PIN)  ·  needs -tags fido2", lw-2)),
		}
	}
	slots := sim.Vault.Slots()
	out := Lines{s.Ok.Render(" ⌂ ") + s.Bold.Render(fmt.Sprintf("vault %s", sim.Vault.UUID()[:8])) +
		s.Dim.Render(fmt.Sprintf(" · %d/%d slots", len(slots), vault.Slots))}
	hasFIDO2, onlyKeyfile := false, len(slots) > 0
	for _, si := range slots {
		k := si.Kind.String()
		if si.Kind == vault.FIDO2 {
			hasFIDO2 = true
		}
		if si.Kind != vault.Keyfile {
			onlyKeyfile = false
		}
		out = append(out, s.Dim.Render(fmt.Sprintf("  %2d ", si.N))+s.Base.Render(s.fit(fmt.Sprintf("%-8s %s", k, si.Label), lw-7)))
	}
	if hasFIDO2 {
		out = append(out, s.Dim.Render(s.fit("   passkey: :unlock fido2 (touch+PIN)", lw-2)))
	}
	if !sim.HasPassword() {
		if onlyKeyfile {
			out = append(out, s.Warn.Render(" ⚠ keyfile only. add a passphrase:"), s.Key.Render("   :slot add diceware"))
		} else {
			out = append(out, s.Warn.Render(" ⚠ no passphrase slot. add one:"), s.Key.Render("   :slot add diceware · :slot add fido2"))
		}
	}
	if sim.PlainLeft != "" {
		out = append(out, s.Warn.Render(" ⚠ old plaintext copy left at"), s.Dim.Render(s.fit("   "+sim.PlainLeft, lw-2)), s.Dim.Render("   check it, then delete it"))
	}
	for _, f := range sim.Files.Faults() {
		out = append(out, s.Err.Render(s.fit(" ✖ "+f, lw-2)))
	}
	return out
}
