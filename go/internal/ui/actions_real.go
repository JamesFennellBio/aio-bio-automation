package ui

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/files"
)

// per-view letter keys. consulted only when neither the mode nor vim claimed
// the key, so they work identically in all five modes.
var tabKeys = map[int]map[string]string{
	TFiles:    {"e": "file:edit", "n": "file:new", "r": "file:rename", "D": "file:delete"},
	TRules:    {"e": "rule:edit", "n": "rule:new", "D": "rule:delete", "p": "rule:push"},
	TReactors: {"c": "reactor:clear"},
	THaystack: {"r": "haystack:recover", "s": "haystack:reveal", "v": "haystack:link", "o": "haystack:save"},
}

// ── editor ──────────────────────────────────────────────────────────────────

// editor: $VISUAL, $EDITOR, else the friendliest one installed for this mode.
func (m *Model) editor() []string {
	for _, v := range []string{"VISUAL", "EDITOR"} {
		if f := strings.Fields(os.Getenv(v)); len(f) > 0 {
			return f
		}
	}
	order := []string{"nvim", "vim", "nano", "vi"}
	if m.Mode == Boomer || m.Mode == Guided {
		order = []string{"nano", "micro", "nvim", "vim", "vi"}
	}
	for _, e := range order {
		if p, err := exec.LookPath(e); err == nil {
			return []string{p}
		}
	}
	return nil
}

func (m *Model) editorName() string {
	if e := m.editor(); len(e) > 0 {
		return filepath.Base(e[0])
	}
	return "(no editor: set $EDITOR)"
}

type editedMsg struct {
	name, editor string
	before       files.Info
	checkin      func() error
	err          error
}

// editors that keep swap/undo/history files get told not to, when the
// document is encrypted at rest: those files would be plaintext on disk.
func hardenEditor(ed []string, encrypted bool) []string {
	if !encrypted {
		return ed
	}
	switch filepath.Base(ed[0]) {
	case "vim", "nvim", "vi", "vim.basic", "gvim":
		return append(ed, "-n", "-i", "NONE", "--cmd", "set noundofile nobackup nowritebackup")
	case "nano":
		return append(ed, "--nohelp", "--ignorercfiles")
	}
	return ed
}

func (m *Model) editFile(name string) tea.Cmd {
	st := m.Sim.Files
	if st == nil {
		m.say("vault is locked: :unlock first")
		return nil
	}
	before, err := st.Stat(name)
	if err != nil {
		m.say("✖ " + err.Error())
		return nil
	}
	ed := m.editor()
	if ed == nil {
		m.say("✖ no editor found: set $EDITOR")
		return nil
	}
	p, checkin, err := st.Checkout(name)
	if err != nil {
		m.say("✖ " + err.Error())
		return nil
	}
	name0 := filepath.Base(ed[0])
	ed = hardenEditor(ed, st.Encrypted())
	c := exec.Command(ed[0], append(ed[1:], p)...)
	return tea.ExecProcess(c, func(err error) tea.Msg { return editedMsg{name, name0, before, checkin, err} })
}

func (m *Model) edited(e editedMsg) {
	if e.checkin != nil {
		if err := e.checkin(); err != nil && e.err == nil {
			e.err = err
		}
	}
	m.Sim.FileEdited(e.name, e.before, e.editor, e.err)
	if op, ok := m.Sim.LastOp[e.name]; ok {
		m.say(fmt.Sprintf("%s → ledger seq %d", op.Text, op.Seq))
	}
	delete(m.docCache, e.name)
}

// ── file / rule actions ─────────────────────────────────────────────────────

func (m *Model) prefill(c string) { m.cmdOn, m.cmdBuf = true, ":"+c }

func (m *Model) realAction(a string) tea.Cmd {
	verb, arg, _ := strings.Cut(a, ":")
	sub, arg, _ := strings.Cut(arg, ":")
	report := func(err error, ok string) {
		if err != nil {
			m.say("✖ " + err.Error())
		} else {
			m.say(ok)
		}
	}
	switch verb + ":" + sub {
	case "file:edit":
		if arg == "" {
			if d, ok := m.selDoc(); ok {
				arg = d.Name
			}
		}
		if arg != "" {
			return m.editFile(arg)
		}
	case "file:new":
		m.prefill("new ")
	case "file:rename":
		if d, ok := m.selDoc(); ok {
			m.prefill("rename " + d.Name + " ")
		}
	case "file:delete":
		if arg == "" {
			if d, ok := m.selDoc(); ok {
				m.confirm = "file:delete:" + d.Name
			}
			return nil
		}
		report(m.Sim.FileDelete(arg), "deleted "+arg+" · its last content is sealed in the ledger")
		m.cursor = min(m.cursor, max(0, len(m.Sim.Docs)-1))
	case "rule:new":
		next := 1
		for _, r := range m.Sim.Rules {
			next = max(next, int(r.Op)+1)
		}
		m.prefill(fmt.Sprintf("rule R%d IF ", next))
	case "rule:edit":
		if r, ok := m.selRule(); ok {
			m.prefill("rule " + r.ID + " " + r.Src)
		}
	case "rule:delete":
		if arg == "" {
			if r, ok := m.selRule(); ok {
				m.confirm = "rule:delete:" + r.ID
			}
			return nil
		}
		report(m.Sim.DeleteRule(arg), "retired "+arg+" from the draft · ⏎ to push")
		m.cursor = min(m.cursor, max(0, len(m.Sim.Rules)-1))
	case "rule:push":
		if m.Mode == Boomer && arg == "" {
			m.confirm = "rule:push:yes"
			return nil
		}
		m.Sim.PQ = m.pqSig
		err := m.Sim.Push()
		report(err, fmt.Sprintf("pushed · sha256 %.16s · %s · to %d nodes", m.Sim.Pushed.Hash, m.Sim.Pushed.Sig, len(m.Sim.Reactors)))
	case "slot:rm":
		n, _ := strconv.Atoi(arg)
		report(m.Sim.RemoveSlot(n), fmt.Sprintf("⌂ keyslot %d removed and overwritten", n))
	case "haystack:recover":
		m.setTab(THaystack)
		if m.hsRecover {
			return nil
		}
		return m.rcOpen(m.hsTargetDir(), "", "", 0, false)
	case "haystack:reveal":
		return m.rcReveal()
	case "haystack:link":
		return m.rcLink(arg)
	case "haystack:save":
		return m.rcSavePrompt()
	case "reactor:clear":
		r := m.Sim.Reactors[m.sel]
		if !r.Safe {
			m.say(r.ID + " is not in safe state")
			return nil
		}
		if arg == "" {
			m.confirm = "reactor:clear:" + r.ID
			return nil
		}
		m.Sim.ResetSafe(r)
		m.say(r.ID + " safe state cleared")
	}
	return nil
}

func (m *Model) confirmText() string {
	verb, arg, _ := strings.Cut(m.confirm, ":")
	sub, arg, _ := strings.Cut(arg, ":")
	switch verb + ":" + sub {
	case "file:delete":
		return "Delete " + arg + "?"
	case "rule:delete":
		return "Retire rule " + arg + "?"
	case "rule:push":
		return "Push the rulebook to every reactor?"
	case "reactor:clear":
		return "Clear " + arg + "'s safe state?"
	case "slot:rm":
		return "Remove vault keyslot " + arg + "? Its secret stops working."
	}
	return "Do you really want to leave Q-SLIMS?"
}

// realCmd: the : commands for files and rules. ok=false → not ours.
func (m *Model) realCmd(f []string, raw string) (tea.Cmd, bool) {
	rest := func(n int) string { // the raw text after the first n words
		r := raw
		for i := 0; i < n; i++ {
			r = strings.TrimSpace(r)
			if j := strings.IndexAny(r, " \t"); j >= 0 {
				r = r[j:]
			} else {
				r = ""
			}
		}
		return strings.TrimSpace(r)
	}
	switch f[0] {
	case "e", "edit":
		m.setTab(TFiles)
		if len(f) < 2 {
			return m.realAction("file:edit"), true
		}
		name := rest(1)
		for i, d := range m.Sim.Docs {
			if d.Name == name {
				m.cursor = i
				return m.editFile(name), true
			}
		}
		for i, d := range m.Sim.Docs {
			if strings.Contains(d.Name, name) {
				m.cursor = i
				return m.editFile(d.Name), true
			}
		}
		m.say("no such file: " + name + "  (:new " + name + " to make it)")
	case "new", "touch":
		if len(f) < 2 {
			m.say("usage: :new name.txt|.md|.csv")
			return nil, true
		}
		name := rest(1)
		body := ""
		switch strings.ToLower(filepath.Ext(name)) {
		case ".md":
			body = "# " + strings.TrimSuffix(name, filepath.Ext(name)) + "\n\n"
		case ".csv":
			body = "time,reactor,value\n"
		}
		if err := m.Sim.FileCreate(name, body); err != nil {
			m.say("✖ " + err.Error())
			return nil, true
		}
		m.setTab(TFiles)
		for i, d := range m.Sim.Docs {
			if d.Name == name {
				m.cursor = i
			}
		}
		return m.editFile(name), true
	case "rename", "mv":
		if len(f) != 3 {
			m.say("usage: :rename old.txt new.txt")
			return nil, true
		}
		if err := m.Sim.FileRename(f[1], f[2]); err != nil {
			m.say("✖ " + err.Error())
		} else {
			m.say("renamed " + f[1] + " → " + f[2])
		}
	case "rm", "delete":
		if len(f) == 2 {
			m.confirm = "file:delete:" + f[1]
		}
	case "rule":
		if len(f) < 3 {
			m.say("usage: :rule R7 IF DO < 45 THEN valve.o2 += 5   ·   :rule R7 delete")
			return nil, true
		}
		m.setTab(TRules)
		if strings.EqualFold(f[2], "delete") || strings.EqualFold(f[2], "retire") {
			m.confirm = "rule:delete:" + strings.ToUpper(f[1])
			return nil, true
		}
		if err := m.Sim.SetRule(f[1], rest(2)); err != nil {
			m.say("✖ " + err.Error())
			m.prefill(strings.TrimPrefix(raw, ":")) // give it back to fix
			return nil, true
		}
		for i, r := range m.Sim.Rules {
			if r.ID == strings.ToUpper(f[1]) {
				m.cursor = i
			}
		}
		m.say(strings.ToUpper(f[1]) + " saved to the draft · ⏎ or :push sends it to the nodes")
	case "push":
		m.setTab(TRules)
		return m.realAction("rule:push:yes"), true
	case "haystack":
		m.setTab(THaystack)
		if len(f) >= 2 {
			switch f[1] {
			case "recover", "rec":
				return m.rcCommand(f), true
			case "link":
				return m.rcLink(rest(2)), true
			case "out", "save":
				if len(f) < 3 {
					m.say("usage: :haystack out FILE")
					return nil, true
				}
				return m.rcSave(rest(2)), true
			}
		}
		if m.hsRecover {
			m.rcExit()
		}
		if len(f) >= 2 {
			d := rest(1)
			m.hsDir = d
			m.say("haystack target → " + d)
		}
		return nil, true
	default:
		return nil, false
	}
	return nil, true
}
