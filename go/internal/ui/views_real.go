package ui

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	"qslims/internal/crypto/qhash"
	"qslims/internal/files"
	"qslims/internal/mock"
	"qslims/internal/rules"
)

// views over the REAL parts: rulebook, documents, eon manifest.

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t).Truncate(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	}
	return t.Format("Jan 2 15:04")
}

func human(n int64) string {
	switch {
	case n < 1000:
		return fmt.Sprintf("%dB", n)
	case n < 1000_000:
		return fmt.Sprintf("%.1fK", float64(n)/1024)
	}
	return fmt.Sprintf("%.1fM", float64(n)/(1<<20))
}

// ── RULES ───────────────────────────────────────────────────────────────────

func (m *Model) selRule() (mock.RuleStat, bool) {
	if len(m.Sim.Rules) == 0 {
		return mock.RuleStat{}, false
	}
	return m.Sim.Rules[min(m.cursor, len(m.Sim.Rules)-1)], true
}

func (m *Model) viewRules(w, h int) Lines {
	s := m.S
	lw := w * 45 / 100
	var list Lines
	for i, r := range m.Sim.Rules {
		txt := fmt.Sprintf(" %-4s %s", r.ID, r.Src)
		fired := s.Dim.Render(fmt.Sprintf(" ↯%d ", r.Fired))
		if r.Fired > 0 && time.Since(r.Last) < 3*time.Second {
			fired = s.Warn.Render(fmt.Sprintf(" ↯%d ", r.Fired))
		}
		if i == m.cursor {
			list = append(list, s.Sel.Render(s.fit(txt, lw-2-W(fired)))+fired)
		} else {
			list = append(list, s.fit(s.Base.Render(txt), lw-2-W(fired))+fired)
		}
	}
	if len(m.Sim.Rules) == 0 {
		list = append(list, s.Dim.Render(" (no rules. the nodes do nothing on their own.)"))
	}
	list = append(list, "")
	if m.Sim.Dirty() {
		list = append(list, s.Warn.Render(" ◆ DRAFT ≠ NODES"), s.Base.Render(" edits are saved but not running. ⏎ pushes them."))
	} else {
		list = append(list, s.Ok.Render(" ✓ nodes run exactly this rulebook"))
	}
	list = append(list, "", s.Dim.Render(" grammar"),
		s.Base.Render("  IF <sensor> <op> <n> THEN <actuator> <op> <n>"),
		s.Base.Render("  IF <sensor> <op> <n> THEN SAFE_STATE"),
		s.Dim.Render("  sensors   T pH DO RPM OD P heartbeat.lost"),
		s.Dim.Render("  actuators heater.duty pump.base valve.o2 agitator.rpm"),
		s.Dim.Render("  ops       < <= > >= == !=   ·   = += -="))
	left := s.Box(Heavy, s.Bold.Render("RULEBOOK"), s.Dim.Render("rules.txt"), list, lw, h)

	sel, ok := m.selRule()
	code := Lines{
		s.Dim.Render("// firmware/rules-vm · what the nodes execute, fixed point ×100"),
		s.Acc.Render("match") + s.Base.Render(" op {"),
	}
	t, err := m.Sim.DraftTable()
	if err != nil {
		code = append(code, s.Err.Render("  ✖ "+err.Error()))
	} else {
		for _, r := range t.Rules {
			line := "    " + r.Switch() + ","
			if ok && r.Op == sel.Op {
				code = append(code, s.Sel.Render(line))
			} else {
				code = append(code, s.Base.Render(line))
			}
		}
	}
	code = append(code, s.Base.Render("    _ => safe_state(),  ")+s.Dim.Render("// unknown op = fail closed"), s.Base.Render("}"), "")
	if ok && t != nil {
		b := t.Bytes()
		for i, r := range t.Rules {
			if r.Op == sel.Op {
				code = append(code, s.Dim.Render(sel.ID+" bytes  ")+s.Rune.Render(spaced(b[7+i*13:7+(i+1)*13])))
			}
		}
	}
	p := m.Sim.Pushed
	sig := s.Ok.Render(p.Sig + " ✓")
	if p.Sig == "UNSIGNED" {
		sig = s.Err.Render("UNSIGNED")
	}
	if t != nil {
		code = append(code, s.Dim.Render("draft     sha256 ")+s.Base.Render(t.Hash()[:32]+"…"))
	}
	code = append(code,
		s.Dim.Render("deployed  sha256 ")+s.Base.Render(fmt.Sprintf("%.32s…", p.Hash)),
		s.Dim.Render("          ")+s.Base.Render(fmt.Sprintf("%d B · %s · ledger seq %d · ", p.Size, ago(p.At), p.Seq))+sig,
		s.Dim.Render("transport ")+s.Base.Render("UDP sealed · chaff-padded (phase 3: sim)"), "",
		s.Button(" ⏎ PUSH ", false)+s.blank(1)+s.Button(" n NEW ", false)+s.blank(1)+s.Button(" e EDIT ", false)+s.blank(1)+s.Button(" D RETIRE ", false))
	tag := ""
	if ok {
		tag = sel.ID
	}
	right := s.Box(Light, s.Bold.Render("COMPILED → SWITCH"), s.Dim.Render(tag), code, w-lw, h)
	return s.HJoin(left, right)
}

func spaced(b []byte) string {
	h := hex.EncodeToString(b)
	var p []string
	for i := 0; i < len(h); i += 2 {
		p = append(p, h[i:i+2])
	}
	return strings.Join(p, " ")
}

// ── FILES ───────────────────────────────────────────────────────────────────

type docPrev struct {
	hash  qhash.Sum
	lines []string
}

func (m *Model) selDoc() (files.Info, bool) {
	if len(m.Sim.Docs) == 0 {
		return files.Info{}, false
	}
	return m.Sim.Docs[min(m.cursor, len(m.Sim.Docs)-1)], true
}

func (m *Model) docLines(d files.Info) []string {
	if c, ok := m.docCache[d.Name]; ok && c.hash == d.Hash {
		return c.lines
	}
	b, err := m.Sim.Files.Read(d.Name)
	var ls []string
	if err != nil {
		ls = []string{"✖ " + err.Error()}
	} else {
		ls = strings.Split(strings.TrimRight(strings.ReplaceAll(string(b), "\t", "    "), "\n"), "\n")
		if len(ls) > 400 {
			ls = ls[:400]
		}
	}
	m.docCache[d.Name] = docPrev{d.Hash, ls}
	return ls
}

func (m *Model) viewFiles(w, h int) Lines {
	s := m.S
	lw := max(36, w*32/100)
	var list Lines
	if m.Sim.Files == nil {
		return s.Box(Heavy, s.Bold.Render("FILES"), "", Lines{s.Err.Render(" no file store")}, w, h)
	}
	for i, f := range m.Sim.Docs {
		ic := map[string]string{"csv": "▦", "md": "¶", "txt": "≡"}[f.Kind]
		sz := human(f.Size)
		name := " " + ic + " " + f.Name
		room := lw - 3 - len(sz)
		if i == m.cursor {
			if W(name) > room {
				name = ansi.Truncate(name, room-1, "") + "…"
			}
			list = append(list, s.Sel.Render(name+strings.Repeat(" ", max(0, room-W(name)))+" "+sz))
		} else {
			list = append(list, s.fit(s.Base.Render(name), room)+s.Base.Render(" "+sz))
		}
	}
	if len(m.Sim.Docs) == 0 {
		list = append(list, s.Dim.Render(" empty. n makes a new document."))
	}
	list = append(list, "", s.Key.Render(" ⏎/e")+s.Base.Render(" edit in "+m.editorName()),
		s.Key.Render(" n")+s.Base.Render(" new  ")+s.Key.Render("r")+s.Base.Render(" rename  ")+s.Key.Render("D")+s.Base.Render(" delete"),
		"", s.Dim.Render(" every op → ledger, content sealed in"),
		s.Dim.Render(" edits made outside Q-SLIMS are caught"), s.Dim.Render(" too (dir rescanned every 2 s)"),
		"", s.Warn.Render(" ⚠ vault is phase 2: dir is plaintext"))
	left := s.Box(Heavy, s.Bold.Render("FILES"), s.Dim.Render(fmt.Sprint(len(m.Sim.Docs))), list, lw, h)

	f, ok := m.selDoc()
	if !ok {
		return s.HJoin(left, s.Box(Light, "", "", Lines{"", s.Dim.Render("  " + m.Sim.Files.Dir)}, w-lw, h))
	}
	src := m.docLines(f)
	var body Lines
	switch f.Kind {
	case "csv":
		body = m.csvTable(src[:min(len(src), h-9)])
	case "md":
		body = m.mdLines(src)
	default:
		for i, l := range src {
			body = append(body, s.Dim.Render(fmt.Sprintf("%3d ", i+1))+s.Base.Render(l))
		}
	}
	foot := Lines{"", s.Dim.Render("blake3 now     ") + s.Base.Render(f.Hash.Hex()[:40]+"…") + s.Dim.Render("  "+ago(f.Mod))}
	if op, ok := m.Sim.LastOp[f.Name]; ok {
		foot = append(foot, s.Dim.Render(fmt.Sprintf("last ledger op seq %d · leaves #%d+#%d · ", op.Seq, op.Leaf-1, op.Leaf))+s.Base.Render(s.fit(op.Text, max(10, w-lw-48))),
			s.Dim.Render("blake3(cipher) ")+s.Base.Render(op.CipherHash.Hex()[:40]+"…"))
	} else {
		foot = append(foot, s.Dim.Render("not touched this session"))
	}
	if room := h - 2 - len(foot); len(body) > room {
		body = append(body[:max(0, room-1)], s.Dim.Render(fmt.Sprintf("  ⋯ %d more lines", len(body)-room+1)))
	}
	body = append(body, foot...)
	right := s.Box(Light, s.Bold.Render(f.Name), s.Dim.Render(f.Kind+" · "+human(f.Size)), body, w-lw, h)
	return s.HJoin(left, right)
}

func (m *Model) mdLines(src []string) Lines {
	s := m.S
	var body Lines
	for _, l := range src {
		switch {
		case strings.HasPrefix(l, "# "):
			body = append(body, s.Acc.Render("█ "+strings.ToUpper(l[2:])), s.Bord.Render(strings.Repeat("▀", W(l)+2)))
		case strings.HasPrefix(l, "## "):
			body = append(body, "", s.Bold.Render("▌"+l[3:]))
		case strings.HasPrefix(l, "- "), strings.HasPrefix(l, "* "):
			body = append(body, s.Base.Render("  • "+strings.ReplaceAll(l[2:], "**", "")))
		case strings.HasPrefix(l, "> "):
			body = append(body, s.Warn.Render("  ┃ ")+s.Dim.Render(l[2:]))
		case strings.HasPrefix(l, "```"):
			body = append(body, s.Dim.Render("  ┄┄┄┄"))
		default:
			body = append(body, s.Base.Render(strings.ReplaceAll(l, "**", "")))
		}
	}
	return body
}

// ── EON (read-only: the ceremony happens on the Altar, not here) ────────────

func (m *Model) viewEon(w, h int) Lines {
	s := m.S
	bw := min(w-4, 100)
	in := bw - 2
	man := m.Sim.Manifest
	body := Lines{"", s.center(s.Rune.Render("\"The key that is born tonight will outlive the hands that hold its runes.\""), in), ""}
	cmd := func(c string) string { return s.Base.Render("     ") + s.Key.Render(c) }
	if man == nil {
		body = append(body,
			s.center(s.Warn.Render("⚠ NO EON HAS BEEN HELD"), in), "",
			s.Base.Render("   every ledger entry is sealed to the scientist key AND an eon key. right now the eon"),
			s.Base.Render("   key is a DEV key sitting next to the ledger: anyone with this disk can read the logs."), "",
			s.Bold.Render("   to hold the Eon Ceremony, on the airgapped Altar:"),
			cmd("qslims-altar ceremony -eon 1 -name \"The Long Sand\" -k 3 \\"),
			cmd("    -bearers \"Dr. Kynes,Dr. Yueh,Dr. Fenring,Dr. Hawat,Dr. Idaho\" -out /media/altar"), "",
			s.Bold.Render("   then publish the manifest to this node and restart:"),
			cmd("cp /media/altar/eon-1.public.json "+m.eonDir()+"/"), "",
			s.Dim.Render("   from then on, new entries are sealed to that PK_EON. only k runes can regrow its key."))
	} else {
		gap := s.Ok.Render("AIRGAPPED ✓")
		if !man.Airgapped {
			gap = s.Err.Render("NOT AIRGAPPED ✖")
		}
		body = append(body,
			s.center(s.Bold.Render(fmt.Sprintf("EON %s  %q", roman(int(man.Eon)), man.Name))+s.Base.Render(fmt.Sprintf("  ·  threshold ⟨ %d of %d ⟩", man.Threshold, len(man.Runes))), in),
			s.center(s.Dim.Render(fmt.Sprintf("held %s on %s · ", man.Created.Local().Format("2006-01-02 15:04"), man.Altar))+gap+s.Dim.Render(" · entropy: "+man.Entropy), in), "",
			s.Dim.Render("   PK_EON id  ")+s.Rune.Render(man.KeyID)+s.Dim.Render("  (ML-KEM-768 + X25519)"),
			s.Dim.Render("   manifest   ")+s.Base.Render(m.Sim.ManPath), "",
			s.Bold.Render("   published runes")+s.Dim.Render("  (the runes themselves never touch this machine)"))
		for _, r := range man.Runes {
			body = append(body, s.Rune.Render(fmt.Sprintf("     ᚱ %d  ", r.Index))+s.Base.Render(s.fit(r.Bearer, 16))+s.Dim.Render(" sha256 ")+s.Base.Render(s.fit(r.Fingerprint, max(16, in-36))))
		}
		body = append(body, "",
			s.Ok.Render("   ✓ ")+s.Base.Render("every new ledger entry is sealed to this PK_EON and the scientist key"),
			s.Dim.Render("   check a rune:   ")+s.Key.Render("qslims-altar verify -manifest <manifest> <rune.txt>"),
			s.Dim.Render("   regrow the key: ")+s.Key.Render(fmt.Sprintf("qslims-altar recover -manifest <manifest> -ledger <dir> <%d rune files>", man.Threshold)))
	}
	box := s.Box(Thick, s.Rune.Render(" ✶ THE EON ✶ "), s.Dim.Render("read-only · held on the Altar"), body, bw, min(h, len(body)+2))
	var out Lines
	for _, l := range box {
		out = append(out, s.center(l, w))
	}
	return out
}

func (m *Model) eonDir() string {
	if m.Sim.Files != nil {
		return strings.TrimSuffix(m.Sim.Files.Dir, "files") + "eon"
	}
	return "<data>/eon"
}

// ── reactor actuators panel ─────────────────────────────────────────────────

func (m *Model) actuatorLines(r *mock.Reactor, lw int) Lines {
	s := m.S
	row := func(lbl string, a rules.Act, max float64, unit string) string {
		v := r.Actuator(a)
		return s.Base.Render(" "+lbl) + s.Bar(v/max, lw-15) + s.Base.Render(fmt.Sprintf(" %4.0f%s", v, unit))
	}
	out := Lines{s.Dim.Render(" actuators"),
		row("heat ", rules.Heater, 100, "%"),
		row("base ", rules.Base, 100, "%"),
		row("O₂   ", rules.Valve, 100, "%"),
		row("rpm  ", rules.Agitator, 1200, ""),
	}
	if r.Safe {
		out = append(out, s.Err.Render(" ⚠ "+r.Note), s.Key.Render(" ⏎")+s.Base.Render(" clear safe state"))
	} else if r.Note != "" {
		out = append(out, s.Dim.Render(s.fit(" "+r.Note, lw-2)))
	}
	return out
}
