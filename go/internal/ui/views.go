package ui

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"qslims/internal/crypto/diceware"
	"qslims/internal/haystack"
	"qslims/internal/mock"
)

const minW, minH = 90, 28

func (m *Model) headerH() int {
	if m.Mode == Boomer {
		return 9 // 2 rows of big buttons + the mode switch
	}
	return 4
}

const footerH = 5

// ── header + zones ──────────────────────────────────────────────────────────
// a header row is a list of segments. drawing AND click zones both come from
// the same list, so what you click is always what you see.

type segKind int

const (
	segText segKind = iota // plain ink
	segDim                 // faded
	segKey                 // gold key hint like F1
	segOn                  // active: gold-filled pill
	segOff                 // inactive, clickable
	segJoin                // connector between mode stages
)

type seg struct {
	text string
	kind segKind
	act  string // click action, "" = not clickable
}

var tabNice = []string{"Dashboard", "Reactors", "Rules", "Files", "Ledger", "Eon", "Haystack", "Link", "Settings"}
var modeNice = []string{"Boomer", "Guided", "Normal", "Pro", "I UsE vIm bTw"}
var stageNum = []string{"①", "②", "③", "④", "⑤"}

func segsW(ss []seg) int {
	n := 0
	for _, x := range ss {
		n += W(x.text)
	}
	return n
}

func (m *Model) tabSegs(in int) []seg {
	build := func(compact bool) []seg {
		var out []seg
		for i := 0; i < nTabs; i++ {
			name := tabNice[i]
			if compact {
				name = tabNames[i]
			}
			act := fmt.Sprintf("tab:%d", i+1)
			key := fmt.Sprintf("F%d", i+1)
			switch m.Mode {
			case Pro:
				key = tabHotkey[i]
			case Vim:
				key = fmt.Sprint(i + 1)
				name = strings.ToLower(name)
			default:
				if i >= 8 { // 9th tab is not an F-key: F9 cycles mode
					key = tabHotkey[i]
				}
			}
			if i == m.Tab {
				out = append(out, seg{" " + key + " " + name + " ", segOn, act})
			} else {
				out = append(out, seg{" " + key, segKey, act}, seg{" " + name + " ", segOff, act})
			}
			if i < nTabs-1 {
				out = append(out, seg{"│", segDim, ""})
			}
		}
		return out
	}
	if t := build(false); segsW(t) <= in {
		return t
	}
	return build(true)
}

// the 5-stage switch: ① Boomer ━ ② Guided ━ ③ Normal ━ ④ Pro ━ ⑤ I UsE vIm bTw
func (m *Model) modeSwitch(in int) []seg {
	build := func(join string) []seg {
		out := []seg{{" MODE ", segDim, ""}, {"F9", segKey, "mode"}, {"  ", segText, ""}}
		for i, n := range modeNice {
			act := fmt.Sprintf("mode:%d", i)
			if Mode(i) == m.Mode {
				out = append(out, seg{" " + stageNum[i] + " " + n + " ", segOn, act})
			} else {
				out = append(out, seg{" " + stageNum[i] + " " + n + " ", segOff, act})
			}
			if i < 4 {
				out = append(out, seg{join, segJoin, ""})
			}
		}
		return out
	}
	if t := build("━━"); segsW(t) <= in-26 {
		return t
	}
	return build("")
}

func (m *Model) themeSegs() []seg {
	return []seg{{"THEME ", segDim, ""}, {"F10", segKey, "theme"}, {" ‹" + m.S.T.Name + "›", segOff, "theme"}}
}

func (m *Model) renderSegs(ss []seg) string {
	s := m.S
	var b strings.Builder
	for _, x := range ss {
		switch x.kind {
		case segText, segOff:
			b.WriteString(s.Base.Render(x.text))
		case segDim:
			b.WriteString(s.Dim.Render(x.text))
		case segKey:
			b.WriteString(s.Key.Render(x.text))
		case segOn:
			b.WriteString(s.Pill.Render(x.text))
		case segJoin:
			b.WriteString(s.Gold.Render(x.text))
		}
	}
	return b.String()
}

func segZones(ss []seg, x0, y int) []zone {
	var z []zone
	x := x0
	for _, s := range ss {
		w := W(s.text)
		if s.act != "" {
			z = append(z, zone{x, x + w, y, s.act})
		}
		x += w
	}
	return z
}

// boomer: big buttons in 2 rows
const boomerCols = (nTabs + 1) / 2

func (m *Model) zones() []zone {
	var z []zone
	in := m.w - 2
	if m.Mode == Boomer {
		bw := in / boomerCols
		for i := 0; i < nTabs; i++ {
			r, c := i/boomerCols, i%boomerCols
			for dy := 1; dy <= 3; dy++ {
				z = append(z, zone{1 + c*bw, 1 + (c+1)*bw, r*3 + dy, fmt.Sprintf("tab:%d", i+1)})
			}
		}
		z = append(z, segZones(m.modeSwitch(in), 1, 7)...)
		th := m.themeSegs()
		z = append(z, segZones(th, 1+in-segsW(th), 7)...)
		return z
	}
	z = append(z, segZones(m.tabSegs(in), 1, 1)...)
	z = append(z, segZones(m.modeSwitch(in), 1, 2)...)
	th := m.themeSegs()
	z = append(z, segZones(th, 1+in-segsW(th), 2)...)
	return z
}

func (m *Model) header() Lines {
	s := m.S
	in := m.w - 2
	title := s.Gold.Render("✦ ") + s.Acc.Render("Q-SLIMS") + s.Gold.Render(" ✦")
	clock := time.Now().Format("2006-01-02 15:04:05")
	eon := fmt.Sprintf("EON %s ☾ %q", roman(m.Sim.Eon), m.Sim.EonName)
	if m.Sim.Manifest == nil {
		eon = "EON ☾ dev key · no ceremony"
	}
	rt := s.Rune.Render(eon) + s.Bord.Render(" · ") + s.Base.Render(clock)
	th := m.renderSegs(m.themeSegs())
	modeRow := m.renderSegs(m.modeSwitch(in))
	if m.Lite {
		modeRow += s.Warn.Render("  ◌ LITE")
	}
	modeRow = s.fit(modeRow, in-W(th)) + th
	if m.Mode == Boomer {
		bw := in / boomerCols
		var rows Lines
		for r := 0; r < 2; r++ {
			var bs []Lines
			for c := 0; c < boomerCols; c++ {
				i := r*boomerCols + c
				if i >= nTabs {
					bs = append(bs, Lines{s.blank(bw), s.blank(bw), s.blank(bw)})
					continue
				}
				bs = append(bs, s.BigButton(fmt.Sprintf("%d  %s", i+1, tabBoomer[i]), bw, i == m.Tab))
			}
			rest := in - boomerCols*bw
			bs = append(bs, Lines{s.blank(rest), s.blank(rest), s.blank(rest)})
			rows = append(rows, s.HJoin(bs...)...)
		}
		rows = append(rows, modeRow)
		return s.Box(Heavy, title, s.Base.Render(clock), rows, m.w, 9)
	}
	return s.Box(Heavy, title, rt, Lines{m.renderSegs(m.tabSegs(in)), modeRow}, m.w, 4)
}

// ── footer: ticker + status + hint/cmd line ─────────────────────────────────

type cell struct {
	r  string
	st lipgloss.Style
}

func (m *Model) tickerCells() []cell {
	s := m.S
	var cs []cell
	add := func(t string, st lipgloss.Style) {
		for _, r := range t {
			cs = append(cs, cell{string(r), st})
		}
	}
	for _, r := range m.Sim.Reactors {
		if r.State == mock.Fault {
			add(" "+r.ID+" ✖ NO HEARTBEAT ", s.Err)
			add("│", s.Bord)
			continue
		}
		for _, mt := range r.Metrics[:4] {
			d := mt.Delta(8)
			arrow, st := "═", s.Base
			if d > 0.0001 {
				arrow = "▲"
			} else if d < -0.0001 {
				arrow = "▼"
			}
			if mt.Alarm() && r.State == mock.Running {
				arrow += "⚠"
				st = s.Warn
			}
			add(fmt.Sprintf(" %s %s %s%s %s ", r.ID, mt.Key, fmtVal(mt), mt.Unit, arrow), st)
			add("│", s.Bord)
		}
	}
	return cs
}

func (m *Model) ticker(n int) string {
	cs := m.tickerCells()
	if len(cs) == 0 {
		return m.S.blank(n)
	}
	off := m.tick % len(cs)
	if m.Lite {
		off = 0
	}
	var sb strings.Builder
	sb.WriteString(m.S.Acc.Render("◄◄"))
	for i := 0; i < n-2; i++ {
		c := cs[(off+i)%len(cs)]
		sb.WriteString(c.st.Render(c.r))
	}
	return sb.String()
}

func (m *Model) status() string {
	s := m.S
	beat := "♥"
	if m.tick%4 >= 2 && !m.Lite {
		beat = "♡"
	}
	root := m.Sim.RootHex()
	pq := s.Dim.Render("ML-DSA off")
	if m.pqSig {
		pq = s.Ok.Render("ML-DSA-65 ✓")
	}
	sep := s.Bord.Render(" │ ")
	return s.Acc.Render("△ MMR ") + s.Base.Render(root[:4]+"…"+root[60:]) +
		s.Dim.Render(fmt.Sprintf(" · %s leaves · %d peak%s · ", thou(int(m.Sim.Leaves())), m.Sim.Peaks(), plural(m.Sim.Peaks()))) +
		m.linkStatus(beat) + sep + pq
}

func (m *Model) hint() string {
	s := m.S
	if m.secret != nil {
		return m.secretLine()
	}
	if m.cmdOn {
		return s.Base.Render(":"+strings.TrimPrefix(m.cmdBuf, ":")) + s.Sel.Render(" ")
	}
	if m.busy != "" {
		return s.Warn.Render(" "+[]string{"◐", "◓", "◑", "◒"}[m.tick%4]+" ") + s.Bold.Render(m.busy+"…") + s.Dim.Render("  (1 GiB of RAM on purpose)")
	}
	if m.flash != "" && time.Since(m.flashT) < 4*time.Second {
		return s.Acc.Render(" » ") + s.Bold.Render(m.flash)
	}
	switch m.Mode {
	case Boomer:
		return s.Bold.Render(" Press a NUMBER (1 to 8) or click a big button.  Press Q to leave.  ") +
			s.Key.Render("Too simple? ") + s.Base.Render("Click ② Guided or ③ Normal up top (or press F9).")
	case Guided:
		return s.Acc.Render(" ➜ NEXT: ") + s.Base.Render(m.guide())
	case Normal:
		return m.keyLine([][2]string{{"Tab/hl", "views"}, {"jk", "move"}, {":", "cmd"}, {"F9", "mode"}, {"F10", "theme"}, {"q", "quit"}})
	case Pro:
		return m.keyLine([][2]string{{"1-8/hl", "views"}, {"jk gg G", "move"}, {":", "cmd"}, {"^P", "palette"}, {"t", "theme"}, {"m", "mode"}, {"q", "quit"}})
	case Vim:
		r := m.Sim.Reactors[m.sel]
		l := s.Sel.Render(" NORMAL ") + s.Base.Render(" "+strings.ToLower(tabNames[m.Tab])+" ["+r.ID+"]")
		rr := s.Dim.Render(fmt.Sprintf("leaf %d  %d,1  All ", m.Sim.Leaves(), m.cursor+1))
		return l + s.right(rr, m.w-W(l))
	}
	return ""
}

// per-view keys: what you can do RIGHT HERE. shown first, in gold.
var viewKeys = [][][2]string{
	TDash:     {{"↑↓", "reactor"}, {"←→", "metric"}, {"⏎", "open reactor"}},
	TReactors: {{"↑↓", "reactor"}, {"←→", "metric"}, {"⏎", "clear safe state"}},
	TRules:    {{"↑↓", "rule"}, {"⏎", "push"}, {"n", "new"}, {"e", "edit"}, {"D", "retire"}},
	TFiles:    {{"↑↓", "file"}, {"⏎/e", "edit"}, {"n", "new"}, {"r", "rename"}, {"D", "delete"}},
	TLedger:   {{"↑↓", "leaf"}, {"⏎", "prove inclusion"}},
	TEon:      {{"⏎", "re-check manifest"}},
	THaystack: {{"↑↓", "option"}, {"␣", "toggle"}, {"⏎", "next"}, {"⌫", "back"}, {"r", "recover"}},
	TLink:     {{"⏎", "reconnect now"}},
	TSettings: {{"↑↓", "setting"}, {"←→", "change"}},
}

// keyLine: "◆ Ledger  ↑↓ leaf · ⏎ prove inclusion  │  Tab next view · …"
func (m *Model) keyLine(global [][2]string) string {
	s := m.S
	pair := func(ps [][2]string) string {
		var parts []string
		for _, p := range ps {
			parts = append(parts, s.Key.Render(p[0])+s.Base.Render(" "+p[1]))
		}
		return strings.Join(parts, s.Dim.Render(" · "))
	}
	return s.Gold.Render(" ◆ ") + s.Bold.Render(tabNice[m.Tab]) + s.Base.Render("  ") + pair(viewKeys[m.Tab]) +
		s.Gold.Render("   │   ") + pair(global)
}

// guided mode: tell them what a sane person would do next
func (m *Model) guide() string {
	for _, r := range m.Sim.Reactors {
		if r.State == mock.Fault && m.Tab != TReactors {
			return r.ID + " has lost its heartbeat. Press F2 (REACTORS) to inspect it. Tab moves between views."
		}
	}
	switch m.Tab {
	case TReactors:
		return "↑/↓ picks a reactor. Each box is one sensor. A ╌╌ line is its alarm limit. F3 shows the rules that react to it."
	case TRules:
		return "Rules run ON the reactor as a switch. n writes a new rule, e edits one. Edits are a draft until Enter pushes them, signed, to every node."
	case TFiles:
		return "Enter opens the file in your editor. Save and quit to come back. Every change is sealed into the ledger, content and all."
	case TLedger:
		return "This is the mountain range. Every opnode must compute the same root. ✓ means they agree."
	case TEon:
		return "The Eon Ceremony is held on the airgapped Altar (qslims-altar), never here. This page shows what it published."
	case THaystack:
		return "Space toggles an option, Enter goes forward, Backspace goes back. Take your time: this is your last resort."
	case TLink:
		return "This is the real connection to the lab server. Green means the server hears this node's heartbeat. Enter reconnects."
	case TSettings:
		return "↑/↓ choose a setting, ←/→ change it. Modes change how much help you get. Themes change colours."
	}
	return "Press F2 to look at the bioreactors, or F5 to see the ledger."
}

func (m *Model) footer() Lines {
	s := m.S
	in := m.w - 2
	box := s.Box(Heavy, "", "", Lines{m.ticker(in), m.status()}, m.w, 4)
	return append(box, s.fit(m.hint(), m.w))
}

// ── view ────────────────────────────────────────────────────────────────────

func (m *Model) View() string {
	s := m.S
	if m.w == 0 {
		return "summoning…"
	}
	if m.termW < minW || m.h < minH {
		msg := Lines{
			s.Err.Render("✖ TERMINAL TOO SMALL"),
			s.Base.Render(fmt.Sprintf("have %d×%d · need ≥ %d×%d", m.termW, m.h, minW, minH)),
			s.Dim.Render("(or make the font smaller, we're not your mom)"),
		}
		var out []string
		for i := 0; i < m.h; i++ {
			l := ""
			if j := i - m.h/2 + 1; j >= 0 && j < len(msg) {
				l = msg[j]
			}
			out = append(out, s.center(l, m.termW))
		}
		return strings.Join(out, "\n")
	}
	bh := m.h - m.headerH() - footerH
	var body Lines
	switch m.Tab {
	case TDash:
		body = m.viewDash(m.w, bh)
	case TReactors:
		body = m.viewReactors(m.w, bh)
	case TRules:
		body = m.viewRules(m.w, bh)
	case TFiles:
		body = m.viewFiles(m.w, bh)
	case TLedger:
		body = m.viewLedger(m.w, bh)
	case TEon:
		body = m.viewEon(m.w, bh)
	case THaystack:
		body = m.viewHaystack(m.w, bh)
	case TLink:
		body = m.viewLink(m.w, bh)
	case TSettings:
		body = m.viewSettings(m.w, bh)
	}
	body = s.pad(body, m.w, bh)
	if m.confirm != "" {
		dlg := s.Box(Thick, s.Warn.Render(" ARE YOU SURE? "), "", Lines{
			"", s.center(s.Bold.Render(s.fit(m.confirmText(), 44)), 46), "",
			s.center(s.Button(" Y = YES ", true)+s.blank(4)+s.Button(" N = NO ", false), 46), "",
		}, 48, 7)
		body = s.overlay(body, dlg, (m.w-48)/2, bh/2-4)
	}
	if m.palOn {
		body = s.overlay(body, m.paletteBox(), (m.w-50)/2, 1)
	}
	if m.reveal != "" && m.busy == "" {
		box := m.revealBox(m.w)
		body = s.overlay(body, box, (m.w-W(box[0]))/2, max(0, bh/2-6))
	}
	all := VJoin(m.header(), body, m.footer())
	if m.edgeW > 0 {
		// paper grain down both edges: a slightly darker, irregular fibre
		for i, l := range all {
			g := []string{"░", "░", "▒", "░", "░", "░", "▒", "░", "░"}
			all[i] = s.Grain.Render(g[(i*5)%len(g)]) + l + s.Grain.Render(g[(i*3+2)%len(g)])
		}
	}
	return strings.Join(all, "\n")
}

func (s Sty) pad(b Lines, w, h int) Lines {
	if len(b) > h {
		b = b[:h]
	}
	for i := range b {
		b[i] = s.fit(b[i], w)
	}
	for len(b) < h {
		b = append(b, s.blank(w))
	}
	return b
}

func (s Sty) overlay(base, top Lines, x, y int) Lines {
	out := append(Lines{}, base...)
	for i, l := range top {
		r := y + i
		if r < 0 || r >= len(out) {
			continue
		}
		bw := W(out[r])
		tw := W(l)
		out[r] = ansi.Cut(out[r], 0, x) + l + ansi.Cut(out[r], x+tw, bw)
		// drop shadow, because it's 1994
		if r+1 < len(out) && i == len(top)-1 {
			sr := out[r+1]
			out[r+1] = ansi.Cut(sr, 0, x+1) + s.Shadow.Render(strings.Repeat("▀", tw)) + ansi.Cut(sr, x+1+tw, W(sr))
		}
	}
	return out
}

func (m *Model) paletteBox() Lines {
	s := m.S
	ms := m.palMatches()
	body := Lines{s.Acc.Render("› ") + s.Base.Render(m.palQ) + s.Sel.Render(" "), s.Bord.Render(strings.Repeat("─", 48))}
	for i, c := range ms {
		if i >= 10 {
			break
		}
		if i == m.palI {
			body = append(body, s.Sel.Render(fmt.Sprintf(" ▸ %-44s", c)))
		} else {
			body = append(body, s.Base.Render("   "+c))
		}
	}
	return s.Box(Thick, s.Acc.Render("COMMAND PALETTE"), s.Dim.Render("esc"), body, 50, len(body)+2)
}

// ── DASH ────────────────────────────────────────────────────────────────────

func fmtVal(mt *mock.Metric) string {
	v := mt.Last()
	switch mt.Key {
	case "T", "DO":
		return fmt.Sprintf("%.1f", v)
	case "pH", "OD":
		return fmt.Sprintf("%.2f", v)
	case "P":
		return fmt.Sprintf("%.1f", v)
	}
	return fmt.Sprintf("%.0f", v)
}

func stateGlyph(s Sty, st mock.State, words bool) string {
	switch st {
	case mock.Running:
		if words {
			return s.Ok.Render("RUNNING")
		}
		return s.Ok.Render("● RUNNING")
	case mock.Idle:
		if words {
			return s.Dim.Render("IDLE")
		}
		return s.Dim.Render("◐ IDLE")
	}
	if words {
		return s.Err.Render("BROKEN - NOT RESPONDING")
	}
	return s.Err.Render("✖ FAULT")
}

func (m *Model) card(r *mock.Reactor, w int, selected bool) Lines {
	s := m.S
	k := Light
	if selected {
		k = Heavy
	}
	title := s.Bold.Render(r.ID) + s.Base.Render(" «"+r.Name+"»")
	var body Lines
	if r.State == mock.Fault {
		ago := time.Since(r.LastBeat).Truncate(time.Second)
		hb := "♡♡♡"
		if m.tick%2 == 0 && !m.Lite {
			hb = "♡♡ "
		}
		body = Lines{
			s.Err.Render(fmt.Sprintf("heartbeat lost %s ", fmtDur(ago))) + s.Err.Render(hb),
			s.Dim.Render("R9 → node in SAFE_STATE (heater off, valves shut)"),
			s.Dim.Render("last root seen: " + mock.FakeHash(r.ID)[:16] + "…"),
		}
		return s.Box(k, title, stateGlyph(s, r.State, false), body, w, len(body)+2)
	}
	n := 4
	if m.Mode == Pro || m.Mode == Vim {
		n = 6
	}
	sparkW := max(6, w-30)
	for i, mt := range r.Metrics[:n] {
		st := s.Ok.Render("✓")
		if r.State == mock.Idle {
			st = s.Dim.Render("·")
		} else if mt.Alarm() {
			if mt.Last() < mt.Lo {
				st = s.Warn.Render("⚠ LOW")
			} else {
				st = s.Warn.Render("⚠ HIGH")
			}
		}
		lbl := s.Base
		if i == m.metric && selected {
			lbl = s.Acc
		}
		body = append(body, lbl.Render(fmt.Sprintf("%-3s %7s %-3s ", mt.Key, fmtVal(mt), mt.Unit))+
			s.Graph.Render(Spark(mt.Data, sparkW))+s.Base.Render(" ")+st)
	}
	if r.Note != "" {
		body = append(body, s.Dim.Render("⚙ "+r.Note))
	}
	return s.Box(k, title, stateGlyph(s, r.State, false), body, w, len(body)+2)
}

func (m *Model) viewDash(w, h int) Lines {
	s := m.S
	if m.Mode == Boomer {
		return m.dashBoomer(w, h)
	}
	lw := max(40, min(56, w*42/100))
	rw := w - lw
	var left Lines
	for i, r := range m.Sim.Reactors {
		c := m.card(r, lw, i == m.sel)
		if len(left)+len(c) > h {
			left = append(left, s.center(s.Dim.Render(fmt.Sprintf("⋯ %d more reactors (F2)", len(m.Sim.Reactors)-i)), lw))
			break
		}
		left = append(left, c...)
	}
	left = s.pad(left, lw, h)
	gh := max(8, h*58/100)
	right := VJoin(m.plotBox(m.Sim.Reactors[m.sel], m.metric, rw, gh), m.eventsBox(rw, h-gh, false))
	return s.HJoin(left, right)
}

func (m *Model) plotBox(r *mock.Reactor, mi, w, h int) Lines {
	s := m.S
	mt := r.Metrics[mi]
	p := Plot{Data: mt.Data, Threshold: mt.Lo, Unit: mt.Unit}
	if mt.Lo <= 0 {
		p.Threshold = math.NaN()
	}
	plot := s.Plot(p, w-2, h-3, m.Lite)
	secs := float64((w-8)*2) * 0.25
	if m.Lite {
		secs /= 2
	}
	xl := s.Dim.Render(fmt.Sprintf("      −%.0fs", secs))
	xl += s.right(s.Dim.Render("now"), w-2-W(xl))
	d := mt.Delta(20)
	arrow := "▲"
	if d < 0 {
		arrow = "▼"
	}
	title := s.Acc.Render("⟪ "+mt.Name+" "+mt.Unit+" ⟫") + s.Base.Render(" "+r.ID)
	rt := s.Bold.Render(fmtVal(mt)) + s.Dim.Render(fmt.Sprintf(" %s%.2f", arrow, math.Abs(d)))
	k := Light
	if m.Tab == TDash {
		k = Heavy
	}
	return s.Box(k, title, rt, append(plot, xl), w, h)
}

func (m *Model) eventsBox(w, h int, all bool) Lines {
	s := m.S
	var body Lines
	ev := m.Sim.Events
	for i := len(ev) - 1; i >= 0 && len(body) < h-2; i-- {
		e := ev[i]
		if !all && e.Icon == "⌨" {
			continue
		}
		if m.search != "" && !strings.Contains(strings.ToLower(e.Text), strings.ToLower(m.search)) {
			continue
		}
		ic := s.Base
		switch e.Icon {
		case "⚠":
			ic = s.Warn
		case "✖":
			ic = s.Err
		case "ᚱ", "✶":
			ic = s.Rune
		}
		leaf := s.Dim.Render(fmt.Sprintf("  △#%d", e.Leaf))
		txt := s.Dim.Render(e.At.Format("15:04:05")+" ") + ic.Render(e.Icon+" ") + s.Base.Render(e.Text)
		body = append(body, s.fit(txt, w-2-W(leaf))+leaf)
	}
	rt := ""
	if m.search != "" {
		rt = s.Dim.Render("/" + m.search)
	}
	return s.Box(Light, s.Bold.Render("⛬ EVENTS"), rt, body, w, h)
}

func (m *Model) dashBoomer(w, h int) Lines {
	s := m.S
	var body Lines
	body = append(body, s.Bold.Render("  Your bioreactors right now:"), "")
	for i, r := range m.Sim.Reactors {
		pre := "    "
		st := s.Base
		if i == m.sel {
			pre = "  ▶ "
			st = s.Acc
		}
		line := st.Render(fmt.Sprintf("%s%s (%s)  is  ", pre, r.ID, r.Name)) + stateGlyph(s, r.State, true)
		body = append(body, line)
		if r.State == mock.Running {
			t, do := r.M("T"), r.M("DO")
			ok := func(mt *mock.Metric) string {
				if mt.Alarm() && mt.Key == "DO" {
					return s.Warn.Render("TOO LOW - THE SYSTEM IS FIXING IT")
				} else if mt.Alarm() {
					return s.Err.Render("NOT RIGHT - CALL SOMEONE")
				}
				return s.Ok.Render("OK")
			}
			body = append(body,
				s.Base.Render(fmt.Sprintf("        Temperature  %s °C   ", fmtVal(t)))+ok(t),
				s.Base.Render(fmt.Sprintf("        Oxygen       %s %%    ", fmtVal(do)))+ok(do))
		}
		body = append(body, "")
	}
	body = append(body, s.Dim.Render("  Use the UP and DOWN arrows to pick one. Press ENTER to see it bigger."))
	half := len(body) + 2
	top := s.Box(Heavy, s.Acc.Render(" OVERVIEW "), "", body, w, min(h, half))
	if h-half < 8 {
		return top
	}
	return VJoin(top, m.plotBox(m.Sim.Reactors[m.sel], 2, w, h-half))
}

// ── REACTORS ────────────────────────────────────────────────────────────────

func (m *Model) viewReactors(w, h int) Lines {
	s := m.S
	if m.Mode == Boomer {
		r := m.Sim.Reactors[m.sel]
		return m.plotBox(r, m.metric, w, h)
	}
	lw := 30
	var list Lines
	for i, r := range m.Sim.Reactors {
		g := map[mock.State]string{mock.Running: "●", mock.Idle: "◐", mock.Fault: "✖"}[r.State]
		txt := fmt.Sprintf(" %s %s «%s»", g, r.ID, r.Name)
		if i == m.sel {
			list = append(list, s.Sel.Render(txt+strings.Repeat(" ", max(0, lw-2-W(txt)))))
		} else {
			list = append(list, s.Base.Render(txt))
		}
	}
	r := m.Sim.Reactors[m.sel]
	list = append(list, "")
	list = append(list, m.actuatorLines(r, lw)...)
	list = append(list, "", s.Dim.Render(" chip      ESP32-C6 (sim)"), s.Dim.Render(fmt.Sprintf(" rules     %.8s %s", m.Sim.Pushed.Hash, m.Sim.Pushed.Sig)))
	left := s.Box(Heavy, s.Bold.Render("NODES"), "", list, lw, h)
	rw := w - lw
	cols := 2
	if rw >= 130 {
		cols = 3
	}
	rows := (6 + cols - 1) / cols
	var grid Lines
	for rr := 0; rr < rows; rr++ {
		bh := h / rows
		if rr == rows-1 {
			bh = h - bh*(rows-1)
		}
		var row []Lines
		used := 0
		for c := 0; c < cols; c++ {
			i := rr*cols + c
			bw := rw / cols
			if c == cols-1 {
				bw = rw - used
			}
			used += bw
			if i < 6 {
				row = append(row, m.plotBox(r, i, bw, bh))
			}
		}
		grid = append(grid, s.HJoin(row...)...)
	}
	return s.HJoin(left, grid)
}

func (m *Model) csvTable(rows []string) Lines {
	s := m.S
	var cells [][]string
	var widths []int
	for _, r := range rows {
		c := strings.Split(r, ",")
		for i, v := range c {
			if i >= len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], W(v))
		}
		cells = append(cells, c)
	}
	sep := func(l, mid, r string) string {
		var p []string
		for _, w := range widths {
			p = append(p, strings.Repeat("━", w+2))
		}
		return s.Bord.Render(l + strings.Join(p, mid) + r)
	}
	out := Lines{sep("┏", "┳", "┓")}
	for i, c := range cells {
		var sb strings.Builder
		sb.WriteString(s.Bord.Render("┃"))
		for j, v := range c {
			st := s.Base
			if i == 0 {
				st = s.Acc
			}
			sb.WriteString(st.Render(fmt.Sprintf(" %-*s ", widths[j], v)) + s.Bord.Render("┃"))
		}
		out = append(out, sb.String())
		if i == 0 {
			out = append(out, sep("┣", "╋", "┫"))
		}
	}
	return append(out, sep("┗", "┻", "┛"))
}

// ── LEDGER ──────────────────────────────────────────────────────────────────

func (m *Model) viewLedger(w, h int) Lines {
	s := m.S
	mh := min(12, h/2)
	hs := m.Sim.PeakHeights()
	maxB := 1
	if len(hs) > 0 {
		maxB = hs[0]
	}
	rows := mh - 4
	var mount Lines
	heights := make([]int, len(hs))
	for i, b := range hs {
		heights[i] = 1 + b*(rows-1)/max(1, maxB)
	}
	for r := 0; r < rows; r++ {
		var sb strings.Builder
		sb.WriteString(s.blank(2))
		for i, H := range heights {
			top := rows - H
			if r < top {
				sb.WriteString(s.blank(2 * H))
			} else {
				k := r - top
				pad := s.blank(H - 1 - k)
				fill := "░"
				if i == 0 {
					fill = "▒"
				}
				if k == 0 {
					sb.WriteString(pad + s.Acc.Render("╱╲") + pad)
				} else {
					sb.WriteString(pad + s.Bord.Render("╱") + s.Graph.Render(strings.Repeat(fill, 2*k)) + s.Bord.Render("╲") + pad)
				}
			}
			sb.WriteString(s.blank(1))
		}
		mount = append(mount, sb.String())
	}
	var lbl strings.Builder
	lbl.WriteString(s.blank(2))
	for i, b := range hs {
		t := "2" + sup(b)
		lbl.WriteString(s.Dim.Render(s.fit(s.Dim.Render(t), 2*heights[i]+1)))
	}
	root := m.Sim.RootHex()
	mount = append(mount, lbl.String(), s.Acc.Render("  ROOT ")+s.Bold.Render(root)+s.Dim.Render("   (bag of peaks, BLAKE3)"))
	top := s.Box(Heavy, s.Acc.Render("△ MERKLE MOUNTAIN RANGE"), s.Base.Render(fmt.Sprintf("%s leaves · %d peak%s", thou(int(m.Sim.Leaves())), m.Sim.Peaks(), plural(m.Sim.Peaks()))), mount, w, mh)

	// agreement
	aw := 44
	ag := Lines{s.Dim.Render(" node         root          size   sig")}
	ag = append(ag, s.Bold.Render(fmt.Sprintf(" %-11s  %s…  %6d  ", "this node", root[:10], m.Sim.Leaves()))+s.Ok.Render("✓"))
	for _, n := range []string{"server", "opnode-1", "opnode-2", "opnode-3"} {
		ag = append(ag, s.Dim.Render(fmt.Sprintf(" %-11s  %-11s  %6s  ·", n, "offline", "—")))
	}
	ag = append(ag, "", s.Warn.Render(" ⛓ LOCAL ONLY ")+s.Dim.Render("no peers until phase 3"),
		s.Dim.Render(" ⏎ on a leaf = real inclusion proof"))
	agree := s.Box(Light, s.Bold.Render("AGREEMENT"), "", ag, aw, h-mh)

	// leaves
	var lv Lines
	lv = append(lv, s.Dim.Render("  leaf     open           cipher (public)   what"))
	ev := m.Sim.Events
	for i := len(ev) - 1 - m.cursor; i >= 0 && len(lv) < h-mh-2; i-- {
		e := ev[i]
		if i == len(ev)-1-m.cursor {
			lv = append(lv, s.Sel.Render(fmt.Sprintf("▸ #%-6d %s…  %s…  %s %s", e.Leaf, e.OpenHash.Hex()[:12], e.CipherHash.Hex()[:12], e.Icon, e.Text)))
			continue
		}
		ho, hc := e.OpenHash.Hex(), e.CipherHash.Hex()
		ic := s.Base
		if e.Icon == "⌨" {
			ic = s.Dim
		}
		lv = append(lv, s.Dim.Render(fmt.Sprintf("  #%-6d ", e.Leaf))+s.Base.Render(ho[:12]+"…  "+hc[:12]+"…  ")+ic.Render(e.Icon+" "+e.Text))
	}
	leaves := s.Box(Light, s.Bold.Render("LEAVES"), s.Dim.Render("⌨ = local action"), lv, w-aw, h-mh)
	return VJoin(top, s.HJoin(agree, leaves))
}

// ── HAYSTACK ────────────────────────────────────────────────────────────────

func (m *Model) viewHaystack(w, h int) Lines {
	if m.hsRecover {
		return m.viewHaystackRecover(w, h)
	}
	s := m.S
	bw := min(w-4, 84)
	in := bw - 2
	steps := []string{"①", "②", "③", "④", "⑤"}
	var prog strings.Builder
	for i, st := range steps {
		if i == m.hsStep {
			prog.WriteString(s.Sel.Render(st))
		} else if i < m.hsStep {
			prog.WriteString(s.Ok.Render(st))
		} else {
			prog.WriteString(s.Dim.Render(st))
		}
		if i < 4 {
			prog.WriteString(s.Bord.Render("─"))
		}
	}
	check := func(b bool) string {
		if b {
			return "☒"
		}
		return "☐"
	}
	cfg := m.hsConfig()
	needles := cfg.Needles
	dir := m.hsTargetDir()
	var body Lines
	switch m.hsStep {
	case 0:
		body = Lines{
			s.Bold.Render(" Choose the target directory for this Haystack drive:"), "",
			s.Sel.Render(" ▸ " + s.fit(dir, in-6)), "",
			s.Err.Render(" ✖ EVERYTHING in that directory becomes the drive (it must be empty or absent)."),
			s.Dim.Render(" Mount your USB drive, then point here with  :haystack /path/to/usb"),
			s.Dim.Render(" Recover an existing drive:  :haystack recover /path/to/usb  (or press r)"),
			s.Dim.Render(" A Haystack is a RECOVERY drive, not a passkey. Recovery takes minutes to hours."),
		}
	case 1:
		opts := []string{
			fmt.Sprintf("Needles: ‹ %s ›  (%s of noise)", thou(needles), humanBytes(needles*32)),
			fmt.Sprintf("%s 3-digit PIN (adds ~10 bits, mixed into every round)", check(m.hsPin)),
			fmt.Sprintf("%s Create oracle (SHA-256 of the whole haystack)", check(m.hsOracle)),
		}
		body = Lines{s.Base.Render(" Target: ") + s.fit(dir, in-12), ""}
		for i, o := range opts {
			if i == m.cursor {
				body = append(body, s.Sel.Render(" ▸ "+o+" "))
			} else {
				body = append(body, s.Base.Render("   "+o))
			}
		}
		note := Lines{
			s.Base.Render("NOTE: Due to the effects of bit-rot on devices it is recommended you"),
			s.Base.Render("create an oracle (fingerprint) so recovery can be ensured to be"),
			s.Base.Render("accurate. Should you choose to not include the oracle in the device"),
			s.Base.Render("you should hash the directory yourself and store the fingerprint"),
			s.Base.Render("separately or offline."),
		}
		k := Light
		if !m.hsOracle {
			k = Thick
		}
		nb := s.Box(k, s.Warn.Render("⚠ BIT-ROT"), "", note, in-4, 7)
		body = append(body, "")
		for _, l := range nb {
			body = append(body, s.blank(2)+l)
		}
		body = append(body, "",
			s.Dim.Render(fmt.Sprintf(" config: %d rounds · Argon2id %d MiB t=%d p=%d · PIN %v",
				cfg.Rounds, cfg.ArgonMemKiB>>10, cfg.ArgonTime, cfg.ArgonThreads, m.hsPin)),
			s.Dim.Render(" space toggles · ↑↓ choose · ⏎ continues (PIN is asked if enabled)"))
	case 2:
		lay := []string{
			"┌──────────────┬──────────────┬─────────────────────────────────┐",
			"│ haystack.json│ oracle.sha256│ needles/00/ … needles/ff/        │",
			"│ keyslot.qhsl │ sha256 (opt) │ " + fmt.Sprintf("%-31s", thou(needles)+" × 32 B random") + "│",
			"└──────────────┴──────────────┴─────────────────────────────────┘",
			"  ▲ top of drive                                      bottom ▼",
		}
		body = Lines{s.Bold.Render(" Drive layout (real files on disk):"), ""}
		for _, l := range lay {
			body = append(body, s.Bord.Render(" "+l))
		}
		body = append(body, "", s.Bold.Render(" Unlock path (Dal Segno ×"+fmt.Sprint(cfg.Rounds)+"):"), "",
			s.Base.Render("   k₀ = ∅"),
			s.Base.Render("   kᵢ = Argon2id")+s.Dim.Render(fmt.Sprintf("[%d MiB, t=%d]", cfg.ArgonMemKiB>>10, cfg.ArgonTime))+s.Base.Render("( needle ‖ i ‖ PIN ‖ kᵢ₋₁ )"),
			s.Base.Render(fmt.Sprintf("   keyslot.qhsl ← unwrap( k_%d )", cfg.Rounds)), "",
			s.Dim.Render(" You must remember ONE needle filename. Nothing in haystack.json names it."),
			s.Dim.Render(" ⏎ starts forging · ⌫ back"))
	case 3:
		if m.hsErr != "" {
			body = Lines{
				s.Err.Render(" ✖ Haystack creation failed:"), "",
				s.Base.Render("   " + s.fit(m.hsErr, in-6)), "",
				s.Dim.Render(" ⌫ back to change options · the target must be empty/absent and writable"),
			}
		} else {
			text := m.hsProgressText()
			frac := m.hsProgressFrac()
			bwBar := max(4, in-34)
			body = Lines{s.Bold.Render(" Forging the haystack…"), "",
				s.Base.Render(" target    ") + s.fit(dir, in-14),
				s.Base.Render(" phase     ") + s.Bar(frac, bwBar) + s.Base.Render(" "+s.fit(text, max(8, in-bwBar-16))), "",
				s.Dim.Render(" real Argon2id chain — spec defaults take minutes to hours; progress is live."),
				s.Dim.Render(" do not remove the drive. do not sneeze. ⌫ cancels."),
			}
		}
	case 4:
		c := m.hsCreated
		if c.Needle == "" {
			body = Lines{s.Dim.Render(" no drive has been forged in this session.")}
		} else {
			oracle := "not included · hash the directory offline and store it separately"
			if c.OracleHex != "" {
				oracle = "sha256 " + c.OracleHex
			}
			body = Lines{s.Ok.Render(" ✓ Haystack sealed on disk."),
				s.Dim.Render("   ") + s.fit(c.Dir, in-4), "",
				s.Base.Render(" Your needle is:"), "",
				s.center(s.Sel.Render("  ▓▓  "+c.Needle+"  ▓▓  "), in), "",
				s.Warn.Render(" Memorize it. It is NOT stored in the manifest. Do not write it on the drive."), "",
				s.Dim.Render(" oracle    ") + s.fit(oracle, in-14),
				s.Dim.Render(" secret fp ") + s.fit("sha256 "+m.hsSecretFP, in-14),
				s.Dim.Render(" sealed as ") + s.fit(fmt.Sprintf("%s · %d needles · %d rounds", haystack.KeyslotFile, c.Config.Needles, c.Config.Rounds), in-14),
				s.Dim.Render(" keyslot fingerprint published to ledger △#") + s.Base.Render(fmt.Sprint(m.Sim.Leaves())),
				s.Dim.Render(" recover: qslims-haystack recover -dir " + c.Dir + " -needle " + c.Needle),
			}
		}
	}
	body = append(body, "", s.right(s.Button(" ◄ Back ", false)+s.blank(2)+s.Button(" Next ► ", true)+s.blank(1), in))
	box := s.Box(Heavy, s.Acc.Render("⌕ HAYSTACK DRIVE — RECOVERY WIZARD"), prog.String(), body, bw, min(h, len(body)+2))
	var out Lines
	for _, l := range box {
		out = append(out, s.center(l, w))
	}
	return out
}

// ── SETTINGS ────────────────────────────────────────────────────────────────

func (m *Model) viewSettings(w, h int) Lines {
	s := m.S
	lw := min(w, 74)
	// each value is styled ONCE, in pieces. wrapping already-styled text in
	// another Render() resets the background mid-line (holes in the parchment).
	vals := []func(st lipgloss.Style) string{
		func(st lipgloss.Style) string { return st.Render("‹ " + m.Mode.String() + " ›") },
		func(st lipgloss.Style) string { return st.Render("‹ "+m.S.T.Name+" ›  ") + m.swatch() },
		func(st lipgloss.Style) string {
			return s.Bar(float64(m.chaff)/90, 18) + st.Render(fmt.Sprintf(" %d%%", m.chaff))
		},
		func(st lipgloss.Style) string {
			return st.Render(fmt.Sprintf("‹ %d words ›  min %d (group: sysadmin)", m.dicewords, m.minWords))
		},
		func(st lipgloss.Style) string { return st.Render(onoff(m.Lite)) },
		func(st lipgloss.Style) string { return st.Render(onoff(m.pqSig) + "  (ML-KEM is always on)") },
		func(st lipgloss.Style) string { return st.Render(ThemeDir()) },
	}
	var body Lines
	for i, r := range settingRows {
		lbl := fmt.Sprintf(" %-26s", r)
		if i == m.cursor {
			body = append(body, s.Sel.Render(lbl)+s.Base.Render(" ")+vals[i](s.Bold))
		} else {
			body = append(body, s.Base.Render(lbl)+s.Base.Render(" ")+vals[i](s.Base))
		}
	}
	if m.diceEx == "" || m.diceExN != m.dicewords {
		m.diceEx, _ = diceware.Generate(m.dicewords, m.minWords)
		m.diceExN = m.dicewords
	}
	body = append(body, "",
		s.Dim.Render(" no password? fine. CSPRNG diceware, EFF long list (12.9 bits/word):"),
		s.Bold.Render("   "+m.diceEx),
		s.Dim.Render(fmt.Sprintf("   ≈ %.0f bits · example only, never stored · :slot add diceware", diceware.Bits(m.dicewords))), "",
		s.Dim.Render(" ⚿ keyfiles + FIDO2 passkeys are ENCOURAGED. passwords are the fallback."),
		s.Dim.Render(" pw hash: Argon2id m=1 GiB t=4 p=4   (lite: scrypt N=2¹⁷ r=8)"))
	left := s.Box(Heavy, s.Bold.Render("SETTINGS"), s.Dim.Render("←→ change"), body, lw, h)
	if w-lw < 24 {
		return left
	}
	// preview of all modes
	desc := Lines{
		s.Acc.Render("Boomer"), s.Base.Render(" big buttons, mouse, words"), s.Base.Render(" not symbols, \"are you sure?\""), "",
		s.Acc.Render("Guided"), s.Base.Render(" tells you what to do next"), "",
		s.Acc.Render("Normal"), s.Base.Render(" F-keys, Tab, arrows"), "",
		s.Acc.Render("Pro"), s.Base.Render(" one-key hotkeys, ^P palette,"), s.Base.Render(" denser cards"), "",
		s.Acc.Render("I UsE vIm bTw"), s.Base.Render(" hjkl, gg/G, :cmds, /search."), s.Base.Render(" no hints. no mouse. no mercy."),
	}
	return s.HJoin(left, s.Box(Light, s.Bold.Render("MODES"), "", desc, w-lw, h))
}

func (m *Model) swatch() string {
	t := m.S.T
	var sb strings.Builder
	for _, c := range []string{t.Fg, t.Accent, t.Ok, t.Warn, t.Err, t.Graph, t.Rune} {
		sb.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color(c)).Background(lipgloss.Color(t.Bg)).Render("█"))
	}
	return sb.String()
}

// ── tiny helpers ────────────────────────────────────────────────────────────

func sup(n int) string {
	d := []rune("⁰¹²³⁴⁵⁶⁷⁸⁹")
	var out []rune
	for _, c := range fmt.Sprint(n) {
		out = append(out, d[c-'0'])
	}
	return string(out)
}

func onoff(b bool) string {
	if b {
		return "[■] ON"
	}
	return "[ ] off"
}

func roman(n int) string {
	r := []string{"", "Ⅰ", "Ⅱ", "Ⅲ", "Ⅳ", "Ⅴ", "Ⅵ", "Ⅶ", "Ⅷ", "Ⅸ", "Ⅹ", "Ⅺ", "Ⅻ"}
	if n > 0 && n < len(r) {
		return r[n]
	}
	return fmt.Sprint(n)
}

func thou(n int) string {
	s := fmt.Sprint(n)
	var out []string
	for len(s) > 3 {
		out = append([]string{s[len(s)-3:]}, out...)
		s = s[:len(s)-3]
	}
	return strings.Join(append([]string{s}, out...), " ")
}

func humanBytes(n int) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d KiB", n>>10)
}

func fmtDur(d time.Duration) string {
	sec := int(d.Seconds())
	return fmt.Sprintf("%02d:%02d:%02d", sec/3600, sec/60%60, sec%60)
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
