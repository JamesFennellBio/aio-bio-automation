package ui

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/crypto/sss"
	"qslims/internal/mock"
)

// ── modes ───────────────────────────────────────────────────────────────────

type Mode int

const (
	Boomer Mode = iota
	Guided
	Normal
	Pro
	Vim
)

var modeNames = []string{"Boomer", "Guided", "Normal", "Pro", "I UsE vIm bTw"}

func (m Mode) String() string { return modeNames[m] }

// ── tabs ────────────────────────────────────────────────────────────────────

const (
	TDash = iota
	TReactors
	TRules
	TFiles
	TLedger
	TEon
	THaystack
	TSettings
	nTabs
)

var tabNames = []string{"DASH", "REACTORS", "RULES", "FILES", "LEDGER", "EON", "HAYSTACK", "SETTINGS"}
var tabBoomer = []string{"Overview", "Bioreactors", "Rules", "Files", "History log", "Key ceremony", "Recovery drive", "Settings"}
var tabHotkey = []string{"1", "2", "3", "4", "5", "6", "7", "8"} // pro mode: digits (letters now belong to vim)

// vimKeys: active in ALL modes
var vimKeys = map[string]string{
	"j": "down", "k": "up", "h": "tabprev", "l": "tabnext", "G": "last",
	":": "cmd", "/": "search", "x": "toggle", "w": "metnext", "b": "metprev",
	"ctrl+d": "last", "ctrl+u": "first", "i": "enter",
}

// ── model ───────────────────────────────────────────────────────────────────

type Model struct {
	Sim    *mock.Sim
	S      Sty
	Themes []Theme
	ThemeI int
	Mode   Mode
	Tab    int
	Lite   bool

	w, h      int // w = CONTENT width (terminal minus paper edges)
	termW     int
	edgeW     int
	sel       int // selected reactor
	metric    int // selected metric index for the big plot
	tick      int
	cursor    int // generic list cursor per tab (files/rules/settings)
	flash     string
	flashT    time.Time
	confirm   string // boomer "are you sure" pending action
	cmdOn     bool   // vim : line
	cmdBuf    string
	pendingG  bool
	palOn     bool // pro ctrl+p palette
	palQ      string
	palI      int
	search    string
	statePath string

	// settings
	chaff, dicewords, minWords int
	pqSig                      bool

	// eon
	eonStep, eonChars, eonRune int
	// haystack
	hsStep, hsNeedle int
	hsPin, hsOracle  bool
	hsProg           float64

	fileOps  map[string]mock.Event // last real ledger entry per file
	eonRunes []sss.Rune            // real runes carved from a throwaway demo secret
}

type tickMsg time.Time

func doTick() tea.Cmd {
	return tea.Tick(250*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

type persisted struct {
	Tab, Sel, Metric, ThemeI, Cursor int
	Mode                             Mode
	Lite                             bool
}

func New(lite bool, statePath string, sim *mock.Sim) *Model {
	th, errs := LoadThemes()
	m := &Model{
		Sim: sim, Themes: th, fileOps: map[string]mock.Event{}, Mode: Normal, Lite: lite, statePath: statePath,
		chaff: 30, dicewords: 7, minWords: 6, hsNeedle: 2, hsPin: true, hsOracle: true,
		metric: 2,
	}
	if statePath != "" { // hot reload: come back where we were
		if b, err := os.ReadFile(statePath); err == nil {
			var p persisted
			if json.Unmarshal(b, &p) == nil {
				m.Tab, m.sel, m.metric, m.ThemeI, m.Mode, m.cursor = p.Tab, p.Sel, p.Metric, p.ThemeI, p.Mode, p.Cursor
				m.Lite = m.Lite || p.Lite
			}
		}
	}
	if m.ThemeI >= len(m.Themes) {
		m.ThemeI = 0
	}
	m.S = NewSty(m.Themes[m.ThemeI])
	if len(errs) > 0 {
		m.say("⚠ theme import: " + strings.Join(errs, "; "))
	}
	return m
}

// relayout: themes with an Edge colour get a 1-col paper grain on each side,
// if the terminal is wide enough to spare it.
func (m *Model) relayout() {
	m.edgeW = 0
	if m.S.T.Edge != "" && m.termW >= minW+2 {
		m.edgeW = 1
	}
	m.w = m.termW - 2*m.edgeW
}

func (m *Model) save() {
	if m.statePath == "" {
		return
	}
	b, _ := json.Marshal(persisted{m.Tab, m.sel, m.metric, m.ThemeI, m.cursor, m.Mode, m.Lite})
	_ = os.WriteFile(m.statePath, b, 0o600)
}

func (m *Model) say(s string) { m.flash, m.flashT = s, time.Now() }

// leaf: every. single. thing. goes in the mountain range.
func (m *Model) leaf(text string) { m.Sim.AddLeaf("⌨", "local: "+text) }

func (m *Model) Init() tea.Cmd { return doTick() }

// ── update ──────────────────────────────────────────────────────────────────

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.termW, m.h = msg.Width, msg.Height
		m.relayout()
	case tickMsg:
		m.tick++
		m.Sim.Tick()
		if m.Sim.Err != nil {
			m.say("✖ ledger: " + m.Sim.Err.Error())
			m.Sim.Err = nil
		}
		m.Sim.Chaff = m.chaff
		m.eonTick()
		m.hsTick()
		return m, doTick()
	case tea.MouseMsg:
		return m, m.mouse(msg)
	case tea.KeyMsg:
		// bubbletea v1 batches runes that arrive together (fast typing, paste,
		// laggy ssh) into ONE KeyMsg like ":q". our keymaps are per-key, so split.
		keys := []string{msg.String()}
		if msg.Type == tea.KeyRunes && !msg.Alt && len(msg.Runes) > 1 {
			keys = keys[:0]
			for _, r := range msg.Runes {
				keys = append(keys, string(r))
			}
		}
		var cmds []tea.Cmd
		for _, k := range keys {
			cmds = append(cmds, m.key(k))
		}
		m.save()
		return m, tea.Batch(cmds...)
	}
	return m, nil
}

func (m *Model) setTab(t int) {
	t = (t + nTabs) % nTabs
	if t != m.Tab {
		m.Tab, m.cursor = t, 0
		m.leaf("view → " + tabNames[t])
	}
}

func (m *Model) setMode(md Mode) {
	m.Mode = (md + 5) % 5
	m.leaf("mode → " + m.Mode.String())
	m.say("mode: " + m.Mode.String())
}

func (m *Model) setTheme(i int) {
	m.ThemeI = (i + len(m.Themes)) % len(m.Themes)
	m.S = NewSty(m.Themes[m.ThemeI])
	m.relayout()
	m.leaf("theme → " + m.Themes[m.ThemeI].Name)
}

// key → action, per mode. the same keyboard means different things to different people.
func (m *Model) key(k string) tea.Cmd {
	if k == "ctrl+c" {
		return tea.Quit
	}
	if m.cmdOn {
		return m.cmdKey(k)
	}
	if m.palOn {
		return m.palKey(k)
	}
	if m.confirm != "" {
		switch strings.ToLower(k) {
		case "y", "enter":
			a := m.confirm
			m.confirm = ""
			return m.do(a)
		default:
			m.confirm = ""
			m.say("ok, nothing happened.")
		}
		return nil
	}
	// global: function keys work in every mode. even vim people have F keys.
	if strings.HasPrefix(k, "f") && len(k) >= 2 {
		if n, err := strconv.Atoi(k[1:]); err == nil {
			switch {
			case n >= 1 && n <= nTabs:
				m.setTab(n - 1)
				return nil
			case n == 9:
				m.setMode(m.Mode + 1)
				return nil
			case n == 10:
				m.setTheme(m.ThemeI + 1)
				return nil
			}
		}
	}
	// vim keys work in EVERY mode. a mode's own keys are layered underneath:
	// where they collide, vim wins (so hjkl/gg/G/:// mean the same everywhere).
	if m.pendingG {
		m.pendingG = false
		if k == "g" {
			return m.do("first")
		}
	}
	if k == "g" {
		m.pendingG = true
		return nil
	}
	a := ""
	switch m.Mode {
	case Boomer:
		a = map[string]string{"up": "up", "down": "down", "left": "left", "right": "right", "enter": "enter",
			" ": "enter", "q": "?quit", "esc": "back", "backspace": "back"}[k]
	case Guided, Normal:
		a = map[string]string{"up": "up", "down": "down", "left": "left", "right": "right", "enter": "enter",
			" ": "toggle", "tab": "tabnext", "shift+tab": "tabprev", "q": "quit", "esc": "back",
			"backspace": "back", "[": "metprev", "]": "metnext"}[k]
	case Pro:
		a = map[string]string{"up": "up", "down": "down", "left": "left", "right": "right", "enter": "enter",
			" ": "toggle", "tab": "tabnext", "shift+tab": "tabprev", "q": "quit", "ctrl+p": "palette",
			"esc": "back", "[": "metprev", "]": "metnext", "t": "theme", "m": "mode"}[k]
	case Vim:
		a = map[string]string{"enter": "enter", "esc": "back", "up": "up", "down": "down"}[k]
	}
	if v, ok := vimKeys[k]; ok {
		a = v
	}
	// digits jump straight to a view in every mode except vim (there they'd be counts)
	if n, err := strconv.Atoi(k); err == nil && n >= 1 && n <= nTabs && m.Mode != Vim {
		a = "tab:" + k
	}
	return m.do(a)
}

func (m *Model) do(a string) tea.Cmd {
	switch {
	case a == "":
		return nil
	case a == "quit":
		m.leaf("session closed")
		return tea.Quit
	case a == "?quit":
		m.confirm = "quit"
		return nil
	case strings.HasPrefix(a, "tab:"):
		n, _ := strconv.Atoi(a[4:])
		m.setTab(n - 1)
	case strings.HasPrefix(a, "mode:"):
		n, _ := strconv.Atoi(a[5:])
		m.setMode(Mode(n))
	case a == "tabnext":
		m.setTab(m.Tab + 1)
	case a == "tabprev":
		m.setTab(m.Tab - 1)
	case a == "metnext":
		m.metric = (m.metric + 1) % 6
	case a == "metprev":
		m.metric = (m.metric + 5) % 6
	case a == "theme":
		m.setTheme(m.ThemeI + 1)
	case a == "mode":
		m.setMode(m.Mode + 1)
	case a == "lite":
		m.Lite = !m.Lite
		m.leaf(fmt.Sprintf("lite=%v", m.Lite))
	case a == "palette":
		m.palOn, m.palQ, m.palI = true, "", 0
	case a == "cmd":
		m.cmdOn, m.cmdBuf = true, ""
	case a == "search":
		m.cmdOn, m.cmdBuf = true, "/"
	default:
		m.tabAction(a)
	}
	return nil
}

// per-tab handling of up/down/left/right/enter/toggle/back/first/last
func (m *Model) tabAction(a string) {
	n := m.listLen()
	switch a {
	case "up":
		m.cursor = max(0, m.cursor-1)
	case "down":
		m.cursor = min(max(n-1, 0), m.cursor+1)
	case "first":
		m.cursor = 0
	case "last":
		m.cursor = max(n-1, 0)
	}
	switch m.Tab {
	case TDash, TReactors:
		m.sel = min(m.cursor, len(m.Sim.Reactors)-1)
		if a == "left" {
			m.do("metprev")
		} else if a == "right" {
			m.do("metnext")
		} else if a == "enter" && m.Tab == TDash {
			m.setTab(TReactors)
			m.cursor = m.sel
		}
	case TFiles:
		if a == "enter" {
			f := mockFiles[m.cursor].name
			m.Sim.AddLeaf("✎", "file.open "+f)
			if n := len(m.Sim.Events); n > 0 && m.Sim.Err == nil {
				m.fileOps[f] = m.Sim.Events[n-1]
				m.say(fmt.Sprintf("opened %s → sealed as seq %d, leaves #%d+#%d", f, m.Sim.Events[n-1].Seq, m.Sim.Leaves()-1, m.Sim.Leaves()))
			}
		}
	case TRules:
		if a == "enter" {
			r := m.Sim.Rules[m.cursor]
			m.Sim.AddLeaf("⚙", "rule "+r.ID+" pushed to nodes (signed)")
			m.say("pushed " + r.ID + " to BR-01..04 as switch table")
		}
	case TLedger:
		if a == "enter" {
			ev := m.Sim.Events
			i := len(ev) - 1 - m.cursor
			if i < 0 || i >= len(ev) {
				return
			}
			ok, err := m.Sim.L.VerifyEntry(ev[i].Seq)
			switch {
			case err != nil:
				m.say("✖ proof error: " + err.Error())
			case ok:
				m.say(fmt.Sprintf("✓ seq %d: open + cipher leaves PROVEN against root %s", ev[i].Seq, m.Sim.RootHex()[:12]+"…"))
			default:
				m.say(fmt.Sprintf("✖ seq %d: INCLUSION PROOF FAILED", ev[i].Seq))
			}
		}
	case TEon:
		if a == "enter" && m.eonStep == 3 && m.eonRune < len(m.eonRunes) {
			r := m.eonRunes[m.eonRune]
			m.eonRune++
			m.Sim.AddLeaf("ᚱ", fmt.Sprintf("rune %d → %s · sha256 %s", m.eonRune, r.Bearer, r.Fingerprint()))
			if m.eonRune >= 5 {
				m.eonStep = 4
			}
		} else if a == "enter" && m.eonStep >= 6 {
			m.eonStep, m.eonChars, m.eonRune = 0, 0, 0
		}
	case THaystack:
		m.hsAction(a)
	case TSettings:
		m.settingsAction(a)
	}
}

func (m *Model) listLen() int {
	switch m.Tab {
	case TDash, TReactors:
		return len(m.Sim.Reactors)
	case TFiles:
		return len(mockFiles)
	case TRules:
		return len(m.Sim.Rules)
	case TSettings:
		return len(settingRows)
	case TLedger:
		return len(m.Sim.Events)
	case THaystack:
		if m.hsStep == 1 {
			return 3
		}
	}
	return 0
}

var settingRows = []string{"Mode", "Theme", "Chaff", "Diceware words", "Lite graphics", "PQ signatures (ML-DSA-65)", "Import theme…"}

func (m *Model) settingsAction(a string) {
	d := map[string]int{"left": -1, "right": 1, "enter": 1, "toggle": 1}[a]
	if d == 0 {
		return
	}
	switch m.cursor {
	case 0:
		m.setMode(m.Mode + Mode(d))
	case 1:
		m.setTheme(m.ThemeI + d)
	case 2:
		m.chaff = max(0, min(90, m.chaff+5*d))
		m.leaf(fmt.Sprintf("chaff=%d%%", m.chaff))
	case 3:
		m.dicewords = max(m.minWords, min(8, m.dicewords+d))
		m.leaf(fmt.Sprintf("diceware=%d", m.dicewords))
	case 4:
		m.Lite = !m.Lite
		m.leaf(fmt.Sprintf("lite=%v", m.Lite))
	case 5:
		m.pqSig = !m.pqSig
		m.leaf(fmt.Sprintf("pq_signatures=%v", m.pqSig))
	case 6:
		th, errs := LoadThemes()
		m.Themes = th
		if len(errs) > 0 {
			m.say("⚠ " + strings.Join(errs, "; "))
		} else {
			m.say(fmt.Sprintf("rescanned %s → %d themes", ThemeDir(), len(th)))
		}
	}
}

var needleCounts = []int{100_000, 500_000, 1_000_000, 2_000_000, 4_000_000}

func (m *Model) hsAction(a string) {
	switch a {
	case "enter", "right":
		if m.hsStep < 4 {
			m.hsStep++
			m.leaf(fmt.Sprintf("haystack wizard step %d", m.hsStep+1))
		} else {
			m.hsStep, m.hsProg = 0, 0
		}
	case "back", "left":
		m.hsStep = max(0, m.hsStep-1)
	case "toggle":
		if m.hsStep == 1 {
			switch m.cursor {
			case 0:
				m.hsNeedle = (m.hsNeedle + 1) % len(needleCounts)
			case 1:
				m.hsPin = !m.hsPin
			case 2:
				m.hsOracle = !m.hsOracle
			}
			m.leaf("haystack option changed")
		}
	}
}

func (m *Model) eonTick() {
	if m.Tab != TEon {
		return
	}
	if m.eonRunes == nil || (m.eonStep == 0 && m.eonChars == 0) {
		// demo ceremony: a throwaway 32-byte secret, really split 3-of-5.
		// the fingerprints on screen are the real SHA-256 of each rune.
		secret := make([]byte, 32)
		rand.Read(secret)
		m.eonRunes, _ = sss.Carve(uint32(m.Sim.Eon+1), secret, 3, bearers)
		clear(secret)
	}
	if m.Lite {
		m.eonChars = 999
	} else {
		m.eonChars += 2
	}
	if m.eonChars > 80 && m.tick%8 == 0 && m.eonStep < 3 {
		m.eonStep++
	}
	if m.eonStep >= 4 && m.eonStep < 6 && m.tick%8 == 0 {
		m.eonStep++
		if m.eonStep == 6 {
			m.Sim.AddLeaf("✶", fmt.Sprintf("EON %d sealed · 5 rune fingerprints published", m.Sim.Eon+1))
		}
	}
}

func (m *Model) hsTick() {
	if m.hsStep == 3 && m.hsProg < 1 {
		m.hsProg += 0.013
	}
}

// ── vim command line ────────────────────────────────────────────────────────

func (m *Model) cmdKey(k string) tea.Cmd {
	switch k {
	case "esc":
		m.cmdOn = false
	case "backspace":
		if len(m.cmdBuf) > 0 {
			r := []rune(m.cmdBuf)
			m.cmdBuf = string(r[:len(r)-1])
		}
		if m.cmdBuf == "" {
			m.cmdOn = false
		}
	case "enter":
		m.cmdOn = false
		return m.runCmd(m.cmdBuf)
	default:
		if len([]rune(k)) == 1 {
			m.cmdBuf += k
		} else if k == "space" {
			m.cmdBuf += " "
		}
	}
	return nil
}

var paletteCmds = []string{
	"mode boomer", "mode guided", "mode normal", "mode pro", "mode vim",
	"theme templeos", "theme dos", "theme falloutnv", "theme fallout4", "theme matrix",
	"lite", "ceremony", "haystack", "ledger", "files", "rules", "reactors", "dash", "settings", "q",
}

func (m *Model) runCmd(c string) tea.Cmd {
	c = strings.TrimSpace(c)
	if strings.HasPrefix(c, "/") {
		m.search = c[1:]
		m.say("search: " + m.search)
		return nil
	}
	c = strings.TrimPrefix(c, ":")
	f := strings.Fields(c)
	if len(f) == 0 {
		return nil
	}
	m.leaf("cmd :" + c)
	switch f[0] {
	case "q", "q!", "wq", "x", "quit":
		return tea.Quit
	case "w":
		m.say("written. (it was already in the ledger, it's always in the ledger)")
	case "mode":
		if len(f) > 1 {
			for i, n := range []string{"boomer", "guided", "normal", "pro", "vim"} {
				if strings.HasPrefix(n, strings.ToLower(f[1])) {
					m.setMode(Mode(i))
				}
			}
		}
	case "theme", "colo", "colorscheme":
		if len(f) > 1 {
			for i, t := range m.Themes {
				if strings.EqualFold(t.Name, f[1]) {
					m.setTheme(i)
				}
			}
		}
	case "lite":
		m.do("lite")
	case "e", "edit":
		m.setTab(TFiles)
		if len(f) > 1 {
			for i, mf := range mockFiles {
				if strings.Contains(mf.name, f[1]) {
					m.cursor = i
					m.tabAction("enter")
				}
			}
		}
	case "ceremony", "eon":
		m.setTab(TEon)
	default:
		for i, n := range tabNames {
			if strings.EqualFold(n, f[0]) || strings.EqualFold(n[:min(3, len(n))], f[0]) {
				m.setTab(i)
				return nil
			}
		}
		m.say("E492: Not an editor command: " + c)
	}
	return nil
}

func (m *Model) palMatches() []string {
	var out []string
	for _, c := range paletteCmds {
		if strings.Contains(c, strings.ToLower(m.palQ)) {
			out = append(out, c)
		}
	}
	return out
}

func (m *Model) palKey(k string) tea.Cmd {
	ms := m.palMatches()
	switch k {
	case "esc", "ctrl+p":
		m.palOn = false
	case "up":
		m.palI = max(0, m.palI-1)
	case "down":
		m.palI = min(len(ms)-1, m.palI+1)
	case "backspace":
		if r := []rune(m.palQ); len(r) > 0 {
			m.palQ = string(r[:len(r)-1])
		}
		m.palI = 0
	case "enter":
		m.palOn = false
		if m.palI < len(ms) {
			return m.runCmd(ms[m.palI])
		}
	default:
		if len([]rune(k)) == 1 {
			m.palQ += k
			m.palI = 0
		}
	}
	return nil
}

// ── mouse ───────────────────────────────────────────────────────────────────

type zone struct {
	x0, x1, y int
	act       string
}

func (m *Model) mouse(e tea.MouseMsg) tea.Cmd {
	if e.Button == tea.MouseButtonWheelUp {
		return m.do("up")
	}
	if e.Button == tea.MouseButtonWheelDown {
		return m.do("down")
	}
	if e.Action != tea.MouseActionPress || e.Button != tea.MouseButtonLeft {
		return nil
	}
	if m.Mode == Vim {
		return nil // real ones don't use the mouse
	}
	e.X -= m.edgeW
	for _, z := range m.zones() {
		if e.Y == z.y && e.X >= z.x0 && e.X < z.x1 {
			cmd := m.do(z.act)
			m.save()
			return cmd
		}
	}
	return nil
}
