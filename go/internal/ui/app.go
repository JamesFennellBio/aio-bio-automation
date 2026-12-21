package ui

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/eon"
	"qslims/internal/haystack"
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
	TLink
	TSettings
	nTabs
)

var tabNames = []string{"DASH", "REACTORS", "RULES", "FILES", "LEDGER", "EON", "HAYSTACK", "LINK", "SETTINGS"}
var tabBoomer = []string{"Overview", "Bioreactors", "Rules", "Files", "History log", "Key ceremony", "Recovery drive", "Server link", "Settings"}
var tabHotkey = []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"} // pro mode: digits (letters now belong to vim)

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
	cursor    int      // generic list cursor per tab (files/rules/settings)
	local     []string // buffered local notes, coalesced into one ui.local entry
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

	// haystack (real drives via internal/haystack)
	hsStep, hsNeedle int
	hsPin, hsOracle  bool
	hsDir, hsPIN     string
	hsCreated        haystack.Created
	hsSecretFP       string
	hsErr            string
	hsProgress       hsProgressState
	hsJob            *hsJob
	hsCancel         func()
	hsRun            int
	hsCfgOverride    *haystack.Config // tests only: tiny config

	// haystack recovery (R2-2)
	hsRecover              bool
	rcStep                 int
	rcDir, rcNeedle, rcPIN string
	rcOut, rcErr, rcFP     string
	rcSecret               []byte
	rcDrive                *haystack.Drive
	rcProgress             hsProgressState
	rcJob                  *rcJob
	rcCancel               func()
	rcRun                  int

	docCache    map[string]docPrev // rendered previews, keyed by content hash
	secret      *secretPrompt      // masked passphrase entry
	reveal      string             // a generated passphrase, shown once
	revealTitle string
	revealHead  string
	revealNote  string
	busy        string // a KDF is running in the background
	diceEx      string // settings: example passphrase (never stored)
	diceExN     int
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
		Sim: sim, Themes: th, docCache: map[string]docPrev{}, Mode: Normal, Lite: lite, statePath: statePath,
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
	if m.Sim != nil {
		m.Sim.BeforeAppend = m.flushLocal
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

func (m *Model) Init() tea.Cmd { return doTick() }

// ── update ──────────────────────────────────────────────────────────────────

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	defer m.flushLocal()
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.termW, m.h = msg.Width, msg.Height
		m.relayout()
	case tickMsg:
		m.tick++
		m.flushLocal()
		m.Sim.Tick()
		if m.Sim.Err != nil {
			m.say("✖ ledger: " + m.Sim.Err.Error())
			m.Sim.Err = nil
		}
		m.Sim.Chaff = m.chaff
		m.Sim.PQ = m.pqSig
		m.hsTick()
		return m, doTick()
	case editedMsg:
		m.edited(msg)
		return m, nil
	case slotDoneMsg, unlockMsg:
		m.vaultMsg(msg)
		return m, nil
	case hsDoneMsg:
		return m, m.hsDone(msg)
	case rcDoneMsg:
		return m, m.rcDone(msg)
	case tea.MouseMsg:
		return m, m.mouse(msg)
	case tea.KeyMsg:
		if m.secret != nil { // whole message, unsplit: pasted passphrases arrive intact
			return m, m.secretKey(msg)
		}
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
	if m.reveal != "" && m.busy == "" {
		if k == "enter" {
			m.reveal = "" // strings can't be wiped in Go; dropping the only reference is the best we get
			m.revealTitle, m.revealHead, m.revealNote = "", "", ""
			m.say("good. keep it somewhere that isn't this computer.")
		}
		return nil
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
			case n >= 1 && n <= 8: // F1–F8 views; SETTINGS stays on Tab / :settings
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
	if a == "" {
		a = tabKeys[m.Tab][k]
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
		m.flushLocal()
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
	case strings.HasPrefix(a, "file:"), strings.HasPrefix(a, "rule:"), strings.HasPrefix(a, "reactor:"), strings.HasPrefix(a, "slot:"), strings.HasPrefix(a, "haystack:"):
		return m.realAction(a)
	default:
		return m.tabAction(a)
	}
	return nil
}

// per-tab handling of up/down/left/right/enter/toggle/back/first/last
func (m *Model) tabAction(a string) tea.Cmd {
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
		} else if a == "enter" && m.Tab == TReactors {
			return m.realAction("reactor:clear")
		}
	case TFiles:
		if a == "enter" {
			return m.realAction("file:edit")
		}
	case TRules:
		if a == "enter" {
			return m.realAction("rule:push")
		}
	case TLedger:
		if a == "enter" {
			ev := m.Sim.Events
			i := len(ev) - 1 - m.cursor
			if i < 0 || i >= len(ev) {
				return nil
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
		if a == "enter" {
			if m.Sim.ManPath == "" {
				m.say("no manifest: hold the ceremony with qslims-altar first")
			} else if _, err := eon.Load(m.Sim.ManPath); err != nil {
				m.say("✖ " + err.Error())
			} else {
				m.say("✓ manifest intact: pk_eon_id matches pk_eon · " + m.Sim.ManPath)
			}
		}
	case THaystack:
		return m.hsAction(a)
	case TLink:
		if a == "enter" {
			if m.Sim.Net().Joined {
				m.Sim.Reconnect()
				m.say("☍ reconnecting now")
			} else {
				m.say("not joined: see the LINK view for how")
			}
		}
	case TSettings:
		m.settingsAction(a)
	}
	return nil
}

func (m *Model) listLen() int {
	switch m.Tab {
	case TDash, TReactors:
		return len(m.Sim.Reactors)
	case TFiles:
		return len(m.Sim.Docs)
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

func (m *Model) hsAction(a string) tea.Cmd {
	if m.hsRecover {
		return m.rcAction(a)
	}
	switch a {
	case "enter", "right":
		switch m.hsStep {
		case 0, 1:
			if m.hsStep == 1 && m.hsPin && m.hsPIN == "" {
				m.askSecret("3-digit PIN for the Haystack (Esc cancels)", false, func(b []byte) tea.Cmd {
					defer clear(b)
					pin := string(b)
					if pin == "" || haystack.ValidatePIN(pin) != nil {
						m.say("✖ PIN must be exactly 3 digits")
						m.hsStep = 1
						return nil
					}
					m.hsPIN = pin
					m.hsStep = 2
					m.leaf("haystack wizard step 3")
					return nil
				})
				return nil
			}
			m.hsStep++
			m.leaf(fmt.Sprintf("haystack wizard step %d", m.hsStep+1))
		case 2:
			m.hsStep = 3
			m.leaf("haystack wizard step 4")
			return m.hsStart()
		case 3:
			if m.hsErr == "" {
				m.say("haystack is forging… wait (⌫ cancels)")
			}
		case 4:
			m.hsStep, m.hsCreated, m.hsErr = 0, haystack.Created{}, ""
			m.hsPin, m.hsPIN = false, ""
		}
	case "back", "left":
		if m.hsStep == 3 {
			m.hsCancelRun()
			m.hsProgress = hsProgressState{}
			m.hsErr = ""
		}
		m.hsStep = max(0, m.hsStep-1)
	case "toggle":
		if m.hsStep == 1 {
			switch m.cursor {
			case 0:
				m.hsNeedle = (m.hsNeedle + 1) % len(haystack.StandardNeedleCounts)
			case 1:
				m.hsPin = !m.hsPin
				if !m.hsPin {
					m.hsPIN = ""
				}
			case 2:
				m.hsOracle = !m.hsOracle
			}
			m.leaf("haystack option changed")
		}
	}
	return nil
}

func (m *Model) hsTick() {
	if m.hsStep == 3 && m.hsJob != nil {
		m.hsProgress = m.hsJob.snapshot()
	}
	if m.hsRecover && m.rcStep == 4 && m.rcJob != nil {
		m.rcProgress = m.rcJob.snapshot()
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
	"lite", "push", "new ", "eon", "haystack", "ledger", "files", "rules", "reactors", "dash", "settings", "q",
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
	logc := c
	if f := strings.Fields(c); len(f) > 3 && f[0] == "haystack" && (f[1] == "recover" || f[1] == "rec") {
		logc = strings.Join(f[:3], " ") + " …" // never log the needle or PIN
	}
	m.leaf("cmd :" + logc)
	if cmd, ok := m.realCmd(f, c); ok {
		return cmd
	}
	if cmd, ok := m.vaultCmd(f); ok {
		return cmd
	}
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
