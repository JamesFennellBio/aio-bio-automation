package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/crypto/sss"
	"qslims/internal/eon"
	"qslims/internal/tty"
	"qslims/internal/ui"
)

type cfg struct {
	eon          uint32
	name         string
	k            int
	bearers      []string
	out          string
	allowNetwork bool
	netUp        []string
	host         string
}

func ceremony(args []string) error {
	fs := flag.NewFlagSet("ceremony", flag.ExitOnError)
	eonN := fs.Uint("eon", 0, "eon number (required, > 0)")
	name := fs.String("name", "", "the eon's name, e.g. \"The Long Sand\"")
	k := fs.Int("k", 3, "threshold: runes needed to recover")
	bearers := fs.String("bearers", "", "comma-separated bearer names, one rune each (required)")
	out := fs.String("out", "", "directory to write rune files + the public manifest (required)")
	allowNet := fs.Bool("allow-network", false, "TESTING ONLY: hold a ceremony on a networked machine (recorded in the manifest)")
	fs.Parse(args)

	c := cfg{eon: uint32(*eonN), name: *name, k: *k, out: *out, allowNetwork: *allowNet}
	for _, b := range strings.Split(*bearers, ",") {
		if b = strings.TrimSpace(b); b != "" {
			c.bearers = append(c.bearers, b)
		}
	}
	switch {
	case c.eon == 0 || c.out == "" || len(c.bearers) == 0:
		return fmt.Errorf("need -eon, -bearers and -out (see qslims-altar ceremony -h)")
	case c.k < 2 || c.k > len(c.bearers):
		return fmt.Errorf("threshold -k %d must be between 2 and the number of bearers (%d)", c.k, len(c.bearers))
	}
	up, err := eon.NetworkUp()
	if err != nil {
		return err
	}
	c.netUp = up
	if len(up) > 0 && !c.allowNetwork {
		return fmt.Errorf("THE ALTAR IS NOT AIRGAPPED: interfaces up: %s\n  bring them down (or unplug), then begin again", strings.Join(up, ", "))
	}
	if err := os.MkdirAll(c.out, 0o700); err != nil {
		return err
	}
	manifestPath := filepath.Join(c.out, fmt.Sprintf("eon-%d.public.json", c.eon))
	if _, err := os.Stat(manifestPath); err == nil {
		return fmt.Errorf("%s already exists: EON %d has already been held", manifestPath, c.eon)
	}
	c.host, _ = os.Hostname()

	opts, cleanup := tty.Options(false) // no mouse at the Altar. deliberate hands only.
	defer cleanup()
	m := &altar{c: c, s: ui.NewSty(ui.Builtin[0]), started: time.Now()}
	_, err = tea.NewProgram(m, opts...).Run()
	if len(m.runes) > 0 { // aborted mid-ceremony: never leave shares in memory
		eon.Wipe(m.runes)
	}
	if err == nil && m.err != nil {
		err = m.err
	}
	if m.step == stSealed {
		fmt.Printf("✶ EON %d %q sealed. manifest: %s\n", c.eon, c.name, manifestPath)
	} else if m.step > stWitness {
		fmt.Println("✖ ceremony abandoned. rune files already written remain in", c.out, "— destroy them.")
	}
	return err
}

type step int

const (
	stWitness step = iota
	stEntropy
	stForged
	stRunes
	stPublished
	stSealed
)

type altar struct {
	c        cfg
	s        ui.Sty
	w, h     int
	tick     int
	started  time.Time
	step     step
	dice     []byte
	manifest *eon.Manifest
	runes    []sss.Rune
	handed   int
	written  []string
	err      error
}

type tickMsg struct{}

func (a *altar) Init() tea.Cmd { return tick() }

func tick() tea.Cmd {
	return tea.Tick(120*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} })
}

var quote = "\"The key that is born tonight will outlive the hands that hold its runes.\""

func (a *altar) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.w, a.h = msg.Width, msg.Height
	case tickMsg:
		a.tick++
		return a, tick()
	case tea.KeyMsg:
		k := msg.String()
		if k == "ctrl+c" {
			return a, tea.Quit
		}
		// the opening words are read in full before anything can happen
		if a.tick*2 < len([]rune(quote)) {
			return a, nil
		}
		return a, a.key(k, msg)
	}
	return a, nil
}

func (a *altar) key(k string, msg tea.KeyMsg) tea.Cmd {
	switch a.step {
	case stWitness:
		if k == "enter" {
			a.step = stEntropy
		}
	case stEntropy:
		switch {
		case k == "backspace" && len(a.dice) > 0:
			a.dice = a.dice[:len(a.dice)-1]
		case k == "enter":
			a.forge()
		case msg.Type == tea.KeyRunes:
			for _, r := range msg.Runes {
				if r >= '1' && r <= '6' {
					a.dice = append(a.dice, byte(r))
				}
			}
		}
	case stForged:
		if k == "enter" {
			a.step = stRunes
			a.writeRune()
		}
	case stRunes:
		if k == "enter" && a.err == nil {
			a.handed++
			if a.handed < len(a.runes) {
				a.writeRune()
			} else {
				a.publish()
			}
		}
	case stPublished:
		if k == "enter" {
			eon.Wipe(a.runes)
			a.runes = nil
			a.step = stSealed
		}
	case stSealed:
		if k == "q" || k == "enter" {
			return tea.Quit
		}
	}
	return nil
}

func (a *altar) forge() {
	desc := "os-csprng"
	if len(a.dice) > 0 {
		desc += fmt.Sprintf(" + %d dice", len(a.dice))
	}
	if len(a.c.netUp) > 0 {
		desc += " · NETWORK WAS UP: " + strings.Join(a.c.netUp, ",")
	}
	m, runes, err := eon.Forge(a.c.eon, a.c.name, a.c.k, a.c.bearers, a.dice, a.c.host, len(a.c.netUp) == 0, desc)
	clear(a.dice)
	if err != nil {
		a.err = err
		return
	}
	a.manifest, a.runes = m, runes
	a.step = stForged
}

var unsafeName = regexp.MustCompile(`[^a-z0-9]+`)

func (a *altar) writeRune() {
	r := a.runes[a.handed]
	slug := strings.Trim(unsafeName.ReplaceAllString(strings.ToLower(r.Bearer), "-"), "-")
	path := filepath.Join(a.c.out, fmt.Sprintf("eon-%d-rune-%d-%s.txt", a.c.eon, a.handed+1, slug))
	body := fmt.Sprintf(`Q-SLIMS · RUNE OF EON %d %q
bearer: %s · rune %d of %d · any %d recover the eon key
sha256: %s   (check it: qslims-altar verify -manifest eon-%d.public.json <this file>)

%s

KEEP THIS OFFLINE. Losing one rune is survivable; leaking %d is not.
`, a.c.eon, a.c.name, r.Bearer, a.handed+1, len(a.runes), a.c.k, r.Fingerprint(), a.c.eon, r.Text(), a.c.k)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		a.err = err
		return
	}
	a.written = append(a.written, path)
}

func (a *altar) publish() {
	p := filepath.Join(a.c.out, fmt.Sprintf("eon-%d.public.json", a.c.eon))
	if err := a.manifest.Save(p); err != nil {
		a.err = err
		return
	}
	a.step = stPublished
}

// ── view ────────────────────────────────────────────────────────────────────

var dieFace = []string{"⚀", "⚁", "⚂", "⚃", "⚄", "⚅"}

func (a *altar) View() string {
	s := a.s
	if a.w == 0 {
		return ""
	}
	bw := min(a.w-2, 96)
	in := bw - 2
	qr := []rune(quote)
	shown := string(qr[:min(len(qr), a.tick*2)])
	body := ui.Lines{"", s.Center(s.Rune.Render(shown), in), ""}
	head := fmt.Sprintf("EON %d %q  ·  threshold ⟨ %d of %d ⟩  ·  Altar %s ", a.c.eon, a.c.name, a.c.k, len(a.c.bearers), a.c.host)
	gap := s.Ok.Render("(AIRGAPPED ✓)")
	if len(a.c.netUp) > 0 {
		gap = s.Err.Render("(NOT AIRGAPPED: " + strings.Join(a.c.netUp, ",") + ")")
	}
	body = append(body, s.Center(s.Bold.Render(head)+gap, in), "")

	steps := []string{"Witnesses assembled", "Entropy gathered (OS CSPRNG ⊕ dice)", "PK_EON forged (ML-KEM-768 + X25519)",
		"Runes carved and handed over (Shamir GF(2⁸))", "Manifest published (PK_EON + rune fingerprints)", "Secrets destroyed (memory wiped)"}
	num := []string{"①", "②", "③", "④", "⑤", "⑥"}
	for i, st := range steps {
		mark := s.Dim.Render("·")
		switch {
		case step(i) < a.step || a.step == stSealed:
			mark = s.Ok.Render("✓")
		case step(i) == a.step:
			mark = s.Warn.Render([]string{"◐", "◓", "◑", "◒"}[a.tick/3%4])
		}
		lbl := fmt.Sprintf("   %s %s ", num[i], st)
		body = append(body, s.Base.Render(lbl)+s.Dim.Render(strings.Repeat(".", max(2, in-ui.W(lbl)-6)))+s.Base.Render(" ")+mark)
	}
	body = append(body, "")
	call := func(lines ...string) {
		var bl ui.Lines
		for _, l := range lines {
			bl = append(bl, s.Center(l, 64))
		}
		for _, l := range s.Box(ui.Thick, "", "", bl, 66, len(bl)+2) {
			body = append(body, s.Center(l, in))
		}
	}
	switch a.step {
	case stWitness:
		for _, b := range a.c.bearers {
			body = append(body, s.Base.Render("        ᚱ  ")+s.Bold.Render(b))
		}
		body = append(body, "")
		call(s.Warn.Render("⚠ ALL BEARERS AND WITNESSES MUST BE PRESENT"), s.Base.Render("[ ENTER ] when the room is assembled"))
	case stEntropy:
		var faces strings.Builder
		for i, d := range a.dice {
			if i > 0 && i%32 == 0 {
				faces.WriteString(" ")
			}
			faces.WriteString(dieFace[d-'1'])
		}
		bits := float64(len(a.dice)) * 2.585
		body = append(body, s.Base.Render("   roll real dice; type each result (1–6). they are MIXED with the OS generator,"),
			s.Base.Render("   so dice can only add entropy, never weaken it."), "",
			s.Center(s.Rune.Render(faces.String()), in),
			s.Center(s.Dim.Render(fmt.Sprintf("%d rolls · ≈ %.0f bits from dice", len(a.dice), bits)), in), "")
		call(s.Base.Render("[ ENTER ] forge the key  ·  ⌫ undo last roll"))
	case stForged:
		body = append(body, s.Center(s.Base.Render("PK_EON id  ")+s.Rune.Render(a.manifest.KeyID), in), "")
		call(s.Warn.Render(fmt.Sprintf("%d RUNES WILL NOW BE CARVED, ONE PER BEARER", len(a.runes))), s.Base.Render("[ ENTER ] begin"))
	case stRunes:
		for i, r := range a.runes {
			fp := r.Fingerprint()
			line := s.Rune.Render(fmt.Sprintf("        ᚱ rune %d", i+1)) + s.Base.Render(fmt.Sprintf(" → %-14s sha256 %s…%s  ", r.Bearer, fp[:4], fp[60:]))
			switch {
			case i < a.handed:
				line += s.Ok.Render("✓ received")
			case i == a.handed:
				line += s.Warn.Render("◆ handing over")
			default:
				line += s.Dim.Render("waiting")
			}
			body = append(body, line)
		}
		body = append(body, "")
		if a.handed < len(a.written) {
			body = append(body, s.Center(s.Dim.Render("written: "+filepath.Base(a.written[a.handed])), in))
		}
		call(s.Warn.Render(fmt.Sprintf("⚠ HAND RUNE %d TO %s", a.handed+1, strings.ToUpper(a.runes[a.handed].Bearer))),
			s.Base.Render("move the file to their own media · [ ENTER ] when received"))
	case stPublished:
		body = append(body, s.Center(s.Base.Render("published: ")+s.Bold.Render(fmt.Sprintf("eon-%d.public.json", a.c.eon)), in),
			s.Center(s.Dim.Render("PK_EON + every rune fingerprint. give it to the server; it is not secret."), in), "")
		call(s.Warn.Render("THE KEY WILL NOW BE DESTROYED"), s.Base.Render("[ ENTER ] wipe every secret from this Altar's memory"))
	case stSealed:
		call(s.Rune.Render("✶ THE EON IS SEALED ✶"), s.Dim.Render(fmt.Sprintf("held in %s · [ ENTER ] leave the Altar", time.Since(a.started).Truncate(time.Second))))
	}
	if a.err != nil {
		body = append(body, "", s.Center(s.Err.Render("✖ "+a.err.Error()), in))
	}
	box := s.Box(ui.Thick, s.Rune.Render(" ✶ THE EON CEREMONY ✶ "), "", body, bw, min(a.h, len(body)+2))
	var out []string
	top := max(0, (a.h-len(box))/2)
	for i := 0; i < a.h; i++ {
		l := ""
		if j := i - top; j >= 0 && j < len(box) {
			l = box[j]
		}
		out = append(out, s.Center(l, a.w))
	}
	return strings.Join(out, "\n")
}
