package ui

// themes. json on disk, builtins below. no toml, no yaml, stdlib only.
// drop a *.json in ~/.config/qslims/themes/ and it shows up in SETTINGS.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

type Theme struct {
	Name   string `json:"name"`
	Bg     string `json:"bg"`      // the parchment
	Fg     string `json:"fg"`      // the ink
	Dim    string `json:"dim"`     // faded ink
	Accent string `json:"accent"`  // headings / selected
	Border string `json:"border"`  // harsh lines
	Ok     string `json:"ok"`      // ✓
	Warn   string `json:"warn"`    // ⚠
	Err    string `json:"err"`     // ✖
	SelFg  string `json:"sel_fg"`  // inverted selection
	SelBg  string `json:"sel_bg"`  //
	Graph  string `json:"graph"`   // braille ink
	Rune   string `json:"rune"`    // eon ceremony gold-ish
	Shadow string `json:"shadow"`  // optional drop-shadow glyph colour
	Gold   string `json:"gold"`    // ornaments, active pills, key hints (default: accent)
	PillFg string `json:"pill_fg"` // text on a gold pill (default: bg)
	Edge   string `json:"edge"`    // paper-grain colour for the screen edges ("" = none)
}

var Builtin = []Theme{
	{ // default. aged parchment, navy ink, gold leaf. Terry would approve (we hope)
		Name: "templeos", Bg: "#F1E4C3", Fg: "#1C2E6B", Dim: "#77705E", Accent: "#8A6508",
		Border: "#24357A", Ok: "#2E6B2E", Warn: "#A8520A", Err: "#9E1F14",
		SelFg: "#F6DC86", SelBg: "#1C2E6B", Graph: "#6B3A8C", Rune: "#8A6508", Shadow: "#D9C79D",
		Gold: "#B8860B", PillFg: "#1C2E6B", Edge: "#D8C496",
	},
	{
		Name: "dos", Bg: "#0000AA", Fg: "#AAAAAA", Dim: "#5555FF", Accent: "#FFFF55",
		Border: "#FFFFFF", Ok: "#55FF55", Warn: "#FFFF55", Err: "#FF5555",
		SelFg: "#000000", SelBg: "#00AAAA", Graph: "#55FFFF", Rune: "#FFFF55", Shadow: "#000000",
	},
	{
		Name: "falloutnv", Bg: "#0B0A05", Fg: "#FFB642", Dim: "#8A6020", Accent: "#FFD27F",
		Border: "#FFB642", Ok: "#FFD27F", Warn: "#FF8C1A", Err: "#FF4B1F",
		SelFg: "#0B0A05", SelBg: "#FFB642", Graph: "#FFC966", Rune: "#FFE0A0", Shadow: "#2A2010",
	},
	{
		Name: "fallout4", Bg: "#031A0B", Fg: "#1AFF80", Dim: "#0E8F48", Accent: "#B4FFD4",
		Border: "#1AFF80", Ok: "#1AFF80", Warn: "#D8FF4A", Err: "#FF5A4A",
		SelFg: "#031A0B", SelBg: "#1AFF80", Graph: "#7CFFB8", Rune: "#E0FFE8", Shadow: "#05301A",
	},
	{
		Name: "matrix", Bg: "#000000", Fg: "#00FF41", Dim: "#008F11", Accent: "#C8FFC8",
		Border: "#00FF41", Ok: "#00FF41", Warn: "#AFFF00", Err: "#FF003C",
		SelFg: "#000000", SelBg: "#00FF41", Graph: "#00FF41", Rune: "#FFFFFF", Shadow: "#003B00",
	},
}

func ThemeDir() string {
	if d := os.Getenv("QSLIMS_THEME_DIR"); d != "" {
		return d
	}
	h, _ := os.UserConfigDir()
	return filepath.Join(h, "qslims", "themes")
}

// LoadThemes = builtins + whatever json is lying around. bad json is skipped
// (and reported back so the UI can whine about it instead of crashing at 2am)
func LoadThemes() ([]Theme, []string) {
	out := append([]Theme{}, Builtin...)
	var errs []string
	files, _ := filepath.Glob(filepath.Join(ThemeDir(), "*.json"))
	sort.Strings(files)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			errs = append(errs, f+": "+err.Error())
			continue
		}
		t := Builtin[0] // start from default so missing keys dont go black-on-black
		t.Name = ""
		if err := json.Unmarshal(b, &t); err != nil {
			errs = append(errs, filepath.Base(f)+": "+err.Error())
			continue
		}
		if t.Name == "" {
			t.Name = strings.TrimSuffix(filepath.Base(f), ".json")
		}
		out = append(out, t)
	}
	return out, errs
}

// Sty = every style we use, all carrying the bg so nothing punches holes in the parchment
type Sty struct {
	T                                      Theme
	Base, Dim, Acc, Bord, Ok, Warn, Err    lipgloss.Style
	Sel, Graph, Rune, Bold, Shadow, Banner lipgloss.Style
	Gold, Key, Pill, Grain, Frame          lipgloss.Style
}

func NewSty(t Theme) Sty {
	c := func(h string) lipgloss.Color { return lipgloss.Color(h) }
	b := lipgloss.NewStyle().Background(c(t.Bg)).Foreground(c(t.Fg))
	gold := t.Gold
	if gold == "" {
		gold = t.Accent
	}
	pillFg := t.PillFg
	if pillFg == "" {
		pillFg = t.Bg
	}
	edge := t.Edge
	if edge == "" {
		edge = t.Bg
	}
	return Sty{
		Gold:   b.Foreground(c(gold)),
		Frame:  b.Foreground(c(gold)).Bold(true),
		Key:    b.Foreground(c(t.Accent)).Bold(true),
		Pill:   lipgloss.NewStyle().Background(c(gold)).Foreground(c(pillFg)).Bold(true),
		Grain:  b.Foreground(c(edge)),
		T:      t,
		Base:   b,
		Dim:    b.Foreground(c(t.Dim)),
		Acc:    b.Foreground(c(t.Accent)).Bold(true),
		Bord:   b.Foreground(c(t.Border)),
		Ok:     b.Foreground(c(t.Ok)),
		Warn:   b.Foreground(c(t.Warn)).Bold(true),
		Err:    b.Foreground(c(t.Err)).Bold(true),
		Sel:    lipgloss.NewStyle().Background(c(t.SelBg)).Foreground(c(t.SelFg)).Bold(true),
		Graph:  b.Foreground(c(t.Graph)),
		Rune:   b.Foreground(c(t.Rune)).Bold(true),
		Bold:   b.Bold(true),
		Shadow: b.Foreground(c(t.Shadow)),
		Banner: lipgloss.NewStyle().Background(c(t.Border)).Foreground(c(t.Bg)).Bold(true),
	}
}
