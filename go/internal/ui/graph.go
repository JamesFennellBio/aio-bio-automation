package ui

// braille plotter + sparklines. no ntcharts, no asciigraph, we have dots at home.
// each cell = 2x4 dots. bit layout per unicode braille block:
//   1 4
//   2 5
//   3 6
//   7 8

import (
	"fmt"
	"math"
	"strings"
)

var brailleBit = [4][2]rune{{0x01, 0x08}, {0x02, 0x10}, {0x04, 0x20}, {0x40, 0x80}}

type Plot struct {
	Data      []float64
	Lo, Hi    float64 // 0,0 = autoscale
	Threshold float64 // NaN = none
	ThreshLbl string
	Unit      string
}

// Render a W×H cell plot with a y axis gutter. W/H include gutter + x axis row.
func (s Sty) Plot(p Plot, w, h int, lite bool) Lines {
	const gut = 6
	pw, ph := w-gut, h-1
	if pw < 4 || ph < 2 {
		return Lines{s.Dim.Render("·plot too small·")}
	}
	data := p.Data
	lo, hi := p.Lo, p.Hi
	if lo == hi {
		lo, hi = math.Inf(1), math.Inf(-1)
		for _, v := range data {
			lo, hi = math.Min(lo, v), math.Max(hi, v)
		}
		if math.IsInf(lo, 0) {
			lo, hi = 0, 1
		}
		pad := (hi - lo) * 0.15
		if pad == 0 {
			pad = 1
		}
		lo, hi = lo-pad, hi+pad
	}
	// lite mode: no braille, just block columns. cheaper to stare at on a 486
	if lite {
		return s.blockPlot(data, lo, hi, pw, ph, gut)
	}
	dw, dh := pw*2, ph*4
	if len(data) > dw {
		data = data[len(data)-dw:]
	}
	grid := make([][]rune, ph)
	for i := range grid {
		grid[i] = make([]rune, pw)
	}
	ydot := func(v float64) int {
		f := (v - lo) / (hi - lo)
		y := int(math.Round((1 - f) * float64(dh-1)))
		return max(0, min(dh-1, y))
	}
	set := func(x, y int) { grid[y/4][x/2] |= brailleBit[y%4][x%2] }
	off := dw - len(data)
	prev := -1
	for i, v := range data {
		x := off + i
		y := ydot(v)
		set(x, y)
		if prev >= 0 { // fill vertical gaps so steep lines dont become dust
			a, b := min(prev, y), max(prev, y)
			for yy := a; yy <= b; yy++ {
				set(x, yy)
			}
		}
		prev = y
	}
	threshRow := -1
	if !math.IsNaN(p.Threshold) && p.Threshold > lo && p.Threshold < hi {
		threshRow = ydot(p.Threshold) / 4
	}
	out := Lines{}
	for r := 0; r < ph; r++ {
		label := ""
		if r == 0 || r == ph-1 || r == ph/2 || r == threshRow {
			v := hi - (hi-lo)*(float64(r*4)+1.5)/float64(dh)
			if r == threshRow {
				v = p.Threshold
			}
			label = fmt.Sprintf("%5.4g", v)
		}
		axis := "│"
		if label != "" {
			axis = "┤"
		}
		var sb strings.Builder
		for c, cell := range grid[r] {
			switch {
			case cell != 0:
				sb.WriteString(s.Graph.Render(string(0x2800 + cell)))
			case r == threshRow && c%2 == 0:
				sb.WriteString(s.Warn.Render("╌"))
			default:
				sb.WriteString(s.Base.Render(" "))
			}
		}
		lbl := s.Dim.Render(fmt.Sprintf("%5s", label))
		if r == threshRow {
			lbl = s.Warn.Render(fmt.Sprintf("%5s", label))
		}
		out = append(out, lbl+s.Bord.Render(axis)+sb.String())
	}
	// x axis
	ax := strings.Repeat("─", pw)
	axr := []rune(ax)
	for i := 0; i < pw; i += max(1, pw/5) {
		axr[i] = '┬'
	}
	out = append(out, s.blank(5)+s.Bord.Render("└"+string(axr)))
	return out
}

func (s Sty) blockPlot(data []float64, lo, hi float64, pw, ph, gut int) Lines {
	if len(data) > pw {
		data = data[len(data)-pw:]
	}
	off := pw - len(data)
	out := Lines{}
	for r := 0; r < ph; r++ {
		var sb strings.Builder
		sb.WriteString(s.blank(gut-1) + s.Bord.Render("|"))
		for c := 0; c < pw; c++ {
			i := c - off
			if i < 0 {
				sb.WriteString(s.Base.Render(" "))
				continue
			}
			f := (data[i] - lo) / (hi - lo)
			if int((1-f)*float64(ph)) <= r {
				sb.WriteString(s.Graph.Render("#"))
			} else {
				sb.WriteString(s.Base.Render(" "))
			}
		}
		out = append(out, sb.String())
	}
	out = append(out, s.blank(gut-1)+s.Bord.Render("+"+strings.Repeat("-", pw)))
	return out
}

var sparkRunes = []rune("▁▂▃▄▅▆▇█")

func Spark(data []float64, n int) string {
	if len(data) > n {
		data = data[len(data)-n:]
	}
	if len(data) == 0 {
		return strings.Repeat("·", n)
	}
	lo, hi := data[0], data[0]
	for _, v := range data {
		lo, hi = math.Min(lo, v), math.Max(hi, v)
	}
	var sb strings.Builder
	for i := 0; i < n-len(data); i++ {
		sb.WriteRune(' ')
	}
	for _, v := range data {
		i := 0
		if hi > lo {
			i = int((v - lo) / (hi - lo) * float64(len(sparkRunes)-1))
		}
		sb.WriteRune(sparkRunes[i])
	}
	return sb.String()
}
