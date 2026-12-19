package ui

// hand rolled boxes. lipgloss borders are nice but we want ╡TITLES╞ jammed
// into the frame like it's 1994, and exact-width rows so columns just concat.

import (
	"strings"

	"github.com/charmbracelet/x/ansi"
)

type Lines []string

func W(s string) int { return ansi.StringWidth(s) }

// fit pads/truncates an already-styled line to exactly n cells, padding with bg spaces
func (s Sty) fit(line string, n int) string {
	if n <= 0 {
		return ""
	}
	w := W(line)
	if w > n {
		line = ansi.Truncate(line, n-1, "") + s.Dim.Render("…")
		w = W(line)
	}
	if w < n {
		line += s.Base.Render(strings.Repeat(" ", n-w))
	}
	return line
}

func (s Sty) center(line string, n int) string {
	w := W(line)
	if w >= n {
		return s.fit(line, n)
	}
	l := (n - w) / 2
	return s.Base.Render(strings.Repeat(" ", l)) + s.fit(line, n-l)
}

func (s Sty) right(line string, n int) string {
	w := W(line)
	if w >= n {
		return s.fit(line, n)
	}
	return s.Base.Render(strings.Repeat(" ", n-w)) + line
}

func (s Sty) blank(n int) string { return s.Base.Render(strings.Repeat(" ", n)) }

type BoxKind int

const (
	Heavy BoxKind = iota // ╔═╗ focused / important
	Light                // ┌─┐ everything else
	Thick                // ┏━┓ alerts / ceremonies
)

var boxGlyph = map[BoxKind][8]string{
	//      tl   tr   bl   br   h    v    tL   tR   (title brackets)
	Heavy: {"╔", "╗", "╚", "╝", "═", "║", "╡", "╞"},
	Light: {"╭", "╮", "╰", "╯", "─", "│", "┤", "├"},
	Thick: {"┏", "┓", "┗", "┛", "━", "┃", "┫", "┣"},
}

// Box draws a w×h box (w,h are OUTER dims). title on the left, rtitle on the right.
// content gets clipped. title strings may be styled already.
func (s Sty) Box(k BoxKind, title, rtitle string, body Lines, w, h int) Lines {
	if w < 4 || h < 2 {
		return nil
	}
	g := boxGlyph[k]
	in := w - 2
	b := s.Bord
	if k == Heavy {
		b = s.Frame // focused / important panes get the gold-leaf frame
	}
	top := g[0] + g[4]
	used := 2
	if title != "" {
		top = b.Render(top+g[6]) + title + b.Render(g[7])
		used += 2 + W(title)
	} else {
		top = b.Render(top)
	}
	rt := ""
	rw := 0
	if rtitle != "" {
		rt = b.Render(g[6]) + rtitle + b.Render(g[7]+g[4])
		rw = W(rtitle) + 3
	}
	fill := w - used - rw - 1
	if fill < 0 {
		// too narrow, drop the right title. if still too narrow, so be it
		rt, rw = "", 0
		fill = w - used - 1
		if fill < 0 {
			fill = 0
		}
	}
	top += b.Render(strings.Repeat(g[4], fill)) + rt + b.Render(g[1])
	top = s.fit(top, w)

	out := Lines{top}
	for i := 0; i < h-2; i++ {
		l := ""
		if i < len(body) {
			l = body[i]
		}
		out = append(out, b.Render(g[5])+s.fit(l, in)+b.Render(g[5]))
	}
	out = append(out, b.Render(g[2]+strings.Repeat(g[4], in)+g[3]))
	return out
}

// HJoin glues blocks side by side. every block must be exact-width rows (Box guarantees it).
func (s Sty) HJoin(blocks ...Lines) Lines {
	h := 0
	widths := make([]int, len(blocks))
	for i, b := range blocks {
		if len(b) > h {
			h = len(b)
		}
		if len(b) > 0 {
			widths[i] = W(b[0])
		}
	}
	out := make(Lines, h)
	for r := 0; r < h; r++ {
		var sb strings.Builder
		for i, b := range blocks {
			if r < len(b) {
				sb.WriteString(b[r])
			} else {
				sb.WriteString(s.blank(widths[i]))
			}
		}
		out[r] = sb.String()
	}
	return out
}

func VJoin(blocks ...Lines) Lines {
	var out Lines
	for _, b := range blocks {
		out = append(out, b...)
	}
	return out
}

// Button: harsh little [ LABEL ] thing. sel inverts it.
func (s Sty) Button(label string, sel bool) string {
	if sel {
		return s.Sel.Render("▐" + label + "▌")
	}
	return s.Bord.Render("[") + s.Bold.Render(label) + s.Bord.Render("]")
}

// BigButton for boomer mode: 3 rows tall, can't miss it.
func (s Sty) BigButton(label string, w int, sel bool) Lines {
	k := Light
	st := s.Bold
	if sel {
		k = Heavy // gold-leaf frame, same as every focused pane
		st = s.Acc
	}
	return s.Box(k, "", "", Lines{s.center(st.Render(label), w-2)}, w, 3)
}

func (s Sty) Bar(frac float64, w int) string {
	if frac < 0 {
		frac = 0
	}
	if frac > 1 {
		frac = 1
	}
	full := int(frac * float64(w))
	return s.Acc.Render(strings.Repeat("▒", full)) + s.Dim.Render(strings.Repeat("░", w-full))
}

// exported for other TUIs (the Altar) that reuse the look
func (s Sty) Fit(line string, n int) string    { return s.fit(line, n) }
func (s Sty) Center(line string, n int) string { return s.center(line, n) }
func (s Sty) Blank(n int) string               { return s.blank(n) }
