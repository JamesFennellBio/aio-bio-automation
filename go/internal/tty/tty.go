// Package tty: terminal setup shared by every Q-SLIMS TUI binary.
package tty

import (
	"os"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

// Options opens /dev/tty directly (works under air and other wrappers), takes
// the terminal foreground, forces truecolor. call cleanup when the program exits.
func Options(mouse bool) (opts []tea.ProgramOption, cleanup func()) {
	opts = []tea.ProgramOption{tea.WithAltScreen(), tea.WithInputTTY()}
	if mouse {
		opts = append(opts, tea.WithMouseCellMotion())
	}
	cleanup = func() {}
	if f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		restore := TakeForeground(f)
		opts = append(opts, tea.WithOutput(f))
		lipgloss.SetDefaultRenderer(lipgloss.NewRenderer(f))
		cleanup = func() { restore(); f.Close() }
	}
	if os.Getenv("NO_COLOR") == "" && termenv.EnvColorProfile() != termenv.Ascii {
		lipgloss.SetColorProfile(termenv.TrueColor)
	}
	lipgloss.SetHasDarkBackground(false)
	return opts, cleanup
}
