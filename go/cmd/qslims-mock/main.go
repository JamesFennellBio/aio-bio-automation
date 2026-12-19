// qslims-mock: the UI with nothing behind it. fake reactors, fake ledger.
// exists so James can poke at the look before we wire real crypto in.
//
//	go run ./cmd/qslims-mock            normal
//	go run ./cmd/qslims-mock -lite      lite rendering
//	make dev                            hot reload via air (state survives rebuilds)
package main

import (
	"flag"
	"fmt"
	"os"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"qslims/internal/ui"
)

func main() {
	lite := flag.Bool("lite", false, "lite rendering: no braille, no animation")
	state := flag.String("state", os.Getenv("QSLIMS_DEV_STATE"), "file to persist ui state across hot reloads")
	flag.Parse()

	// under air, stdout/stdin may not be the tty. talk to /dev/tty directly.
	opts := []tea.ProgramOption{tea.WithAltScreen(), tea.WithMouseCellMotion(), tea.WithInputTTY()}
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		defer tty.Close()
		defer takeForeground(tty)()
		opts = append(opts, tea.WithOutput(tty))
		r := lipgloss.NewRenderer(tty)
		lipgloss.SetDefaultRenderer(r)
	}
	// the parchment needs truecolor. 16-colour terminals get what they get.
	if os.Getenv("NO_COLOR") == "" && termenv.EnvColorProfile() != termenv.Ascii {
		lipgloss.SetColorProfile(termenv.TrueColor)
	}
	lipgloss.SetHasDarkBackground(false)

	m := ui.New(*lite, *state)
	if _, err := tea.NewProgram(m, opts...).Run(); err != nil {
		fmt.Fprintln(os.Stderr, "qslims-mock:", err)
		os.Exit(1)
	}
}
