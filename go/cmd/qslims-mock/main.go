// qslims-mock: the UI over SIMULATED reactors and a REAL ledger.
// every action is sealed (ML-KEM-768+X25519) and appended to a BLAKE3 MMR.
//
//	go run ./cmd/qslims-mock                  throwaway ledger in a temp dir
//	go run ./cmd/qslims-mock -ledger DIR      persistent ledger in DIR
//	go run ./cmd/qslims-mock -lite            lite rendering
//	make dev                                  hot reload; ledger in go/tmp/ledger
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"qslims/internal/ledger"
	"qslims/internal/mock"
	"qslims/internal/ui"
)

func main() {
	lite := flag.Bool("lite", false, "lite rendering: no braille, no animation")
	state := flag.String("state", os.Getenv("QSLIMS_DEV_STATE"), "file to persist ui state across hot reloads")
	ledgerDir := flag.String("ledger", "", "ledger directory (default: next to -state, else a throwaway temp dir)")
	flag.Parse()
	if err := run(*lite, *state, *ledgerDir); err != nil {
		fmt.Fprintln(os.Stderr, "qslims-mock:", err)
		os.Exit(1)
	}
}

func run(lite bool, state, ledgerDir string) error {
	switch {
	case ledgerDir != "":
	case state != "":
		ledgerDir = filepath.Join(filepath.Dir(state), "ledger")
	default:
		d, err := os.MkdirTemp("", "qslims-mock-ledger-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(d)
		ledgerDir = d
	}
	keys, err := mock.LoadOrCreateDevKeys(ledgerDir)
	if err != nil {
		return err
	}
	l, err := ledger.Open(ledgerDir, keys.Sci.Public(), keys.Eon.Public())
	if err != nil {
		return fmt.Errorf("ledger %s: %w", ledgerDir, err)
	}
	defer l.Close()
	if msg := l.Recovered(); msg != "" {
		fmt.Fprintln(os.Stderr, "ledger recovery:", msg)
	}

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

	m := ui.New(lite, state, mock.New(l, keys.Sci))
	_, err = tea.NewProgram(m, opts...).Run()
	return err
}
