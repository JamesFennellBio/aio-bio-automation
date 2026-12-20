// qslims-mock: the UI over SIMULATED reactors and REAL everything else:
// ledger, rules (compiled, run, signed), files, and the Altar's eon manifest.
//
//	go run ./cmd/qslims-mock                  throwaway data dir in /tmp
//	go run ./cmd/qslims-mock -data DIR        persistent: DIR/{ledger,vault,rules.txt,eon}
//	go run ./cmd/qslims-mock -lite            lite rendering
//	make dev                                  hot reload; data in go/tmp
//
// to hold a real ceremony and have the ledger seal to its PK_EON:
//
//	qslims-altar ceremony -eon 1 … -out /media/altar
//	cp /media/altar/eon-1.public.json DIR/eon/
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	tea "github.com/charmbracelet/bubbletea"

	"qslims/internal/eon"
	"qslims/internal/ledger"
	"qslims/internal/mock"
	"qslims/internal/ring"
	"qslims/internal/tty"
	"qslims/internal/ui"
)

func main() {
	lite := flag.Bool("lite", false, "lite rendering: no braille, no animation")
	state := flag.String("state", os.Getenv("QSLIMS_DEV_STATE"), "file to persist ui state across hot reloads")
	data := flag.String("data", "", "data directory (default: next to -state, else a throwaway temp dir)")
	manifest := flag.String("eon", "", "the eon's public manifest (default: newest DATA/eon/eon-*.public.json)")
	join := flag.String("join", "", "join bundle from qslims-server (default: DATA/link/*.join.json)")
	nodeKey := flag.String("nodekey", "", "this node's key file (default: DATA/link/node.key)")
	salvage := flag.Bool("salvage", false, "the ledger is corrupt mid-file: keep every entry before the damage, save the rest aside, then exit")
	ringCap := flag.Int64("ring-cap", ring.DefaultCapacity, "blind PK_EON log ring capacity in bytes (0 disables)")
	ringSeg := flag.Int64("ring-seg", ring.DefaultSegmentSize, "ring segment size in bytes")
	flag.Parse()
	if *salvage {
		if err := salvageLedger(*state, *data); err != nil {
			fmt.Fprintln(os.Stderr, "qslims-mock:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(*lite, *state, *data, *manifest, *join, *nodeKey, *ringCap, *ringSeg); err != nil {
		fmt.Fprintln(os.Stderr, "qslims-mock:", err)
		os.Exit(1)
	}
}

// NewestManifest: the highest-numbered manifest in dir. a bad one is an error, never skipped.
func dataDir(state, data string) string {
	switch {
	case data != "":
		return data
	case state != "":
		return filepath.Dir(state)
	}
	return ""
}

func salvageLedger(state, data string) error {
	data = dataDir(state, data)
	if data == "" {
		return fmt.Errorf("-salvage needs -data DIR (or -state)")
	}
	dir := filepath.Join(data, "ledger")
	keys, err := mock.LoadOrCreateDevKeys(dir)
	if err != nil {
		return err
	}
	l, err := ledger.Salvage(dir, keys.Sci.Public(), keys.Eon.Public())
	if err != nil {
		return err
	}
	defer l.Close()
	if msg := l.Recovered(); msg != "" {
		fmt.Println("salvaged:", msg)
	} else {
		fmt.Println("ledger is intact; nothing to salvage.")
	}
	fmt.Printf("ledger now: %d entries · root %s\n", l.Len(), l.Root().Hex())
	return nil
}

func run(lite bool, state, data, manPath, join, nodeKey string, ringCap, ringSeg int64) error {
	data = dataDir(state, data)
	switch {
	case data != "":
	default:
		d, err := os.MkdirTemp("", "qslims-mock-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(d)
		data = d
	}
	ledgerDir := filepath.Join(data, "ledger")
	keys, err := mock.LoadOrCreateDevKeys(ledgerDir)
	if err != nil {
		return err
	}
	var man *eon.Manifest
	if manPath != "" {
		man, err = eon.Load(manPath)
	} else {
		os.MkdirAll(filepath.Join(data, "eon"), 0o700)
		man, manPath, err = eon.Newest(filepath.Join(data, "eon"))
	}
	if err != nil {
		return err
	}
	// every entry is sealed to the scientist AND the eon. with a real ceremony
	// that's the Altar's PK_EON (recoverable only from k runes); otherwise a dev key.
	eonPK := keys.Eon.Public()
	if man != nil {
		if eonPK, err = man.PK(); err != nil {
			return err
		}
	}
	l, err := ledger.Open(ledgerDir, keys.Sci.Public(), eonPK)
	if err != nil {
		return fmt.Errorf("ledger %s: %w", ledgerDir, err)
	}
	defer l.Close()
	if msg := l.Recovered(); msg != "" {
		fmt.Fprintln(os.Stderr, "ledger recovery:", msg)
	}
	var rg *ring.Ring
	if ringCap > 0 {
		rg, err = ring.Open(filepath.Join(data, "ring"), ring.Options{Capacity: ringCap, SegmentSize: ringSeg})
		if err != nil {
			return fmt.Errorf("ring: %w", err)
		}
		defer rg.Close()
		if msg := rg.Recovered(); msg != "" {
			fmt.Fprintln(os.Stderr, "ring recovery:", msg)
		}
		st := rg.Stats()
		from := uint64(0)
		if st.HasRecords {
			from = st.Newest + 1
		}
		if from > l.Len() {
			return fmt.Errorf("ring is ahead of the ledger (%d > %d): move %s aside to re-mirror", from, l.Len(), filepath.Join(data, "ring"))
		}
		if from < l.Len() {
			if _, err := ring.MirrorLedger(rg, l, from); err != nil {
				return fmt.Errorf("ring mirror: %w", err)
			}
		}
	}

	opts, cleanup := tty.Options(true)
	defer cleanup()
	sim := mock.New(mock.Config{L: l, Reader: keys.Sci, Signer: keys.Signer, SignerPQ: keys.SignerPQ,
		Dir: data, Manifest: man, ManPath: manPath, Ring: rg})
	if join == "" {
		join, nodeKey = mock.FindLink(data)
	} else if nodeKey == "" {
		nodeKey = filepath.Join(filepath.Dir(join), "node.key")
	}
	if join != "" {
		// a broken bundle/key is a setup error: say so before the TUI takes the screen
		if err := sim.StartLink(join, nodeKey); err != nil {
			return fmt.Errorf("link: %w", err)
		}
		defer sim.StopLink()
	}
	_, err = tea.NewProgram(ui.New(lite, state, sim), opts...).Run()
	return err
}
