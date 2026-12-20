// qslims-haystack: create, inspect and recover Q-SLIMS Haystack recovery
// drives (see package qslims/internal/haystack for the format).
//
//	qslims-haystack create  -dir D -secret-file F [-needles 1000000]
//	                        [-rounds 1000] [-argon-mib 1024] [-argon-t 16]
//	                        [-argon-p 4] [-pin 123] [-oracle=true]
//	                        [-needle-name NAME] [-quiet]
//	qslims-haystack recover -dir D -needle NAME [-pin 123] [-out FILE] [-quiet]
//	qslims-haystack verify  -dir D
//	qslims-haystack oracle  -dir D
//	qslims-haystack status  -dir D
//
// Defaults are the spec's production parameters (1,000,000 × 32 B needles,
// 1000 × Argon2id[1 GiB, t=16, p=4]). Small explicit flags exist for
// benchmarks and tests, e.g. -needles 64 -rounds 2 -argon-mib 1 -argon-t 1.
// Recovery is meant to take minutes to hours: it is a recovery drive, not a
// passkey. The needle filename is the secret you must remember; it is never
// written into the manifest.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"qslims/internal/haystack"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "create":
		err = cmdCreate(rest, stdout, stderr)
	case "recover":
		err = cmdRecover(rest, stdout, stderr)
	case "verify":
		err = cmdVerify(rest, stdout, stderr)
	case "oracle":
		err = cmdOracle(rest, stdout, stderr)
	case "status":
		err = cmdStatus(rest, stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "qslims-haystack: unknown command %q\n", cmd)
		usage(stderr)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, "qslims-haystack:", err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: qslims-haystack <command> [flags]

commands:
  create   forge a new recovery drive (refuses non-empty dirs)
  recover  derive the keyslot key from needle+PIN and return the secret
  verify   check layout + oracle fingerprint of a drive
  oracle   print the drive oracle (or compute an offline fingerprint)
  status   print drive metadata and layout

create flags:
  -dir D              drive directory to create (or empty existing)
  -secret-file F      file containing the recovery secret (1..4096 bytes)
  -needles N          number of 32-byte needle files (default 1000000)
  -rounds R           Argon2id chain rounds (default 1000)
  -argon-mib M        Argon2id memory in MiB per round (default 1024 = 1 GiB)
  -argon-t N          Argon2id time iterations per round (default 16)
  -argon-p N          Argon2id threads (default 4)
  -pin 123            optional 3-digit PIN (default none)
  -oracle             include SHA-256 oracle on drive (default true; -oracle=false to omit)
  -needle-name NAME   advanced: fixed needle filename (default random 32-hex)
  -quiet              suppress progress output

recover flags:
  -dir D  -needle NAME  [-pin 123]  [-out FILE]  [-quiet]

Recovery may take minutes to hours by design. Write down the needle filename
and PIN: nothing on the drive reveals which needle is yours.
`)
}

// progressPrinter throttles progress callbacks to readable lines.
type progressPrinter struct {
	w         io.Writer
	quiet     bool
	lastPct   int
	lastRound int
}

func newProgressPrinter(w io.Writer, quiet bool) *progressPrinter {
	return &progressPrinter{w: w, quiet: quiet, lastPct: -100, lastRound: -1}
}

func (p *progressPrinter) fn(ev haystack.Progress) {
	if p.quiet || p.w == nil {
		return
	}
	switch ev.Phase {
	case haystack.PhaseNeedles:
		pct := -1
		if ev.Total > 0 {
			pct = ev.Done * 100 / ev.Total
		}
		if pct/10 != p.lastPct/10 || ev.Done == ev.Total {
			fmt.Fprintf(p.w, "needles: %d/%d (%d%%)\n", ev.Done, ev.Total, pct)
			p.lastPct = pct
		}
	case haystack.PhaseOracle:
		if ev.Done == 0 {
			fmt.Fprintln(p.w, "oracle: hashing needles…")
		}
	case haystack.PhaseKeyslot:
		if ev.Done == 0 {
			fmt.Fprintln(p.w, "keyslot: sealing secret…")
		}
	case haystack.PhaseRound:
		step := ev.Rounds / 10
		if step < 1 {
			step = 1
		}
		if ev.Round == 1 || ev.Round == ev.Rounds || ev.Round%step == 0 {
			if ev.Round != p.lastRound {
				fmt.Fprintf(p.w, "round: %d/%d\n", ev.Round, ev.Rounds)
				p.lastRound = ev.Round
			}
		}
	}
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	return nil
}

func cmdCreate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "drive directory (created or empty existing)")
	secretFile := fs.String("secret-file", "", "file holding recovery secret (1..4096 bytes)")
	needles := fs.Int("needles", haystack.DefaultNeedles, "needle count (spec default 1000000)")
	rounds := fs.Int("rounds", haystack.DefaultRounds, "Argon2id chain rounds (default 1000)")
	argonMiB := fs.Int64("argon-mib", haystack.DefaultArgonMemKiB/1024, "Argon2id memory MiB per round (default 1024)")
	argonT := fs.Uint("argon-t", haystack.DefaultArgonTime, "Argon2id time per round (default 16)")
	argonP := fs.Uint("argon-p", haystack.DefaultArgonThreads, "Argon2id threads (default 4)")
	pin := fs.String("pin", "", "optional 3-digit PIN")
	oracle := fs.Bool("oracle", true, "include SHA-256 oracle on the drive")
	needleName := fs.String("needle-name", "", "advanced: fixed needle filename")
	quiet := fs.Bool("quiet", false, "suppress progress output")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	if *secretFile == "" {
		return errors.New("-secret-file is required")
	}
	if *argonMiB < 1 || *argonMiB > int64(haystack.MaxArgonMemKiB/1024) {
		return fmt.Errorf("-argon-mib %d out of range 1..%d", *argonMiB, haystack.MaxArgonMemKiB/1024)
	}
	if *argonT < 1 || *argonT > uint(haystack.MaxArgonTime) {
		return fmt.Errorf("-argon-t %d out of range 1..%d", *argonT, haystack.MaxArgonTime)
	}
	if *argonP < 1 || *argonP > uint(haystack.MaxArgonThreads) {
		return fmt.Errorf("-argon-p %d out of range 1..%d", *argonP, haystack.MaxArgonThreads)
	}
	cfg := haystack.Config{
		Needles:      *needles,
		Rounds:       *rounds,
		ArgonMemKiB:  uint32(*argonMiB) * 1024,
		ArgonTime:    uint32(*argonT),
		ArgonThreads: uint8(*argonP),
		KeyLen:       haystack.DefaultKeyLen,
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	secret, err := readSecretFile(*secretFile)
	if err != nil {
		return err
	}
	defer clear(secret)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	printer := newProgressPrinter(stderr, *quiet)
	created, err := haystack.CreateContext(ctx, *dir, secret, haystack.CreateOpts{
		Config:     cfg,
		PIN:        *pin,
		Oracle:     *oracle,
		NeedleName: *needleName,
	}, printer.fn)
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "drive: %s\n", created.Dir)
	fmt.Fprintf(stdout, "needle: %s\n", created.Needle)
	fmt.Fprintln(stdout, "  ^ MEMORIZE THIS NEEDLE — it is not stored on the drive and will NOT be shown again.")
	if created.PINProtected {
		fmt.Fprintln(stdout, "pin: 3-digit (enabled)")
	} else {
		fmt.Fprintln(stdout, "pin: none")
	}
	if created.OracleHex != "" {
		fmt.Fprintf(stdout, "oracle: %s\n", created.OracleHex)
	} else {
		fmt.Fprintf(stdout, "oracle: none (compute/store offline: qslims-haystack oracle -dir %s)\n", created.Dir)
	}
	fmt.Fprintf(stdout, "config: needles=%d needle_size=%d rounds=%d argon2id(mem=%d KiB, t=%d, p=%d, keylen=%d)\n",
		created.Config.Needles, haystack.NeedleSize, created.Config.Rounds,
		created.Config.ArgonMemKiB, created.Config.ArgonTime, created.Config.ArgonThreads, created.Config.KeyLen)
	return nil
}

func readSecretFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("-secret-file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("-secret-file %s is not a regular file", path)
	}
	if fi.Size() < int64(haystack.MinSecretLen) || fi.Size() > int64(haystack.MaxSecretLen) {
		return nil, fmt.Errorf("-secret-file %s is %d bytes; need %d..%d", path, fi.Size(), haystack.MinSecretLen, haystack.MaxSecretLen)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("-secret-file: %w", err)
	}
	if len(b) < haystack.MinSecretLen || len(b) > haystack.MaxSecretLen {
		clear(b)
		return nil, fmt.Errorf("-secret-file %s has %d bytes; need %d..%d", path, len(b), haystack.MinSecretLen, haystack.MaxSecretLen)
	}
	return b, nil
}

func cmdRecover(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "drive directory")
	needle := fs.String("needle", "", "needle filename you remembered")
	pin := fs.String("pin", "", "optional 3-digit PIN if the drive has one")
	out := fs.String("out", "", "optional file to write the raw recovered secret to (0600)")
	quiet := fs.Bool("quiet", false, "suppress progress output")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	if *needle == "" {
		return errors.New("-needle is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	printer := newProgressPrinter(stderr, *quiet)
	secret, err := haystack.RecoverContext(ctx, *dir, *needle, *pin, printer.fn)
	if err != nil {
		return err
	}
	defer clear(secret)
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return fmt.Errorf("-out: %w", err)
		}
		if _, err := f.Write(secret); err != nil {
			_ = f.Close()
			return fmt.Errorf("-out: %w", err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("-out: %w", err)
		}
		if err := os.Chmod(*out, 0o600); err != nil {
			return fmt.Errorf("-out: %w", err)
		}
		fmt.Fprintf(stderr, "wrote %d-byte secret to %s\n", len(secret), *out)
	}
	fmt.Fprintf(stdout, "secret: %x\n", secret)
	return nil
}

func cmdVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "drive directory")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	d, err := haystack.OpenDrive(*dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "drive: %s\n", d.Dir)
	fmt.Fprintf(stdout, "layout: %s | %s | %s (optional) | %s/00..ff\n",
		haystack.ManifestFile, haystack.KeyslotFile, haystack.OracleFile, haystack.NeedlesDir)
	fmt.Fprintf(stdout, "config: needles=%d rounds=%d argon2id(mem=%d KiB, t=%d, p=%d, keylen=%d)\n",
		d.Config.Needles, d.Config.Rounds, d.Config.ArgonMemKiB, d.Config.ArgonTime, d.Config.ArgonThreads, d.Config.KeyLen)
	if d.HasOracle {
		if err := haystack.VerifyOracle(*dir); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "oracle: %s OK\n", d.OracleHex)
		fmt.Fprintln(stdout, "verify: OK")
		return nil
	}
	fp, err := haystack.ComputeOracle(*dir)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "oracle: not stored on drive")
	fmt.Fprintf(stdout, "offline fingerprint: %s\n", fp)
	fmt.Fprintln(stdout, "verify: needles hashed (no stored oracle to compare; keep this fingerprint offline)")
	return nil
}

func cmdOracle(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("oracle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "drive directory")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	stored, err := haystack.Oracle(*dir)
	if err != nil {
		if errors.Is(err, haystack.ErrNoOracle) {
			fp, cerr := haystack.ComputeOracle(*dir)
			if cerr != nil {
				return cerr
			}
			fmt.Fprintln(stdout, "oracle: not stored on drive")
			fmt.Fprintf(stdout, "offline fingerprint: %s\n", fp)
			return nil
		}
		return err
	}
	fmt.Fprintf(stdout, "oracle: %s\n", stored)
	computed, err := haystack.ComputeOracle(*dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "computed: %s\n", computed)
	if stored != computed {
		fmt.Fprintln(stdout, "status: MISMATCH")
		return fmt.Errorf("oracle mismatch: %w", haystack.ErrOracleMismatch)
	}
	fmt.Fprintln(stdout, "status: OK")
	return nil
}

func cmdStatus(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "drive directory")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	d, err := haystack.OpenDrive(*dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "drive: %s\n", d.Dir)
	fmt.Fprintf(stdout, "format: %s v%d\n", haystack.FormatName, d.Version)
	fmt.Fprintf(stdout, "layout: %s | %s | %s (optional) | %s/00..ff\n",
		haystack.ManifestFile, haystack.KeyslotFile, haystack.OracleFile, haystack.NeedlesDir)
	fmt.Fprintln(stdout, "config:")
	fmt.Fprintf(stdout, "  needles: %d × %d B = %s\n", d.Config.Needles, haystack.NeedleSize,
		humanBytes(int64(d.Config.Needles)*haystack.NeedleSize))
	fmt.Fprintf(stdout, "  rounds: %d\n", d.Config.Rounds)
	fmt.Fprintf(stdout, "  argon2id: mem=%d KiB (%d MiB), t=%d, p=%d, keylen=%d\n",
		d.Config.ArgonMemKiB, d.Config.ArgonMemKiB/1024, d.Config.ArgonTime, d.Config.ArgonThreads, d.Config.KeyLen)
	if d.PINProtected {
		fmt.Fprintln(stdout, "pin: 3-digit protected")
	} else {
		fmt.Fprintln(stdout, "pin: none")
	}
	if d.HasOracle {
		fmt.Fprintf(stdout, "oracle: %s\n", d.OracleHex)
	} else {
		fmt.Fprintln(stdout, "oracle: not included (store an offline fingerprint separately)")
	}
	return nil
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
