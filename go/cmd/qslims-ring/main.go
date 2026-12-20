// qslims-ring: blind 20 GiB PK_EON-wrapped log ring for one scientist.
//
// The ring stores only sealed cipher records (ledger.Cipher envelopes); it never
// sees plaintext. Whoever holds the directory is blind without PK_EON / k runes.
//
//	qslims-ring init   -dir D [-cap BYTES] [-seg BYTES]
//	qslims-ring append -dir D -file FILE       (append FILE as one sealed record; "-" = stdin)
//	qslims-ring status -dir D
//	qslims-ring verify -dir D
//	qslims-ring dump   -dir D -o FILE          (seq u64 BE | len u32 BE | cipher, oldest first)
//
// Defaults: capacity 20 GiB (20<<30), segment size 64 MiB (64<<20). Sizes are
// bytes; capacity rounds up to whole segments. Flags for small test rings are
// supported, e.g. -cap 4096 -seg 1024.
package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"qslims/internal/ring"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: qslims-ring init|append|status|verify|dump [flags]

  init   -dir D [-cap BYTES] [-seg BYTES]   create a ring (default 20 GiB / 64 MiB segments)
  append -dir D -file FILE                  append FILE's bytes as one sealed cipher record ("-" = stdin)
  status -dir D                             show capacity/used/segments/records/wrapped/oldest/newest
  verify -dir D                             re-read and verify headers, checksums and sequence layout
  dump   -dir D -o FILE                     write blind cipher stream (seq u64|len u32|cipher), oldest first ("-" = stdout)

Flags are in bytes; capacity rounds up to whole segments. -h on any subcommand.
`)
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "init":
		err = cmdInit(rest, stdout, stderr)
	case "append":
		err = cmdAppend(rest, stdout, stderr)
	case "status":
		err = cmdStatus(rest, stdout, stderr)
	case "verify":
		err = cmdVerify(rest, stdout, stderr)
	case "dump":
		err = cmdDump(rest, stdout, stderr)
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "qslims-ring: unknown command %q\n", cmd)
		usage(stderr)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, "qslims-ring:", err)
		return 1
	}
	return 0
}

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("qslims-ring "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func checkNoArgs(fs *flag.FlagSet) error {
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return nil
}

func formatBytes(n int64) string {
	switch {
	case n >= 1<<30 && n%(1<<30) == 0:
		return fmt.Sprintf("%.0f GiB", float64(n)/float64(1<<30))
	case n >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(n)/float64(1<<30))
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%.0f MiB", float64(n)/float64(1<<20))
	case n >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(n)/float64(1<<20))
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%.0f KiB", float64(n)/float64(1<<10))
	case n >= 1<<10:
		return fmt.Sprintf("%.2f KiB", float64(n)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func cmdInit(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("init", stderr)
	dir := fs.String("dir", "", "ring directory (created, 0700)")
	capBytes := fs.Int64("cap", 0, "capacity in bytes (default 20 GiB = 20<<30)")
	segBytes := fs.Int64("seg", 0, "segment record-area size in bytes (default 64 MiB = 64<<20)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkNoArgs(fs); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	if *capBytes < 0 || *segBytes < 0 {
		return errors.New("-cap and -seg must be positive byte counts")
	}
	r, err := ring.Init(*dir, ring.Options{Capacity: *capBytes, SegmentSize: *segBytes})
	if err != nil {
		return err
	}
	defer r.Close()
	st := r.Stats()
	fmt.Fprintf(stdout, "ring initialized: %s\n", *dir)
	fmt.Fprintf(stdout, "  capacity  %d bytes (%s) = %d segments × %d bytes each\n",
		st.Capacity, formatBytes(st.Capacity), st.TotalSegments, st.SegmentSize)
	fmt.Fprintf(stdout, "  used      %d bytes · records %d · wrapped %d\n", st.Used, st.Records, st.Wrapped)
	return nil
}

func cmdAppend(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("append", stderr)
	dir := fs.String("dir", "", "ring directory")
	file := fs.String("file", "", "sealed cipher record file to append (\"-\" = stdin)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkNoArgs(fs); err != nil {
		return err
	}
	if *dir == "" || *file == "" {
		return errors.New("append needs -dir D and -file FILE")
	}
	if _, err := os.Stat(filepath.Join(*dir, "ring.meta")); err != nil {
		return fmt.Errorf("ring not initialized in %s (run init first): %w", *dir, err)
	}
	var data []byte
	var err error
	if *file == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(*file)
	}
	if err != nil {
		return err
	}
	r, err := ring.Open(*dir, ring.Options{})
	if err != nil {
		return err
	}
	defer r.Close()
	rec, err := r.Append(data)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "appended seq %d · %d bytes (framed %d) · slot %d gen %d · BLAKE3 %s\n",
		rec.Seq, rec.Bytes, rec.Disk, rec.Slot, rec.Gen, rec.Hash.Short())
	return nil
}

func cmdStatus(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("status", stderr)
	dir := fs.String("dir", "", "ring directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkNoArgs(fs); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	r, err := ring.Open(*dir, ring.Options{ReadOnly: true})
	if err != nil {
		return err
	}
	defer r.Close()
	st := r.Stats()
	fmt.Fprintf(stdout, "ring %s\n", *dir)
	fmt.Fprintf(stdout, "  capacity   %d bytes (%s) = %d segments × %d bytes\n",
		st.Capacity, formatBytes(st.Capacity), st.TotalSegments, st.SegmentSize)
	fmt.Fprintf(stdout, "  used       %d bytes (%s; payload %d bytes) · live segments %d/%d\n",
		st.Used, formatBytes(st.Used), st.PayloadUsed, st.Segments, st.TotalSegments)
	fmt.Fprintf(stdout, "  records    %d · wrapped %d\n", st.Records, st.Wrapped)
	if st.HasRecords {
		fmt.Fprintf(stdout, "  seq        oldest %d · newest %d\n", st.Oldest, st.Newest)
	} else {
		fmt.Fprintln(stdout, "  seq        no records")
	}
	if msg := r.Recovered(); msg != "" {
		fmt.Fprintf(stdout, "  recovered  %s\n", msg)
	}
	return nil
}

func cmdVerify(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("verify", stderr)
	dir := fs.String("dir", "", "ring directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkNoArgs(fs); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	r, err := ring.Open(*dir, ring.Options{ReadOnly: true})
	if err != nil {
		return err
	}
	defer r.Close()
	if err := r.Verify(); err != nil {
		return err
	}
	st := r.Stats()
	fmt.Fprintf(stdout, "ring verify OK: %s\n", *dir)
	fmt.Fprintf(stdout, "  %d records in %d live segments · used %d/%d bytes · seq %d..%d · wrapped %d\n",
		st.Records, st.Segments, st.Used, st.Capacity, st.Oldest, st.Newest, st.Wrapped)
	return nil
}

func cmdDump(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("dump", stderr)
	dir := fs.String("dir", "", "ring directory")
	outPath := fs.String("o", "", "output file (\"-\" = stdout); blind cipher stream seq|len|cipher")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkNoArgs(fs); err != nil {
		return err
	}
	if *dir == "" || *outPath == "" {
		return errors.New("dump needs -dir D and -o FILE")
	}
	r, err := ring.Open(*dir, ring.Options{ReadOnly: true})
	if err != nil {
		return err
	}
	defer r.Close()
	var out io.Writer
	var outFile *os.File
	if *outPath == "-" {
		out = stdout
	} else {
		outFile, err = os.OpenFile(*outPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer outFile.Close()
		out = outFile
	}
	bw := bufio.NewWriter(out)
	var records int
	var payloadBytes int64
	var hdr [12]byte
	err = r.ForEach(func(seq uint64, rec []byte) error {
		if uint64(len(rec)) > uint64(^uint32(0)) {
			return errors.New("record too large for dump length field")
		}
		binary.BigEndian.PutUint64(hdr[0:8], seq)
		binary.BigEndian.PutUint32(hdr[8:12], uint32(len(rec)))
		if _, err := bw.Write(hdr[:]); err != nil {
			return err
		}
		if _, err := bw.Write(rec); err != nil {
			return err
		}
		records++
		payloadBytes += int64(len(rec))
		return nil
	})
	if err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if outFile != nil {
		if err := outFile.Sync(); err != nil {
			return err
		}
		if err := outFile.Close(); err != nil {
			return err
		}
		outFile = nil
	}
	summary := fmt.Sprintf("dumped %d blind cipher records (%d payload bytes) from %s to %s\n", records, payloadBytes, *dir, *outPath)
	if *outPath == "-" {
		fmt.Fprint(stderr, summary)
	} else {
		fmt.Fprint(stdout, summary)
	}
	return nil
}
