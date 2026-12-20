package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func writeRecord(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCLIInitAppendStatusVerifyDump(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "ring")
	work := filepath.Join(base, "work")
	os.MkdirAll(work, 0o700)

	code, out, errb := runCLI(t, "init", "-dir", dir, "-cap", "2048", "-seg", "512")
	if code != 0 {
		t.Fatalf("init: code %d stderr %s", code, errb)
	}
	if !strings.Contains(out, "ring initialized") || !strings.Contains(out, "2048") {
		t.Fatalf("init output: %q", out)
	}
	if fi, err := os.Stat(filepath.Join(dir, "ring.meta")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("meta missing/perms: %v", err)
	}

	recs := [][]byte{
		[]byte("CIPHER-ENVELOPE-ZERO-0123456789"),
		[]byte("CIPHER-ENVELOPE-ONE"),
		[]byte("CIPHER-ENVELOPE-TWO-longer-payload"),
	}
	for i, rec := range recs {
		f := writeRecord(t, work, "rec"+string(rune('0'+i))+".bin", rec)
		code, out, errb = runCLI(t, "append", "-dir", dir, "-file", f)
		if code != 0 {
			t.Fatalf("append %d: code %d stderr %s", i, code, errb)
		}
		if !strings.Contains(out, "appended seq "+string(rune('0'+i))) {
			t.Fatalf("append %d output: %q", i, out)
		}
	}

	code, out, errb = runCLI(t, "status", "-dir", dir)
	if code != 0 {
		t.Fatalf("status: code %d stderr %s", code, errb)
	}
	for _, needle := range []string{"capacity", "2048", "records", "3", "oldest 0", "newest 2", "wrapped 0"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("status output missing %q:\n%s", needle, out)
		}
	}

	code, out, errb = runCLI(t, "verify", "-dir", dir)
	if code != 0 {
		t.Fatalf("verify: code %d stderr %s", code, errb)
	}
	if !strings.Contains(out, "verify OK") || !strings.Contains(out, "3 records") {
		t.Fatalf("verify output: %q", out)
	}

	dumpPath := filepath.Join(base, "dump.bin")
	code, out, errb = runCLI(t, "dump", "-dir", dir, "-o", dumpPath)
	if code != 0 {
		t.Fatalf("dump: code %d stderr %s", code, errb)
	}
	if !strings.Contains(out, "dumped 3 blind cipher records") {
		t.Fatalf("dump output: %q", out)
	}
	d, err := os.ReadFile(dumpPath)
	if err != nil {
		t.Fatal(err)
	}
	off := 0
	for i, want := range recs {
		if off+12 > len(d) {
			t.Fatalf("dump truncated at record %d", i)
		}
		seq := binary.BigEndian.Uint64(d[off : off+8])
		n := binary.BigEndian.Uint32(d[off+8 : off+12])
		off += 12
		if seq != uint64(i) || int(n) != len(want) || off+int(n) > len(d) {
			t.Fatalf("dump record %d header seq=%d len=%d", i, seq, n)
		}
		if !bytes.Equal(d[off:off+int(n)], want) {
			t.Fatalf("dump record %d payload mismatch", i)
		}
		off += int(n)
	}
	if off != len(d) {
		t.Fatalf("dump trailing bytes: %d of %d", off, len(d))
	}
	if fi, _ := os.Stat(dumpPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("dump perm = %o", fi.Mode().Perm())
	}

	// init refuses an existing ring.
	code, _, errb = runCLI(t, "init", "-dir", dir, "-cap", "2048", "-seg", "512")
	if code == 0 || !strings.Contains(errb, "already initialized") {
		t.Fatalf("second init: code %d stderr %q", code, errb)
	}

	// append refuses an uninitialized directory.
	code, _, errb = runCLI(t, "append", "-dir", filepath.Join(base, "nope"), "-file", writeRecord(t, work, "x.bin", []byte("x")))
	if code == 0 || !strings.Contains(errb, "not initialized") {
		t.Fatalf("append uninitialized: code %d stderr %q", code, errb)
	}

	// oversize record is refused clearly.
	big := writeRecord(t, work, "big.bin", make([]byte, 512))
	code, _, errb = runCLI(t, "append", "-dir", dir, "-file", big)
	if code == 0 || !strings.Contains(errb, "does not fit") {
		t.Fatalf("oversize append: code %d stderr %q", code, errb)
	}
}

func TestCLIVerifyDetectsTamperAndMissingFlags(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "ring")
	if code, _, errb := runCLI(t, "init", "-dir", dir, "-cap", "1024", "-seg", "512"); code != 0 {
		t.Fatalf("init: %s", errb)
	}
	f0 := writeRecord(t, base, "r0", []byte("first-cipher-record-payload"))
	f1 := writeRecord(t, base, "r1", []byte("second-cipher-record-payload"))
	for _, f := range []string{f0, f1} {
		if code, _, errb := runCLI(t, "append", "-dir", dir, "-file", f); code != 0 {
			t.Fatalf("append: %s", errb)
		}
	}
	// Corrupt a payload byte in the first record (second record follows).
	seg := filepath.Join(dir, "seg-00000000.ring")
	b, err := os.ReadFile(seg)
	if err != nil {
		t.Fatal(err)
	}
	b[64+12+2] ^= 0xff
	if err := os.WriteFile(seg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errb := runCLI(t, "verify", "-dir", dir)
	if code == 0 || !strings.Contains(errb, "corrupt") {
		t.Fatalf("verify tampered: code %d stderr %q", code, errb)
	}
	if _, err := os.Stat(filepath.Join(dir, "ring.meta")); err != nil {
		t.Fatal(err)
	}

	// Missing required flags / unknown command / help.
	if code, _, _ := runCLI(t, "init"); code != 1 {
		t.Fatalf("init no dir code = %d", code)
	}
	if code, _, _ := runCLI(t, "append", "-dir", dir); code != 1 {
		t.Fatalf("append no file code = %d", code)
	}
	if code, _, _ := runCLI(t, "status"); code != 1 {
		t.Fatalf("status no dir code = %d", code)
	}
	if code, _, _ := runCLI(t, "verify"); code != 1 {
		t.Fatalf("verify no dir code = %d", code)
	}
	if code, _, _ := runCLI(t, "dump", "-dir", dir); code != 1 {
		t.Fatalf("dump no out code = %d", code)
	}
	if code, _, errb := runCLI(t, "nope"); code != 2 || !strings.Contains(errb, "unknown command") {
		t.Fatalf("unknown command: code %d stderr %q", code, errb)
	}
	if code, out, _ := runCLI(t, "help"); code != 0 || !strings.Contains(out, "qslims-ring init|append") {
		t.Fatalf("help: code %d out %q", code, out)
	}
}
