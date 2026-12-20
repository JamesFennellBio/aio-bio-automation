package haystack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func tinyConfig() Config {
	return Config{
		Needles:      64,
		Rounds:       3,
		ArgonMemKiB:  64,
		ArgonTime:    1,
		ArgonThreads: 1,
		KeyLen:       32,
	}
}

func testSecret() []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(0xA0 + i)
	}
	return b
}

func mustCreate(t *testing.T, opts CreateOpts, secret []byte) (string, Created) {
	t.Helper()
	if opts.Config == (Config{}) {
		opts.Config = tinyConfig()
	}
	dir := filepath.Join(t.TempDir(), "drive")
	created, err := Create(dir, secret, opts)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return dir, created
}

// needlePaths returns relative "bucket/name" paths of every file under
// needles/ in sorted order.
func needlePaths(t *testing.T, dir string) []string {
	t.Helper()
	root := filepath.Join(dir, NeedlesDir)
	var out []string
	buckets, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read needles root: %v", err)
	}
	for _, b := range buckets {
		if !b.IsDir() {
			t.Fatalf("unexpected non-directory in needles/: %s", b.Name())
		}
		files, err := os.ReadDir(filepath.Join(root, b.Name()))
		if err != nil {
			t.Fatalf("read bucket %s: %v", b.Name(), err)
		}
		for _, f := range files {
			out = append(out, b.Name()+"/"+f.Name())
		}
	}
	return out
}

func flapNeedle(t *testing.T, dir, rel string) {
	t.Helper()
	p := filepath.Join(dir, NeedlesDir, filepath.FromSlash(rel))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read needle %s: %v", rel, err)
	}
	b[0] ^= 0xff
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatalf("write needle %s: %v", rel, err)
	}
}

func TestDefaultConfigMatchesSpec(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Needles != 1_000_000 {
		t.Fatalf("Needles = %d, want 1,000,000", cfg.Needles)
	}
	if cfg.Rounds != 1000 {
		t.Fatalf("Rounds = %d, want 1000", cfg.Rounds)
	}
	if cfg.ArgonMemKiB != 1<<20 { // 1 GiB in KiB
		t.Fatalf("ArgonMemKiB = %d, want %d (1 GiB)", cfg.ArgonMemKiB, 1<<20)
	}
	if cfg.ArgonTime != 16 {
		t.Fatalf("ArgonTime = %d, want 16", cfg.ArgonTime)
	}
	if cfg.ArgonThreads != 4 || cfg.KeyLen != 32 {
		t.Fatalf("threads/keylen = %d/%d, want 4/32", cfg.ArgonThreads, cfg.KeyLen)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate(): %v", err)
	}
	if err := tinyConfig().Validate(); err != nil {
		t.Fatalf("tinyConfig().Validate(): %v", err)
	}
}

func TestValidatePINAndNeedleName(t *testing.T) {
	for _, ok := range []string{"", "000", "123", "999"} {
		if err := ValidatePIN(ok); err != nil {
			t.Errorf("ValidatePIN(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"1", "12", "1234", "12a", "abc", " 12", "１２３"} {
		if err := ValidatePIN(bad); !errors.Is(err, ErrPIN) {
			t.Errorf("ValidatePIN(%q) = %v, want ErrPIN", bad, err)
		}
	}
	goodNames := []string{"tundra-pelican", strings.Repeat("a", 32), "00file.bin", "007"}
	for _, n := range goodNames {
		if err := ValidateNeedleName(n); err != nil {
			t.Errorf("ValidateNeedleName(%q) = %v, want nil", n, err)
		}
	}
	badNames := []string{"", ".", "..", "../x", "a/b", `a\b`, "/abs", "x\x00y", "a\nb", strings.Repeat("z", 256)}
	for _, n := range badNames {
		if err := ValidateNeedleName(n); !errors.Is(err, ErrNeedleName) {
			t.Errorf("ValidateNeedleName(%q) = %v, want ErrNeedleName", n, err)
		}
	}
}

func TestCreateRecoverRoundTrip(t *testing.T) {
	cfg := tinyConfig()
	secret := testSecret()
	dir := filepath.Join(t.TempDir(), "drive")
	opts := CreateOpts{Config: cfg, PIN: "123", Oracle: true}

	var events []Progress
	created, err := CreateContext(context.Background(), dir, secret, opts, func(p Progress) {
		events = append(events, p)
	})
	if err != nil {
		t.Fatalf("CreateContext: %v", err)
	}
	if created.Dir != dir || created.Needle == "" || len(created.Needle) != 32 {
		t.Fatalf("Created = %+v, want dir + 32-hex needle", created)
	}
	if _, err := hex.DecodeString(created.Needle); err != nil {
		t.Fatalf("generated needle %q is not hex: %v", created.Needle, err)
	}
	if !created.PINProtected || created.Config != cfg {
		t.Fatalf("Created flags/config wrong: %+v", created)
	}
	if len(created.OracleHex) != 64 {
		t.Fatalf("OracleHex = %q, want 64 hex chars", created.OracleHex)
	}

	// Progress: needles monotonic + final, rounds 1..R, oracle/keyslot/done.
	needleLast := -1
	rounds := 0
	oracleEvents, keyslotEvents, doneEvents := 0, 0, 0
	for _, p := range events {
		switch p.Phase {
		case PhaseNeedles:
			if p.Total != cfg.Needles || p.Done < needleLast || p.Done > p.Total {
				t.Fatalf("bad needles progress %+v (last %d)", p, needleLast)
			}
			needleLast = p.Done
		case PhaseRound:
			rounds++
			if p.Round != rounds || p.Rounds != cfg.Rounds || p.Done != p.Round || p.Total != cfg.Rounds {
				t.Fatalf("bad round progress %+v, want round %d", p, rounds)
			}
		case PhaseOracle:
			oracleEvents++
		case PhaseKeyslot:
			keyslotEvents++
		case PhaseDone:
			doneEvents++
		default:
			t.Fatalf("unexpected phase %q", p.Phase)
		}
	}
	if needleLast != cfg.Needles {
		t.Fatalf("final needle progress %d, want %d", needleLast, cfg.Needles)
	}
	if rounds != cfg.Rounds || oracleEvents != 2 || keyslotEvents != 2 || doneEvents != 1 {
		t.Fatalf("progress counts: rounds=%d oracle=%d keyslot=%d done=%d", rounds, oracleEvents, keyslotEvents, doneEvents)
	}

	// Layout + perms.
	checkMode(t, dir, 0o700, true)
	checkMode(t, filepath.Join(dir, ManifestFile), 0o600, false)
	checkMode(t, filepath.Join(dir, KeyslotFile), 0o600, false)
	checkMode(t, filepath.Join(dir, OracleFile), 0o600, false)
	checkMode(t, filepath.Join(dir, NeedlesDir), 0o700, true)
	for i := 0; i < Buckets; i++ {
		checkMode(t, filepath.Join(dir, NeedlesDir, string([]byte{hexDigit(i >> 4), hexDigit(i & 15)})), 0o700, true)
	}
	paths := needlePaths(t, dir)
	if len(paths) != cfg.Needles {
		t.Fatalf("needle files = %d, want %d", len(paths), cfg.Needles)
	}
	for _, rel := range paths {
		full := filepath.Join(dir, NeedlesDir, filepath.FromSlash(rel))
		fi, err := os.Lstat(full)
		if err != nil {
			t.Fatal(err)
		}
		if !fi.Mode().IsRegular() || fi.Size() != NeedleSize || fi.Mode().Perm() != 0o600 {
			t.Fatalf("needle %s mode=%v size=%d, want regular 0600 32B", rel, fi.Mode(), fi.Size())
		}
	}
	// The remembered needle lives at its bucket path.
	relNeedle := bucketFor(created.Needle) + "/" + created.Needle
	if _, err := os.Lstat(filepath.Join(dir, NeedlesDir, filepath.FromSlash(relNeedle))); err != nil {
		t.Fatalf("remembered needle missing at %s: %v", relNeedle, err)
	}

	// Top-level layout and manifest secrecy.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	wantNames := []string{ManifestFile, KeyslotFile, NeedlesDir, OracleFile}
	if strings.Join(names, ",") != strings.Join(wantNames, ",") {
		t.Fatalf("top-level entries = %v, want %v", names, wantNames)
	}
	mb, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mb), created.Needle) {
		t.Fatalf("manifest leaks needle filename %q", created.Needle)
	}
	if bytes.Contains(mb, secret) || bytes.Contains(mb, []byte(hex.EncodeToString(secret))) {
		t.Fatalf("manifest leaks secret")
	}
	kb, err := os.ReadFile(filepath.Join(dir, KeyslotFile))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(kb, secret) {
		t.Fatalf("keyslot contains plaintext secret")
	}
	if !bytes.HasPrefix(kb, []byte(keyslotMagic)) {
		t.Fatalf("keyslot magic missing")
	}
	ob, err := os.ReadFile(filepath.Join(dir, OracleFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(ob)) != created.OracleHex {
		t.Fatalf("oracle.sha256 = %q, want %q", strings.TrimSpace(string(ob)), created.OracleHex)
	}
	var raw map[string]any
	if err := json.Unmarshal(mb, &raw); err != nil {
		t.Fatalf("manifest not JSON: %v", err)
	}
	for _, forbidden := range []string{"needle", "needle_name", "secret", "pin"} {
		if _, ok := raw[forbidden]; ok {
			t.Fatalf("manifest contains forbidden key %q", forbidden)
		}
	}

	// OpenDrive / oracle APIs.
	d, err := OpenDrive(dir)
	if err != nil {
		t.Fatalf("OpenDrive: %v", err)
	}
	if d.Dir != dir || d.Version != Version || d.Config != cfg || !d.PINProtected || !d.HasOracle {
		t.Fatalf("OpenDrive metadata = %+v", d)
	}
	if d.OracleHex != created.OracleHex {
		t.Fatalf("Drive.OracleHex = %q, want %q", d.OracleHex, created.OracleHex)
	}
	stored, err := Oracle(dir)
	if err != nil || stored != created.OracleHex {
		t.Fatalf("Oracle = %q, %v; want %q", stored, err, created.OracleHex)
	}
	computed, err := ComputeOracle(dir)
	if err != nil || computed != created.OracleHex {
		t.Fatalf("ComputeOracle = %q, %v; want %q", computed, err, created.OracleHex)
	}
	if err := VerifyOracle(dir); err != nil {
		t.Fatalf("VerifyOracle: %v", err)
	}

	// Recovery with progress.
	var revents []Progress
	got, err := RecoverContext(context.Background(), dir, created.Needle, "123", func(p Progress) {
		revents = append(revents, p)
	})
	if err != nil {
		t.Fatalf("RecoverContext: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("recovered secret mismatch")
	}
	clear(got)
	rseen, doneSeen := 0, 0
	for _, p := range revents {
		switch p.Phase {
		case PhaseOracle:
		case PhaseRound:
			rseen++
			if p.Round != rseen || p.Rounds != cfg.Rounds || p.Done != p.Round {
				t.Fatalf("bad recover round progress %+v", p)
			}
		case PhaseDone:
			doneSeen++
		default:
			t.Fatalf("unexpected recover phase %q", p.Phase)
		}
	}
	if rseen != cfg.Rounds || doneSeen != 1 {
		t.Fatalf("recover progress rounds=%d done=%d", rseen, doneSeen)
	}

	// Convenience Recover + persistence across a fresh OpenDrive.
	again, err := Recover(dir, created.Needle, "123")
	if err != nil || !bytes.Equal(again, secret) {
		t.Fatalf("Recover = %v, %v", again, err)
	}
	clear(again)
	if d2, err := OpenDrive(dir); err != nil || d2.OracleHex != created.OracleHex || d2.Config != cfg {
		t.Fatalf("reopen after recover = %+v, %v", d2, err)
	}
}

// hexDigit is a tiny helper for bucket directory names in tests.
func hexDigit(n int) byte {
	if n < 10 {
		return byte('0' + n)
	}
	return byte('a' + n - 10)
}

func checkMode(t *testing.T, path string, perm os.FileMode, isDir bool) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if isDir != fi.IsDir() {
		t.Fatalf("%s isDir=%v, want %v", path, fi.IsDir(), isDir)
	}
	if fi.Mode().Perm() != perm {
		t.Fatalf("%s mode = %o, want %o", path, fi.Mode().Perm(), perm)
	}
}

func TestWrongNeedleAndPINRejected(t *testing.T) {
	dir, created := mustCreate(t, CreateOpts{PIN: "123", Oracle: true}, testSecret())
	paths := needlePaths(t, dir)
	otherRel := ""
	for _, p := range paths {
		if p != bucketFor(created.Needle)+"/"+created.Needle {
			otherRel = p
			break
		}
	}
	if otherRel == "" {
		t.Fatal("no other needle found")
	}
	otherName := filepath.Base(otherRel)
	missingName := strings.Repeat("0", 32)

	cases := []struct {
		name, needle, pin string
		wantErr           error
	}{
		{"wrong pin", created.Needle, "124", ErrAuth},
		{"empty pin on pin drive", created.Needle, "", ErrAuth},
		{"wrong existing needle", otherName, "123", ErrAuth},
		{"missing needle", missingName, "123", ErrAuth},
		{"both wrong", otherName, "999", ErrAuth},
		{"traversal needle", "../haystack.json", "123", ErrNeedleName},
		{"slash needle", "a/b", "123", ErrNeedleName},
		{"dot needle", ".", "123", ErrNeedleName},
		{"empty needle", "", "123", ErrNeedleName},
		{"bad pin format", created.Needle, "12", ErrPIN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Recover(dir, tc.needle, tc.pin)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Recover(%q,%q) err = %v, want %v", tc.needle, tc.pin, err, tc.wantErr)
			}
			if got != nil {
				t.Fatalf("failed recovery returned secret %x", got)
			}
		})
	}
	// Correct recovery still works afterward.
	got, err := Recover(dir, created.Needle, "123")
	if err != nil || !bytes.Equal(got, testSecret()) {
		t.Fatalf("correct recovery after failures = %x, %v", got, err)
	}
}

func TestNoPINNoOracleAndOfflineOracle(t *testing.T) {
	dir, created := mustCreate(t, CreateOpts{PIN: "", Oracle: false}, testSecret())
	if created.PINProtected || created.OracleHex != "" {
		t.Fatalf("Created = %+v, want no pin/no oracle", created)
	}
	if _, err := os.Lstat(filepath.Join(dir, OracleFile)); !os.IsNotExist(err) {
		t.Fatalf("oracle.sha256 exists on no-oracle drive: %v", err)
	}
	if _, err := Oracle(dir); !errors.Is(err, ErrNoOracle) {
		t.Fatalf("Oracle() = %v, want ErrNoOracle", err)
	}
	if err := VerifyOracle(dir); !errors.Is(err, ErrNoOracle) {
		t.Fatalf("VerifyOracle() = %v, want ErrNoOracle", err)
	}
	d, err := OpenDrive(dir)
	if err != nil {
		t.Fatalf("OpenDrive: %v", err)
	}
	if d.HasOracle || d.OracleHex != "" || d.PINProtected {
		t.Fatalf("Drive = %+v, want no pin/no oracle", d)
	}
	got, err := Recover(dir, created.Needle, "")
	if err != nil || !bytes.Equal(got, testSecret()) {
		t.Fatalf("Recover no pin = %x, %v", got, err)
	}
	if _, err := Recover(dir, created.Needle, "123"); !errors.Is(err, ErrAuth) {
		t.Fatalf("Recover with PIN on no-PIN drive err = %v, want ErrAuth", err)
	}

	// Offline fingerprint: deterministic, and changes when ANY needle
	// changes even though the drive has no oracle to warn on recovery.
	o1, err := ComputeOracle(dir)
	if err != nil {
		t.Fatalf("ComputeOracle: %v", err)
	}
	o2, err := ComputeOracle(dir)
	if err != nil || o1 != o2 || len(o1) != 64 {
		t.Fatalf("ComputeOracle not deterministic: %q %q %v", o1, o2, err)
	}
	otherRel := ""
	for _, p := range needlePaths(t, dir) {
		if p != bucketFor(created.Needle)+"/"+created.Needle {
			otherRel = p
			break
		}
	}
	if otherRel == "" {
		t.Fatal("no other needle")
	}
	flapNeedle(t, dir, otherRel)
	o3, err := ComputeOracle(dir)
	if err != nil {
		t.Fatalf("ComputeOracle after flap: %v", err)
	}
	if o3 == o1 {
		t.Fatal("offline oracle did not change after needle bit flip")
	}
	// No oracle on the drive means recovery still works (the changed
	// needle was not the remembered one) — exactly why the spec warns
	// users to store the offline fingerprint.
	got, err = Recover(dir, created.Needle, "")
	if err != nil || !bytes.Equal(got, testSecret()) {
		t.Fatalf("Recover after off-needle bitrot = %x, %v", got, err)
	}
}

func TestOracleDetectsBitRotAndTamper(t *testing.T) {
	dir, created := mustCreate(t, CreateOpts{Oracle: true}, testSecret())
	otherRel := ""
	for _, p := range needlePaths(t, dir) {
		if p != bucketFor(created.Needle)+"/"+created.Needle {
			otherRel = p
			break
		}
	}
	if otherRel == "" {
		t.Fatal("no other needle")
	}
	before, err := ComputeOracle(dir)
	if err != nil || before != created.OracleHex {
		t.Fatalf("ComputeOracle = %q, %v; want %q", before, err, created.OracleHex)
	}

	// Flip one byte of a needle (bit rot).
	flapNeedle(t, dir, otherRel)
	if err := VerifyOracle(dir); !errors.Is(err, ErrOracleMismatch) {
		t.Fatalf("VerifyOracle after bit flip = %v, want ErrOracleMismatch", err)
	}
	got, err := Recover(dir, created.Needle, "")
	if !errors.Is(err, ErrOracleMismatch) {
		t.Fatalf("Recover after bit flip = %v, want ErrOracleMismatch", err)
	}
	if got != nil {
		t.Fatal("recovery returned secret despite oracle mismatch")
	}

	// Restore: drive healthy again.
	flapNeedle(t, dir, otherRel)
	if err := VerifyOracle(dir); err != nil {
		t.Fatalf("VerifyOracle after restore: %v", err)
	}
	got, err = Recover(dir, created.Needle, "")
	if err != nil || !bytes.Equal(got, testSecret()) {
		t.Fatalf("Recover after restore = %x, %v", got, err)
	}

	// Tamper with stored oracle digest -> mismatch.
	oraclePath := filepath.Join(dir, OracleFile)
	origOracle, err := os.ReadFile(oraclePath)
	if err != nil {
		t.Fatal(err)
	}
	bad := []byte(created.OracleHex)
	if bad[0] == '0' {
		bad[0] = '1'
	} else {
		bad[0] = '0'
	}
	if err := os.WriteFile(oraclePath, append(bad, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOracle(dir); !errors.Is(err, ErrOracleMismatch) {
		t.Fatalf("VerifyOracle tampered digest = %v, want ErrOracleMismatch", err)
	}
	if err := os.WriteFile(oraclePath, origOracle, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOracle(dir); err != nil {
		t.Fatalf("VerifyOracle restored digest: %v", err)
	}

	// Delete oracle file: OpenDrive/VerifyOracle/Recover report ErrNoOracle.
	if err := os.Remove(oraclePath); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOracle(dir); !errors.Is(err, ErrNoOracle) {
		t.Fatalf("VerifyOracle missing = %v, want ErrNoOracle", err)
	}
	if _, err := OpenDrive(dir); !errors.Is(err, ErrNoOracle) {
		t.Fatalf("OpenDrive missing oracle = %v, want ErrNoOracle", err)
	}
	if _, err := Recover(dir, created.Needle, ""); err == nil {
		t.Fatal("Recover with missing oracle succeeded")
	}
}

func TestOracleAlgorithmDeterministic(t *testing.T) {
	dir := t.TempDir()
	// Create files in reverse order to prove ordering is by sorted path.
	write := func(rel, content string) {
		p := filepath.Join(dir, NeedlesDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("ff/second", "BBBB")
	write("00/first", "AAAA")

	// Expected: domain + u32(len path)+path+u32(len content)+content in
	// sorted relative path order (00/first then ff/second).
	h := sha256.New()
	h.Write([]byte(oracleDomain))
	for _, e := range []struct{ rel, content string }{
		{"00/first", "AAAA"},
		{"ff/second", "BBBB"},
	} {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(e.rel)))
		h.Write(lb[:])
		h.Write([]byte(e.rel))
		binary.BigEndian.PutUint32(lb[:], uint32(len(e.content)))
		h.Write(lb[:])
		h.Write([]byte(e.content))
	}
	want := hex.EncodeToString(h.Sum(nil))
	got, err := ComputeOracle(dir)
	if err != nil {
		t.Fatalf("ComputeOracle: %v", err)
	}
	if got != want {
		t.Fatalf("ComputeOracle = %s, want %s", got, want)
	}
}

func TestRefusesNonEmptyAndHandlesEmptyDir(t *testing.T) {
	secret := testSecret()
	dir, created := mustCreate(t, CreateOpts{Oracle: true}, secret)

	// Same drive cannot be overwritten.
	if _, err := Create(dir, secret, CreateOpts{Config: tinyConfig()}); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("Create on existing drive = %v, want ErrNotEmpty", err)
	}
	// Original still intact.
	got, err := Recover(dir, created.Needle, "")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("original drive damaged by refused Create: %x, %v", got, err)
	}

	// Arbitrary non-empty directory refused.
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "keep.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(other, secret, CreateOpts{Config: tinyConfig()}); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("Create on non-empty dir = %v, want ErrNotEmpty", err)
	}
	if b, err := os.ReadFile(filepath.Join(other, "keep.txt")); err != nil || string(b) != "x" {
		t.Fatalf("existing file changed: %q %v", b, err)
	}

	// Existing EMPTY directory is accepted (and chmod 0700).
	empty := t.TempDir()
	if err := os.Chmod(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	c2, err := Create(empty, secret, CreateOpts{Config: tinyConfig(), PIN: "000"})
	if err != nil {
		t.Fatalf("Create in existing empty dir: %v", err)
	}
	checkMode(t, empty, 0o700, true)
	if got, err := Recover(empty, c2.Needle, "000"); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Recover existing-empty-dir drive: %x, %v", got, err)
	}

	// A file where the drive dir should be is rejected.
	fileDir := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(fileDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(fileDir, secret, CreateOpts{Config: tinyConfig()}); !errors.Is(err, ErrNotDir) {
		t.Fatalf("Create on file = %v, want ErrNotDir", err)
	}
}

func TestConfigAndInputBounds(t *testing.T) {
	valid := tinyConfig()
	if valid.Validate() != nil {
		t.Fatal("tinyConfig should be valid")
	}
	badConfigs := []struct {
		name string
		cfg  Config
	}{
		{"zero", Config{}},
		{"needles 0", func() Config { c := valid; c.Needles = 0; return c }()},
		{"needles too many", func() Config { c := valid; c.Needles = MaxNeedles + 1; return c }()},
		{"rounds 0", func() Config { c := valid; c.Rounds = 0; return c }()},
		{"rounds too many", func() Config { c := valid; c.Rounds = MaxRounds + 1; return c }()},
		{"threads 0", func() Config { c := valid; c.ArgonThreads = 0; return c }()},
		{"threads too many", func() Config { c := valid; c.ArgonThreads = MaxArgonThreads + 1; return c }()},
		{"time 0", func() Config { c := valid; c.ArgonTime = 0; return c }()},
		{"time too high", func() Config { c := valid; c.ArgonTime = MaxArgonTime + 1; return c }()},
		{"mem too small for threads", func() Config { c := valid; c.ArgonThreads = 4; c.ArgonMemKiB = 31; return c }()},
		{"mem above ceiling", func() Config { c := valid; c.ArgonMemKiB = MaxArgonMemKiB + 1; return c }()},
		{"keylen 0", func() Config { c := valid; c.KeyLen = 0; return c }()},
		{"keylen 16", func() Config { c := valid; c.KeyLen = 16; return c }()},
	}
	for _, tc := range badConfigs {
		t.Run("config/"+tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); !errors.Is(err, ErrConfig) {
				t.Fatalf("Validate = %v, want ErrConfig", err)
			}
			dir := filepath.Join(t.TempDir(), "d")
			if _, err := Create(dir, testSecret(), CreateOpts{Config: tc.cfg}); !errors.Is(err, ErrConfig) {
				t.Fatalf("Create with bad config = %v, want ErrConfig", err)
			}
			if _, err := os.Lstat(dir); !os.IsNotExist(err) {
				t.Fatalf("Create created dir despite bad config")
			}
		})
	}

	dir := filepath.Join(t.TempDir(), "d")
	if _, err := Create(dir, nil, CreateOpts{Config: valid}); !errors.Is(err, ErrSecret) {
		t.Fatalf("empty secret = %v, want ErrSecret", err)
	}
	if _, err := Create(dir, make([]byte, MaxSecretLen+1), CreateOpts{Config: valid}); !errors.Is(err, ErrSecret) {
		t.Fatalf("oversized secret = %v, want ErrSecret", err)
	}
	if _, err := Create(dir, testSecret(), CreateOpts{Config: valid, PIN: "12a"}); !errors.Is(err, ErrPIN) {
		t.Fatalf("bad PIN = %v, want ErrPIN", err)
	}
	if _, err := Create(dir, testSecret(), CreateOpts{Config: valid, NeedleName: "../escape"}); !errors.Is(err, ErrNeedleName) {
		t.Fatalf("bad needle name = %v, want ErrNeedleName", err)
	}
	if _, err := Create("", testSecret(), CreateOpts{Config: valid}); !errors.Is(err, ErrEmptyDir) {
		t.Fatalf("empty dir = %v, want ErrEmptyDir", err)
	}
}

func TestCustomNeedleNameAndLeadingZeroPIN(t *testing.T) {
	secret := testSecret()
	dir, created := mustCreate(t, CreateOpts{
		PIN:        "007",
		Oracle:     true,
		NeedleName: "tundra-pelican",
	}, secret)
	if created.Needle != "tundra-pelican" {
		t.Fatalf("Needle = %q", created.Needle)
	}
	mb, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mb), "tundra-pelican") {
		t.Fatal("manifest leaks custom needle name")
	}
	got, err := Recover(dir, "tundra-pelican", "007")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Recover custom = %x, %v", got, err)
	}
	if _, err := Recover(dir, "tundra-pelican", "7"); !errors.Is(err, ErrPIN) {
		t.Fatalf("short PIN = %v, want ErrPIN", err)
	}
	if _, err := Recover(dir, "tundra-pelican", "008"); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong PIN = %v, want ErrAuth", err)
	}
}

func TestManifestAndKeyslotTamper(t *testing.T) {
	secret := testSecret()

	t.Run("missing manifest is not a drive", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := OpenDrive(dir); !errors.Is(err, ErrNotDrive) {
			t.Fatalf("OpenDrive = %v, want ErrNotDrive", err)
		}
	})

	t.Run("malformed manifest", func(t *testing.T) {
		dir, _ := mustCreate(t, CreateOpts{Oracle: true}, secret)
		if err := os.WriteFile(filepath.Join(dir, ManifestFile), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDrive(dir); !errors.Is(err, ErrNotDrive) {
			t.Fatalf("OpenDrive = %v, want ErrNotDrive", err)
		}
	})

	t.Run("unknown manifest field rejected", func(t *testing.T) {
		dir, _ := mustCreate(t, CreateOpts{Oracle: true}, secret)
		p := filepath.Join(dir, ManifestFile)
		b, _ := os.ReadFile(p)
		s := strings.Replace(string(b), `"version": 1,`, `"version": 1, "evil": true,`, 1)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDrive(dir); !errors.Is(err, ErrNotDrive) {
			t.Fatalf("OpenDrive = %v, want ErrNotDrive", err)
		}
	})

	t.Run("wrong format/version", func(t *testing.T) {
		dir, _ := mustCreate(t, CreateOpts{Oracle: true}, secret)
		p := filepath.Join(dir, ManifestFile)
		b, _ := os.ReadFile(p)
		s := strings.Replace(string(b), `"version": 1`, `"version": 2`, 1)
		if s == string(b) {
			t.Fatal("test replace failed")
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDrive(dir); !errors.Is(err, ErrNotDrive) {
			t.Fatalf("OpenDrive = %v, want ErrNotDrive", err)
		}
	})

	t.Run("tampered config in manifest", func(t *testing.T) {
		dir, created := mustCreate(t, CreateOpts{Oracle: true}, secret)
		p := filepath.Join(dir, ManifestFile)
		b, _ := os.ReadFile(p)
		// Change rounds 3 -> 4 (still valid config, but wrong AAD/chain).
		s := strings.Replace(string(b), `"rounds": 3`, `"rounds": 4`, 1)
		if s == string(b) {
			t.Fatal("test replace failed")
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		d, err := OpenDrive(dir)
		if err != nil {
			t.Fatalf("OpenDrive valid-but-changed config: %v", err)
		}
		if d.Config.Rounds != 4 {
			t.Fatalf("rounds = %d", d.Config.Rounds)
		}
		if _, err := Recover(dir, created.Needle, ""); !errors.Is(err, ErrAuth) {
			t.Fatalf("Recover with tampered config = %v, want ErrAuth", err)
		}
	})

	t.Run("manifest argon ceiling", func(t *testing.T) {
		dir, _ := mustCreate(t, CreateOpts{Oracle: true}, secret)
		p := filepath.Join(dir, ManifestFile)
		b, _ := os.ReadFile(p)
		s := strings.Replace(string(b), `"argon_mem_kib": 64`, `"argon_mem_kib": 99999999`, 1)
		if s == string(b) {
			t.Fatal("test replace failed")
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDrive(dir); !errors.Is(err, ErrConfig) {
			t.Fatalf("OpenDrive huge argon = %v, want ErrConfig", err)
		}
	})

	t.Run("keyslot tamper and corruption", func(t *testing.T) {
		dir, created := mustCreate(t, CreateOpts{Oracle: true}, secret)
		kp := filepath.Join(dir, KeyslotFile)
		orig, err := os.ReadFile(kp)
		if err != nil {
			t.Fatal(err)
		}
		// Flip a ciphertext byte: structure OK, AEAD auth fails.
		tampered := append([]byte(nil), orig...)
		tampered[len(tampered)-1] ^= 0x01
		if err := os.WriteFile(kp, tampered, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Recover(dir, created.Needle, ""); !errors.Is(err, ErrAuth) {
			t.Fatalf("Recover tampered ciphertext = %v, want ErrAuth", err)
		}
		// Corrupt magic: structure rejected.
		badMagic := append([]byte(nil), orig...)
		badMagic[0] ^= 0xff
		if err := os.WriteFile(kp, badMagic, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDrive(dir); !errors.Is(err, ErrTampered) {
			t.Fatalf("OpenDrive bad keyslot magic = %v, want ErrTampered", err)
		}
		// Missing keyslot.
		if err := os.Remove(kp); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDrive(dir); !errors.Is(err, ErrNotDrive) {
			t.Fatalf("OpenDrive missing keyslot = %v, want ErrNotDrive", err)
		}
		// Restore and confirm healthy.
		if err := os.WriteFile(kp, orig, 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := Recover(dir, created.Needle, ""); err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("Recover restored = %x, %v", got, err)
		}
	})

	t.Run("bad salt", func(t *testing.T) {
		dir, _ := mustCreate(t, CreateOpts{Oracle: true}, secret)
		p := filepath.Join(dir, ManifestFile)
		b, _ := os.ReadFile(p)
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		m["salt"] = "zzzz"
		nb, _ := json.Marshal(m)
		if err := os.WriteFile(p, nb, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDrive(dir); !errors.Is(err, ErrTampered) {
			t.Fatalf("OpenDrive bad salt = %v, want ErrTampered", err)
		}
	})
}

func TestCancellationBetweenRoundsAndCreate(t *testing.T) {
	secret := testSecret()

	// Cancelled before create: no dir made.
	dir := filepath.Join(t.TempDir(), "drive")
	ctx0, cancel0 := context.WithCancel(context.Background())
	cancel0()
	if _, err := CreateContext(ctx0, dir, secret, CreateOpts{Config: tinyConfig()}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Create canceled = %v, want context.Canceled", err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatal("canceled Create created the drive dir")
	}

	// Cancel during needle writing.
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	dir1 := filepath.Join(t.TempDir(), "drive1")
	_, err := CreateContext(ctx1, dir1, secret, CreateOpts{Config: tinyConfig()}, func(p Progress) {
		if p.Phase == PhaseNeedles && p.Done >= 1 {
			cancel1()
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Create canceled mid-needles = %v, want context.Canceled", err)
	}
	// No manifest: partial drive must not be recognized.
	if _, err := OpenDrive(dir1); !errors.Is(err, ErrNotDrive) {
		t.Fatalf("partial drive OpenDrive = %v, want ErrNotDrive", err)
	}

	// Cancel during recovery after round 1.
	goodDir, created := mustCreate(t, CreateOpts{Oracle: true}, secret)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	got, err := RecoverContext(ctx2, goodDir, created.Needle, "", func(p Progress) {
		if p.Phase == PhaseRound && p.Round == 1 {
			cancel2()
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Recover canceled = %v, want context.Canceled", err)
	}
	if got != nil {
		t.Fatal("canceled recovery returned secret")
	}

	// Pre-canceled recovery fails fast.
	ctx3, cancel3 := context.WithCancel(context.Background())
	cancel3()
	if _, err := RecoverContext(ctx3, goodDir, created.Needle, "", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled Recover = %v, want context.Canceled", err)
	}
}

func TestConcurrentRecoverReads(t *testing.T) {
	secret := testSecret()
	dir, created := mustCreate(t, CreateOpts{PIN: "321", Oracle: true}, secret)
	const n = 4
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := Recover(dir, created.Needle, "321")
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, secret) {
				errs <- errors.New("secret mismatch")
				return
			}
			clear(got)
			if err := VerifyOracle(dir); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent read error: %v", err)
	}
}

func TestLongPINSecretsAllowed(t *testing.T) {
	// Secrets are opaque bytes: 1 byte, 32 bytes, and MaxSecretLen all work.
	for _, n := range []int{1, 32, MaxSecretLen} {
		secret := bytes.Repeat([]byte{byte(n)}, n)
		dir, created := mustCreate(t, CreateOpts{Oracle: false}, secret)
		got, err := Recover(dir, created.Needle, "")
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("secret len %d: round trip failed: %v", n, err)
		}
	}
}
