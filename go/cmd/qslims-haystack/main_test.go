package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func field(t *testing.T, out, prefix string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	t.Fatalf("output missing line with prefix %q:\n%s", prefix, out)
	return ""
}

func writeSecretFile(t *testing.T) (string, []byte) {
	t.Helper()
	secret := []byte("0123456789abcdef0123456789abcdef")
	p := filepath.Join(t.TempDir(), "secret.bin")
	if err := os.WriteFile(p, secret, 0o600); err != nil {
		t.Fatal(err)
	}
	return p, secret
}

func TestCLICreateStatusOracleVerifyRecover(t *testing.T) {
	secretFile, secret := writeSecretFile(t)
	driveDir := filepath.Join(t.TempDir(), "drive")

	code, out, errOut := runCLI(t,
		"create", "-dir", driveDir, "-secret-file", secretFile,
		"-needles", "32", "-rounds", "2", "-argon-mib", "1", "-argon-t", "1", "-argon-p", "1",
		"-pin", "123", "-oracle", "-quiet")
	if code != 0 {
		t.Fatalf("create exit %d stderr=%s", code, errOut)
	}
	needle := field(t, out, "needle:")
	if needle == "" || strings.HasPrefix(needle, "^") {
		t.Fatalf("bad needle field: %q\n%s", needle, out)
	}
	if len(needle) != 32 {
		t.Fatalf("needle %q len=%d, want 32 hex", needle, len(needle))
	}
	if strings.Contains(errOut, "needles:") {
		t.Fatalf("-quiet still printed progress: %s", errOut)
	}
	if !strings.Contains(out, "pin: 3-digit") {
		t.Fatalf("create output missing pin line:\n%s", out)
	}
	oracleHex := field(t, out, "oracle:")
	if len(oracleHex) != 64 {
		t.Fatalf("oracle field = %q", oracleHex)
	}

	// status
	code, out, errOut = runCLI(t, "status", "-dir", driveDir)
	if code != 0 {
		t.Fatalf("status exit %d stderr=%s", code, errOut)
	}
	if strings.Contains(out, needle) {
		t.Fatal("status leaked needle filename")
	}
	for _, want := range []string{"needles: 32", "rounds: 2", "argon2id: mem=1024 KiB", "pin: 3-digit protected", "oracle: " + oracleHex} {
		if !strings.Contains(out, want) {
			t.Fatalf("status missing %q:\n%s", want, out)
		}
	}

	// oracle
	code, out, errOut = runCLI(t, "oracle", "-dir", driveDir)
	if code != 0 {
		t.Fatalf("oracle exit %d stderr=%s", code, errOut)
	}
	if field(t, out, "oracle:") != oracleHex || !strings.Contains(out, "status: OK") {
		t.Fatalf("oracle output:\n%s", out)
	}

	// verify
	code, out, errOut = runCLI(t, "verify", "-dir", driveDir)
	if code != 0 {
		t.Fatalf("verify exit %d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "verify: OK") || !strings.Contains(out, oracleHex+" OK") {
		t.Fatalf("verify output:\n%s", out)
	}

	// recover with raw output file
	outFile := filepath.Join(t.TempDir(), "recovered.bin")
	code, out, errOut = runCLI(t, "recover", "-dir", driveDir, "-needle", needle, "-pin", "123", "-out", outFile, "-quiet")
	if code != 0 {
		t.Fatalf("recover exit %d stderr=%s", code, errOut)
	}
	if got := field(t, out, "secret:"); got != hex.EncodeToString(secret) {
		t.Fatalf("recovered secret hex = %q, want %x", got, secret)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read -out file: %v", err)
	}
	if !bytes.Equal(raw, secret) {
		t.Fatalf("-out bytes mismatch")
	}
	fi, err := os.Stat(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("-out perm = %o, want 600", fi.Mode().Perm())
	}

	// wrong PIN: exit 1, no secret printed, error says wrong needle/PIN.
	code, out, errOut = runCLI(t, "recover", "-dir", driveDir, "-needle", needle, "-pin", "124", "-quiet")
	if code != 1 {
		t.Fatalf("wrong PIN exit %d, want 1", code)
	}
	if strings.Contains(out, "secret:") || strings.Contains(errOut, hex.EncodeToString(secret)) {
		t.Fatalf("wrong PIN leaked secret: out=%s err=%s", out, errOut)
	}
	if !strings.Contains(errOut, "wrong needle or PIN") {
		t.Fatalf("wrong PIN error = %q", errOut)
	}

	// Bit rot a needle -> verify/oracle/recover all fail on oracle mismatch.
	needlesRoot := filepath.Join(driveDir, "needles")
	var target string
	entries, err := os.ReadDir(needlesRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		sub, err := os.ReadDir(filepath.Join(needlesRoot, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if len(sub) > 0 {
			target = filepath.Join(needlesRoot, e.Name(), sub[0].Name())
			break
		}
	}
	if target == "" {
		t.Fatal("no needle file found")
	}
	nb, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	nb[0] ^= 0xff
	if err := os.WriteFile(target, nb, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI(t, "verify", "-dir", driveDir)
	if code != 1 || !strings.Contains(errOut, "oracle mismatch") {
		t.Fatalf("verify after bitrot: code=%d stderr=%s", code, errOut)
	}
	code, _, errOut = runCLI(t, "oracle", "-dir", driveDir)
	if code != 1 || !strings.Contains(errOut, "oracle mismatch") {
		t.Fatalf("oracle after bitrot: code=%d stderr=%s", code, errOut)
	}
	code, out, errOut = runCLI(t, "recover", "-dir", driveDir, "-needle", needle, "-pin", "123", "-quiet")
	if code != 1 || strings.Contains(out, hex.EncodeToString(secret)) {
		t.Fatalf("recover after bitrot: code=%d out=%s err=%s", code, out, errOut)
	}
}

func TestCLINoOracleOfflineAndErrors(t *testing.T) {
	secretFile, secret := writeSecretFile(t)
	driveDir := filepath.Join(t.TempDir(), "drive")

	// Progress (not quiet) should appear on stderr; create without oracle/pin.
	code, out, errOut := runCLI(t,
		"create", "-dir", driveDir, "-secret-file", secretFile,
		"-needles", "16", "-rounds", "1", "-argon-mib", "1", "-argon-t", "1", "-argon-p", "1",
		"-oracle=false")
	if code != 0 {
		t.Fatalf("create exit %d stderr=%s", code, errOut)
	}
	if !strings.Contains(errOut, "needles: 16/16") || !strings.Contains(errOut, "round: 1/1") {
		t.Fatalf("progress missing from stderr:\n%s", errOut)
	}
	if !strings.Contains(out, "oracle: none") || !strings.Contains(out, "pin: none") {
		t.Fatalf("create output:\n%s", out)
	}
	needle := field(t, out, "needle:")

	// verify on no-oracle drive computes an offline fingerprint.
	code, out, errOut = runCLI(t, "verify", "-dir", driveDir)
	if code != 0 {
		t.Fatalf("verify exit %d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "oracle: not stored on drive") || !strings.Contains(out, "offline fingerprint: ") {
		t.Fatalf("verify output:\n%s", out)
	}
	// oracle on no-oracle drive prints offline fingerprint.
	code, out, errOut = runCLI(t, "oracle", "-dir", driveDir)
	if code != 0 {
		t.Fatalf("oracle exit %d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "offline fingerprint: ") {
		t.Fatalf("oracle output:\n%s", out)
	}

	// Recover with no PIN works.
	code, out, errOut = runCLI(t, "recover", "-dir", driveDir, "-needle", needle, "-quiet")
	if code != 0 {
		t.Fatalf("recover exit %d stderr=%s", code, errOut)
	}
	if field(t, out, "secret:") != hex.EncodeToString(secret) {
		t.Fatalf("recover output:\n%s", out)
	}

	// Create refuses non-empty drive.
	code, _, errOut = runCLI(t, "create", "-dir", driveDir, "-secret-file", secretFile,
		"-needles", "8", "-rounds", "1", "-argon-mib", "1", "-argon-t", "1", "-quiet")
	if code != 1 || !strings.Contains(errOut, "not empty") {
		t.Fatalf("create on non-empty: code=%d stderr=%s", code, errOut)
	}

	// Missing args / bad flags.
	cases := [][]string{
		{"create", "-secret-file", secretFile},
		{"create", "-dir", driveDir},
		{"create", "-dir", driveDir, "-secret-file", secretFile, "-argon-mib", "0"},
		{"create", "-dir", driveDir, "-secret-file", secretFile, "-pin", "12"},
		{"recover", "-dir", driveDir},
		{"verify"},
		{"oracle"},
		{"status"},
	}
	for _, args := range cases {
		code, _, _ = runCLI(t, args...)
		if code != 1 {
			t.Errorf("args %v exit = %d, want 1", args, code)
		}
	}
	// Unknown command -> 2; help -> 0.
	if code, _, _ := runCLI(t, "bogus"); code != 2 {
		t.Fatalf("unknown command exit = %d, want 2", code)
	}
	if code, out, _ := runCLI(t, "help"); code != 0 || !strings.Contains(out, "usage: qslims-haystack") {
		t.Fatalf("help exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI(t); code != 2 {
		t.Fatalf("no args exit = %d, want 2", code)
	}
}
