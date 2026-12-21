package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUsageAndUnknownCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	if rc := run(nil, &out, &errOut); rc != 2 || !strings.Contains(errOut.String(), "usage:") {
		t.Fatalf("no args: rc=%d err=%q", rc, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if rc := run([]string{"bogus"}, &out, &errOut); rc != 2 || !strings.Contains(errOut.String(), "unknown command") {
		t.Fatalf("unknown: rc=%d err=%q", rc, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if rc := run([]string{"help"}, &out, &errOut); rc != 0 || !strings.Contains(out.String(), "derive -cred") {
		t.Fatalf("help: rc=%d out=%q", rc, out.String())
	}
}

func TestDeriveAndMakeValidation(t *testing.T) {
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	badCred := filepath.Join(dir, "bad.json")
	os.WriteFile(badCred, []byte("not json"), 0o600)
	if rc := run([]string{"derive", "-cred", badCred, "-salt", strings.Repeat("00", 32)}, &out, &errOut); rc != 1 {
		t.Fatalf("bad cred rc=%d err=%q", rc, errOut.String())
	}
	goodCred := filepath.Join(dir, "cred.json")
	os.WriteFile(goodCred, []byte(`{"rp_id":"qslims.local","credential_id":"AQID"}`), 0o600)
	out.Reset()
	errOut.Reset()
	if rc := run([]string{"derive", "-cred", goodCred, "-salt", "00"}, &out, &errOut); rc != 1 || !strings.Contains(errOut.String(), "salt") {
		t.Fatalf("bad salt rc=%d err=%q", rc, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if rc := run([]string{"derive", "-cred", goodCred}, &out, &errOut); rc != 1 {
		t.Fatalf("missing salt rc=%d", rc)
	}
	out.Reset()
	errOut.Reset()
	credOut := filepath.Join(dir, "out.json")
	if rc := run([]string{"make", "-rp-id", "bad id", "-out", credOut}, &out, &errOut); rc != 1 {
		t.Fatalf("bad make opts rc=%d err=%q", rc, errOut.String())
	}
	if _, err := os.Stat(credOut); !os.IsNotExist(err) {
		t.Fatal("credential file written despite validation error")
	}
	out.Reset()
	errOut.Reset()
	if rc := run([]string{"make", "-out", credOut, "extra"}, &out, &errOut); rc != 1 {
		t.Fatalf("extra arg rc=%d err=%q", rc, errOut.String())
	}
}
