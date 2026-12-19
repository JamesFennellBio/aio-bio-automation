package files

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qslims/internal/crypto/pw"
	"qslims/internal/crypto/qhash"
	"qslims/internal/vault"
)

func TestCRUD(t *testing.T) {
	s, fresh, err := Open(filepath.Join(t.TempDir(), "docs"))
	if err != nil || !fresh {
		t.Fatal(err, fresh)
	}
	i, err := s.Create("run_014.csv", []byte("a,b\n1,2\n"))
	if err != nil || i.Kind != "csv" || i.Size != 8 || i.Hash != qhash.Fast([]byte("a,b\n1,2\n")) {
		t.Fatalf("%+v %v", i, err)
	}
	if _, err := s.Create("run_014.csv", nil); !errors.Is(err, ErrExists) {
		t.Fatal("create clobbered")
	}
	before, _ := s.List()
	if _, err := s.Write("run_014.csv", []byte("a,b\n1,3\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Rename("run_014.csv", "run_015.csv"); err != nil {
		t.Fatal(err)
	}
	s.Create("notes.md", []byte("# hi"))
	after, _ := s.List()
	ch := Diff(before, after)
	if len(ch) != 3 || ch[0].Name != "notes.md" || ch[0].Op != "added" || ch[1].Op != "removed" || ch[2].Op != "added" {
		t.Fatalf("%+v", ch)
	}
	if err := s.Delete("notes.md"); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.List(); len(l) != 1 || l[0].Name != "run_015.csv" {
		t.Fatalf("%+v", l)
	}
	if _, err := s.Write("x.txt", []byte{0xff, 0xfe}); !errors.Is(err, ErrBinary) {
		t.Fatal("binary accepted")
	}
}

func TestNamesCannotEscape(t *testing.T) {
	for _, bad := range []string{"", "../x.txt", "a/b.txt", `a\b.txt`, ".hidden.txt", "x.exe", "x", "x.TXT/..", "a\x00.txt", "a\nb.txt", "..", "/etc/passwd.txt"} {
		if ValidName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, ok := range []string{"run_014.csv", "SOP 7.md", "notes.TXT", "ünïcode.md"} {
		if ValidName(ok) != nil {
			t.Errorf("%q rejected", ok)
		}
	}
}

func TestSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	s, _, _ := Open(dir)
	secret := filepath.Join(t.TempDir(), "secret.txt")
	os.WriteFile(secret, []byte("nope"), 0o600)
	if err := os.Symlink(secret, filepath.Join(dir, "link.txt")); err != nil {
		t.Skip(err)
	}
	if _, err := s.Read("link.txt"); err == nil {
		t.Fatal("followed a symlink out of the directory")
	}
	if l, _ := s.List(); len(l) != 0 {
		t.Fatal("symlink listed")
	}
}

func TestVaultedStore(t *testing.T) {
	v, err := vault.Create(t.TempDir(), vault.Keyfile, "k", bytes.Repeat([]byte{9}, 64), pw.Params{})
	if err != nil {
		t.Fatal(err)
	}
	var s Store = &Vaulted{V: v}
	if _, err := s.Create("notes.md", []byte("# secret notes\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create("notes.md", nil); !errors.Is(err, ErrExists) {
		t.Fatal("create clobbered")
	}
	if _, err := s.Create("../x.txt", nil); !errors.Is(err, ErrName) {
		t.Fatal("bad name accepted")
	}
	// editor round trip through a RAM file
	p, checkin, err := s.Checkout("notes.md")
	if err != nil {
		t.Fatal(err)
	}
	if ram, ok := RAMDir(); ok && !strings.HasPrefix(p, ram) {
		t.Fatalf("checkout not on the RAM fs: %s", p)
	}
	os.WriteFile(p, []byte("# secret notes\nedited\n"), 0o600)
	os.WriteFile(p+".swp", []byte("editor junk"), 0o600)
	if err := checkin(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(p)); !os.IsNotExist(err) {
		t.Fatal("plaintext checkout dir left behind")
	}
	b, _ := s.Read("notes.md")
	if string(b) != "# secret notes\nedited\n" {
		t.Fatalf("checkin lost the edit: %q", b)
	}
	l, _ := s.List()
	if len(l) != 1 || l[0].Kind != "md" || l[0].Hash != qhash.Fast(b) {
		t.Fatalf("%+v", l)
	}
}
