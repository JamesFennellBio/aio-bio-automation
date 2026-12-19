package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qslims/internal/crypto/pw"
	"qslims/internal/flock"
)

// tests run the real code paths with cheap KDF costs
var cheap = pw.Params{Alg: pw.Argon2id, MemKiB: 64, Time: 1, Threads: 1}

func init() { floor.argonMiB, floor.argonT, floor.scryptN = 0, 1, 1 }

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 64) }

func newVault(t *testing.T) (*Vault, string) {
	dir := t.TempDir()
	v, err := Create(dir, Keyfile, "dev keyfile", key(1), pw.Params{})
	if err != nil {
		t.Fatal(err)
	}
	return v, dir
}

func TestSlots(t *testing.T) {
	v, dir := newVault(t)
	n, err := v.AddSlot(Password, "James", []byte("correct horse battery staple"), cheap)
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	v.Put("notes.txt", []byte("hello"))
	v.Lock()
	if _, err := v.Get("notes.txt"); !errors.Is(err, ErrLocked) {
		t.Fatal("locked vault still reads")
	}
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Slots()) != 2 || l.Slots()[1].Label != "James" || !strings.HasPrefix(l.Slots()[1].KDF, "Argon2id") {
		t.Fatalf("%+v", l.Slots())
	}
	if _, _, err := l.Unlock(Password, []byte("wrong horse battery staple")); !errors.Is(err, ErrLocked) {
		t.Fatal("wrong password opened the vault")
	}
	if _, _, err := l.Unlock(Keyfile, key(2)); !errors.Is(err, ErrLocked) {
		t.Fatal("wrong keyfile opened the vault")
	}
	v2, slot, err := l.Unlock(Password, []byte("correct horse battery staple"))
	if err != nil || slot != 1 {
		t.Fatal(slot, err)
	}
	if b, err := v2.Get("notes.txt"); err != nil || string(b) != "hello" {
		t.Fatal(string(b), err)
	}
	// remove the keyfile slot; it must be gone from disk, not just hidden
	if err := v2.RemoveSlot(0); err != nil {
		t.Fatal(err)
	}
	l, _ = Open(dir)
	if _, _, err := l.Unlock(Keyfile, key(1)); err == nil {
		t.Fatal("removed slot still opens")
	}
	if err := v2.RemoveSlot(1); !errors.Is(err, ErrLastSlot) {
		t.Fatal("removed the last slot:", err)
	}
	// short secrets / weak params refused
	if _, err := v2.AddSlot(Keyfile, "x", []byte("short"), pw.Params{}); !errors.Is(err, ErrSecret) {
		t.Fatal(err)
	}
	floor.argonMiB = 64
	if _, err := v2.AddSlot(Password, "x", []byte("long enough pw"), cheap); !errors.Is(err, ErrWeak) {
		t.Fatal("weak argon accepted:", err)
	}
	floor.argonMiB = 0
}

func TestAll32Slots(t *testing.T) {
	v, _ := newVault(t)
	for i := 1; i < Slots; i++ {
		if _, err := v.AddSlot(Recovery, "r", key(byte(i)), pw.Params{}); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := v.AddSlot(Recovery, "r", key(99), pw.Params{}); !errors.Is(err, ErrNoSlot) {
		t.Fatal("33rd slot:", err)
	}
	// every one of them opens it
	v.Lock()
	l, _ := Open(v.Dir())
	for _, n := range []int{0, 7, 31} {
		k := key(byte(n))
		if n == 0 {
			k = key(1)
		}
		v2, err := l.UnlockSlot(n, k)
		if err != nil {
			t.Fatal("slot", n, err)
		}
		v2.Lock()
	}
}

func TestHeaderTamper(t *testing.T) {
	v, dir := newVault(t)
	v.AddSlot(Recovery, "spare", key(7), pw.Params{})
	v.Lock()
	hp := filepath.Join(dir, headerF)
	good, _ := os.ReadFile(hp)
	// flip a byte in slot 1's label: slot 0 still unwraps MK, but the MAC catches it
	bad := append([]byte(nil), good...)
	bad[len(magic)+16+8+slotLen+1] ^= 1
	os.WriteFile(hp, bad, 0o600)
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Unlock(Keyfile, key(1)); !errors.Is(err, ErrHeader) {
		t.Fatal("tampered header accepted:", err)
	}
	// primary destroyed: the backup opens, and repairs the primary
	os.WriteFile(hp, []byte("garbage"), 0o600)
	l, err = Open(dir)
	if err != nil || !l.Repaired {
		t.Fatal(err)
	}
	v3, _, err := l.Unlock(Keyfile, key(1))
	if err != nil {
		t.Fatal("backup header did not open:", err)
	}
	v3.Lock()
	if b, _ := os.ReadFile(hp); !bytes.Equal(b, good) {
		t.Fatal("primary header not restored from backup")
	}
}

func TestObjects(t *testing.T) {
	v, dir := newVault(t)
	big := bytes.Repeat([]byte("0123456789abcdef"), 3*segSize/16+5) // 3+ segments
	for _, c := range []struct {
		name string
		data []byte
	}{{"a.txt", []byte("alpha")}, {"empty.md", nil}, {"big.csv", big}, {"exact.csv", make([]byte, segSize-2-9)}} {
		e, err := v.Put(c.name, c.data)
		if err != nil || e.Size != int64(len(c.data)) {
			t.Fatal(c.name, err)
		}
		got, err := v.Get(c.name)
		if err != nil || !bytes.Equal(got, c.data) {
			t.Fatalf("%s round trip: %v", c.name, err)
		}
	}
	// names and content are not on disk in the clear
	filepath.Walk(dir, func(p string, fi os.FileInfo, _ error) error {
		if fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			if bytes.Contains(b, []byte("alpha")) || bytes.Contains(b, []byte("big.csv")) || strings.Contains(p, "a.txt") {
				t.Errorf("plaintext leaked in %s", p)
			}
		}
		return nil
	})
	ls, bad, _ := v.List()
	if len(ls) != 4 || len(bad) != 0 || ls[0].Name != "a.txt" {
		t.Fatalf("%+v %+v", ls, bad)
	}
	objA, objBig := v.objPath(v.id("a.txt")), v.objPath(v.id("big.csv"))
	a, _ := os.ReadFile(objA)
	b, _ := os.ReadFile(objBig)
	// swap: big.csv's object put in a.txt's place
	os.WriteFile(objA, b, 0o600)
	if _, err := v.Get("a.txt"); !errors.Is(err, ErrTampered) {
		t.Fatal("swapped object accepted:", err)
	}
	// truncate big.csv by one whole segment: the last-flag catches it
	os.WriteFile(objA, a, 0o600)
	os.WriteFile(objBig, b[:len(b)-segCT], 0o600)
	if _, err := v.Get("big.csv"); !errors.Is(err, ErrTampered) {
		t.Fatal("truncated object accepted:", err)
	}
	// bit flip
	b[len(b)/2] ^= 1
	os.WriteFile(objBig, b, 0o600)
	if _, err := v.Get("big.csv"); !errors.Is(err, ErrTampered) {
		t.Fatal("flipped object accepted:", err)
	}
	ls, bad, _ = v.List()
	if len(ls) != 3 || len(bad) != 1 {
		t.Fatalf("list must report the bad object, not hide it: %d good %d bad", len(ls), len(bad))
	}
	// an object from ANOTHER vault never opens here, even under the right name
	v2, _ := newVault(t)
	v2.Put("a.txt", []byte("evil"))
	o2, _ := os.ReadFile(v2.objPath(v2.id("a.txt")))
	os.WriteFile(objA, o2, 0o600)
	if _, err := v.Get("a.txt"); !errors.Is(err, ErrTampered) {
		t.Fatal("foreign vault object accepted")
	}
	// rename re-binds to the new name
	os.WriteFile(objA, a, 0o600)
	if err := v.Rename("a.txt", "b.txt"); err != nil {
		t.Fatal(err)
	}
	if got, _ := v.Get("b.txt"); string(got) != "alpha" || v.Has("a.txt") {
		t.Fatal("rename")
	}
	// every write uses a fresh object key: same content, different ciphertext
	e1, _ := v.Put("same.txt", []byte("x"))
	e2, _ := v.Put("same.txt", []byte("x"))
	if e1.Obj == e2.Obj || e1.Hash != e2.Hash {
		t.Fatal("object key reused across writes")
	}
}

func TestNotAVault(t *testing.T) {
	if _, err := Open(t.TempDir()); !errors.Is(err, ErrNotVault) {
		t.Fatal(err)
	}
	_, dir := newVault(t)
	if _, err := Create(dir, Keyfile, "", key(1), pw.Params{}); !errors.Is(err, ErrExists) {
		t.Fatal("Create clobbered an existing vault")
	}
}

func TestOneUnlockerAtATime(t *testing.T) {
	v, dir := newVault(t)
	l, _ := Open(dir)
	if _, _, err := l.Unlock(Keyfile, key(1)); !errors.Is(err, flock.ErrInUse) {
		t.Fatal("second unlock of a live vault:", err)
	}
	v.Lock()
	v2, _, err := l.Unlock(Keyfile, key(1))
	if err != nil {
		t.Fatal("Lock did not release:", err)
	}
	v2.Lock()
}
