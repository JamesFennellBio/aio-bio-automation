package vault

import (
	"errors"
	"testing"

	"qslims/internal/crypto/pw"
)

func TestHaystackKeySlotHook(t *testing.T) {
	dir := t.TempDir()
	v, err := Create(dir, Recovery, "recovery", key(1), pw.Params{})
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("0123456789abcdef0123456789abcdef")
	n, err := v.AddHaystackSlot("usb haystack", secret)
	if err != nil || n != 1 {
		t.Fatalf("AddHaystackSlot: n=%d err=%v", n, err)
	}
	for _, bad := range [][]byte{nil, []byte("short"), make([]byte, MaxHaystackSecretLen+1)} {
		if _, err := v.AddHaystackSlot("bad", bad); !errors.Is(err, ErrHaystackSecret) {
			t.Fatalf("bad length %d: err=%v", len(bad), err)
		}
	}
	si := v.Slots()[1]
	if si.Kind != Haystack || si.Label != "usb haystack" {
		t.Fatalf("slot info %+v", si)
	}
	v.Lock()

	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.UnlockHaystack([]byte("short")); !errors.Is(err, ErrHaystackSecret) {
		t.Fatalf("short secret: %v", err)
	}
	if _, _, err := l.UnlockHaystack([]byte("fedcba9876543210fedcba9876543210")); !errors.Is(err, ErrLocked) {
		t.Fatalf("wrong secret: %v", err)
	}
	v2, slot, err := l.UnlockHaystack(secret)
	if err != nil || slot != 1 {
		t.Fatalf("unlock via haystack slot: slot=%d err=%v", slot, err)
	}
	defer v2.Lock()
	if _, err := v2.Put("lab.txt", []byte("sealed ok")); err != nil {
		t.Fatal(err)
	}
	if b, err := v2.Get("lab.txt"); err != nil || string(b) != "sealed ok" {
		t.Fatalf("get after haystack unlock: %q %v", b, err)
	}
}
