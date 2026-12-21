package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"qslims/internal/crypto/pw"
	"qslims/internal/fido2"
)

const fido2TestPIN = "123456"

func fido2Key(b byte) []byte { return bytes.Repeat([]byte{b}, 64) }

func fakeFIDO2Hooks(t *testing.T, credID []byte) {
	t.Helper()
	oldCreate, oldDerive := createFIDO2Credential, deriveFIDO2Secret
	t.Cleanup(func() {
		createFIDO2Credential, deriveFIDO2Secret = oldCreate, oldDerive
	})
	createFIDO2Credential = func(o fido2.Options) (fido2.Credential, error) {
		if o.PIN != fido2TestPIN {
			return fido2.Credential{}, fido2.ErrPINRequired
		}
		rp := o.RPID
		if rp == "" {
			rp = fido2.DefaultRPID
		}
		return fido2.Credential{RPID: rp, UserID: []byte("user"), CredentialID: credID, UV: o.UV || o.PIN != ""}, nil
	}
	deriveFIDO2Secret = func(c fido2.Credential, salt []byte, o fido2.AssertOptions) ([]byte, error) {
		if err := fido2.ValidateSalt(salt); err != nil {
			return nil, err
		}
		if o.PIN != fido2TestPIN {
			return nil, fido2.ErrPINRequired
		}
		h := sha256.New()
		h.Write([]byte("qslims test fido2 hmac\n"))
		h.Write(c.CredentialID)
		h.Write(salt)
		if c.UV {
			h.Write([]byte{1})
		}
		return h.Sum(nil), nil
	}
}

func TestFIDO2SlotAddUnlock(t *testing.T) {
	fakeFIDO2Hooks(t, []byte("cred-a"))
	dir := t.TempDir()
	v, err := Create(dir, Keyfile, "base", fido2Key(1), pw.Params{})
	if err != nil {
		t.Fatal(err)
	}
	n, err := v.AddFIDO2Slot("yubikey", fido2.Options{RPID: fido2.DefaultRPID, PIN: fido2TestPIN, UV: true, UserID: []byte("u")})
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	slots := v.Slots()
	if len(slots) != 2 || slots[1].Kind != FIDO2 || slots[1].Label != "yubikey" || slots[1].KDF != "BLAKE3-KDF" {
		t.Fatalf("%+v", slots)
	}
	if _, err := v.Put("lab.txt", []byte("data")); err != nil {
		t.Fatal(err)
	}
	desc := filepath.Join(dir, fido2StoreFile)
	fi, err := os.Stat(desc)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("descriptor stat: %v %v", err, fi)
	}
	st, err := loadFIDO2Store(dir)
	if err != nil {
		t.Fatal(err)
	}
	sc, ok := st.Slots["1"]
	if !ok || len(sc.Salt) != fido2.SaltLen || !bytes.Equal(sc.Credential.CredentialID, []byte("cred-a")) || !sc.Credential.UV {
		t.Fatalf("descriptor: %+v", st)
	}
	v.Lock()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.UnlockFIDO2("wrong", ""); !errors.Is(err, fido2.ErrPINRequired) {
		t.Fatalf("wrong pin: %v", err)
	}
	v2, slot, err := l.UnlockFIDO2(fido2TestPIN, "")
	if err != nil || slot != n {
		t.Fatal(slot, err)
	}
	if got, err := v2.Get("lab.txt"); err != nil || string(got) != "data" {
		t.Fatal(string(got), err)
	}
	v2.Lock()

	// tampered descriptor bytes are refused before touching the token
	os.WriteFile(desc, []byte("garbage"), 0o600)
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l2.UnlockFIDO2(fido2TestPIN, ""); !errors.Is(err, ErrFIDO2Slot) {
		t.Fatalf("corrupt descriptor: %v", err)
	}
}

func TestFIDO2SlotWrongCredentialRejected(t *testing.T) {
	fakeFIDO2Hooks(t, []byte("cred-a"))
	dir := t.TempDir()
	v, err := Create(dir, Keyfile, "base", fido2Key(2), pw.Params{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.AddFIDO2Slot("key", fido2.Options{RPID: fido2.DefaultRPID, PIN: fido2TestPIN, UV: true}); err != nil {
		t.Fatal(err)
	}
	v.Lock()

	desc := filepath.Join(dir, fido2StoreFile)
	st, err := loadFIDO2Store(dir)
	if err != nil {
		t.Fatal(err)
	}
	sc := st.Slots["1"]
	sc.Credential.CredentialID = []byte("cred-b")
	st.Slots["1"] = sc
	b, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(desc, b, 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.UnlockFIDO2(fido2TestPIN, ""); !errors.Is(err, ErrLocked) {
		t.Fatalf("swapped credential opened vault: %v", err)
	}

	// short salt in descriptor is a descriptor error
	sc.Salt = make([]byte, 31)
	st.Slots["1"] = sc
	b, _ = json.MarshalIndent(st, "", "  ")
	os.WriteFile(desc, b, 0o600)
	l2, _ := Open(dir)
	if _, _, err := l2.UnlockFIDO2(fido2TestPIN, ""); !errors.Is(err, ErrFIDO2Slot) {
		t.Fatalf("short salt: %v", err)
	}
}

func TestFIDO2RawVaultSlot(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, fido2.SecretLen)
	dir := t.TempDir()
	v, err := Create(dir, FIDO2, "passkey", secret, pw.Params{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Put("a.txt", []byte("alpha")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.AddSlot(FIDO2, "prev", bytes.Repeat([]byte{0x43}, 32), pw.Params{}); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Unlock(FIDO2, bytes.Repeat([]byte{0x44}, 32)); !errors.Is(err, ErrLocked) {
		t.Fatalf("wrong fido2 secret: %v", err)
	}
	v2, slot, err := l.Unlock(FIDO2, secret)
	if err != nil || slot != 0 {
		t.Fatal(slot, err)
	}
	if got, err := v2.Get("a.txt"); err != nil || string(got) != "alpha" {
		t.Fatal(string(got), err)
	}
	v2.Lock()
}
