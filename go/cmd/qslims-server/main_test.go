package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/eon"
	"qslims/internal/ledger"
	"qslims/internal/server"
)

// TestServerLedgerScientistDecrypt: a registered PK_SCI key decrypts a sealed
// server ledger entry through the real serverLedger path.
func TestServerLedgerScientistDecrypt(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "eon"), 0o755); err != nil {
		t.Fatal(err)
	}
	m, runes, err := eon.Forge(5, "Lab Eon", 2, []string{"A", "B", "C"}, nil, "test", true, "test")
	if err != nil {
		t.Fatal(err)
	}
	eon.Wipe(runes)
	if err := m.Save(filepath.Join(dir, "eon", "eon-5.public.json")); err != nil {
		t.Fatal(err)
	}
	seed, err := server.NewScientistSeed()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := hybrid.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.AddScientist(dir, "James", sk.Public(), false); err != nil {
		t.Fatal(err)
	}

	led, desc, eonNum, err := serverLedger(dir, false)
	if err != nil {
		t.Fatal("serverLedger:", err)
	}
	if eonNum != 5 {
		t.Fatalf("eon# %d, want 5", eonNum)
	}
	if desc == "" {
		t.Fatal("no ledger description")
	}
	body := []byte("sealed server event for the scientist")
	r, err := led.Append(ledger.Entry{Origin: "server", Actor: "system", Kind: "admin.test", Body: body})
	if err != nil {
		t.Fatal("append:", err)
	}
	if err := led.Close(); err != nil {
		t.Fatal(err)
	}

	// reopen the real path and decrypt with the registered PK_SCI private key
	led2, _, _, err := serverLedger(dir, false)
	if err != nil {
		t.Fatal("reopen:", err)
	}
	defer led2.Close()
	// another scientist key is refused
	otherSeed, _ := server.NewScientistSeed()
	other, _ := hybrid.FromSeed(otherSeed)
	if _, err := led2.Decrypt(r.Seq, other); err == nil {
		t.Fatal("unregistered scientist key decrypted server ledger entry")
	}
	got, err := led2.Decrypt(r.Seq, sk)
	if err != nil {
		t.Fatal("PK_SCI decrypt:", err)
	}
	if got.Kind != "admin.test" || got.Origin != "server" || !bytes.Equal(got.Body, body) {
		t.Fatalf("decrypted entry: %+v", got)
	}
}

func TestServerLedgerInsecureEonZero(t *testing.T) {
	dir := t.TempDir()
	led, _, eonNum, err := serverLedger(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer led.Close()
	if eonNum != 0 {
		t.Fatalf("insecure dev eon# %d, want 0", eonNum)
	}
}
