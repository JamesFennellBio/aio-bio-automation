package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/eon"
	"qslims/internal/feed"
	"qslims/internal/ledger"
	"qslims/internal/server"
	"qslims/internal/transport"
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

// TestBroadcastFeedWithServerLedger: the run path's feed wiring serves the
// server ledger's sealed cipher bytes and the canonical checkpoint, never the
// plaintext entry body.
func TestBroadcastFeedWithServerLedger(t *testing.T) {
	dir := t.TempDir()
	if err := server.Init(dir, "Cmd Broadcast Lab", []string{"localhost"}, false); err != nil {
		t.Fatal(err)
	}
	led, _, _, err := serverLedger(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer led.Close()
	const secret = "CMD-BROADCAST-PLAINTEXT-SECRET"
	r, err := led.Append(ledger.Entry{Origin: "server", Actor: "system", Kind: "test", Body: []byte(secret)})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.Open(server.Config{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	h := feed.New(srv, led)
	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://lab.test"+path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if bytes.Contains(rec.Body.Bytes(), []byte(secret)) {
			t.Fatalf("%s leaked plaintext", path)
		}
		return rec
	}

	rec := get("/qslims/cipher/" + strconv.FormatUint(r.Seq, 10))
	if rec.Code != http.StatusOK {
		t.Fatalf("cipher status %d", rec.Code)
	}
	env, err := led.Cipher(r.Seq)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rec.Body.Bytes(), env) {
		t.Fatal("cipher body differs from ledger.Cipher")
	}

	rec = get("/qslims/checkpoint")
	if rec.Code != http.StatusOK {
		t.Fatalf("checkpoint status %d", rec.Code)
	}
	var cp transport.Checkpoint
	if err := json.Unmarshal(rec.Body.Bytes(), &cp); err != nil {
		t.Fatal(err)
	}
	want := srv.Checkpoint()
	if cp.Leaves != want.Leaves || cp.Root != want.Root || cp.ServerSig != want.ServerSig {
		t.Fatalf("checkpoint = %+v, want %+v", cp, want)
	}
}
