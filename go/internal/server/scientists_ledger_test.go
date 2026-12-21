package server

import (
	"bytes"
	"path/filepath"
	"testing"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/ledger"
)

// TestScientistKeyDecryptsLedger: PK_SCI keys from the server registry open
// entries sealed through the server's ledger recipient path.
func TestScientistKeyDecryptsLedger(t *testing.T) {
	dir := t.TempDir()
	seed, err := NewScientistSeed()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := hybrid.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddScientist(dir, "James", sk.Public(), false); err != nil {
		t.Fatal(err)
	}
	sci, err := ScientistKeys(dir)
	if err != nil || len(sci) != 1 {
		t.Fatalf("ScientistKeys: %v %d", err, len(sci))
	}
	eseed, _ := NewScientistSeed()
	eonSk, _ := hybrid.FromSeed(eseed)
	recipients := append([]*hybrid.PublicKey{eonSk.Public()}, sci...)
	ldir := filepath.Join(dir, "ledger")
	l, err := ledger.Open(ldir, recipients...)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("sealed server ledger entry")
	r, err := l.Append(ledger.Entry{Origin: "server", Actor: "system", Kind: "sci.test", Body: body})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l2, err := ledger.Open(ldir, recipients...)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	got, err := l2.Decrypt(r.Seq, sk)
	if err != nil {
		t.Fatal("PK_SCI decrypt:", err)
	}
	if got.Kind != "sci.test" || !bytes.Equal(got.Body, body) {
		t.Fatalf("decrypted entry: %+v", got)
	}
	// the eon key can read it too; a foreign scientist key cannot
	if _, err := l2.Decrypt(r.Seq, eonSk); err != nil {
		t.Fatal("eon decrypt:", err)
	}
	fseed, _ := NewScientistSeed()
	foreign, _ := hybrid.FromSeed(fseed)
	if _, err := l2.Decrypt(r.Seq, foreign); err == nil {
		t.Fatal("foreign key decrypted ledger entry")
	}
}
