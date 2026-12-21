package opkeys

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/crypto/pw"
	"qslims/internal/crypto/sig"
	"qslims/internal/ledger"
	"qslims/internal/vault"
)

// the vault's production floor (64 MiB, t=3) is cheap enough for tests.
var cheap = pw.Params{Alg: pw.Argon2id, MemKiB: 64 << 10, Time: 3, Threads: 1}

func fixedSecret(s string) func(string) ([]byte, error) {
	return func(string) ([]byte, error) { return []byte(s), nil }
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeyfileBootstrapAndReopen(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "op.key")
	noPW := func(string) ([]byte, error) { t.Fatal("password prompt used with -keyfile"); return nil, nil }
	s, err := Ensure(Options{Dir: dir, Keyfile: kf, Params: cheap, AskSecret: noPW})
	if err != nil {
		t.Fatal(err)
	}
	if !s.CreatedVault || !s.CreatedKeys || s.Slot != 0 {
		t.Fatalf("created vault=%v keys=%v slot=%d", s.CreatedVault, s.CreatedKeys, s.Slot)
	}
	if b := mustRead(t, kf); len(b) != 64 {
		t.Fatalf("keyfile len %d", len(b))
	}
	if st, err := os.Stat(kf); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("keyfile perms: %v %v", st.Mode(), err)
	}
	sci := s.Keys.Sci.Public().Bytes()
	opPub := s.Keys.Signer.Public().Bytes()
	for _, pq := range []bool{false, true} {
		sg := s.Keys.Signer
		if pq {
			sg = s.Keys.SignerPQ
		}
		msg := []byte("rule table bytes")
		sig1, err := sg.Sign("qslims v1 rule table", msg)
		if err != nil {
			t.Fatal(err)
		}
		if err := sig.Verify(sg.Public(), "qslims v1 rule table", msg, sig1, pq); err != nil {
			t.Fatalf("pq=%v: %v", pq, err)
		}
	}
	if !s.Vault.Has(objName) {
		t.Fatal("identity object missing from vault")
	}
	s.Close()
	if s.Vault != nil || s.Keys != nil {
		t.Fatal("Close did not clear session")
	}
	s2, err := Ensure(Options{Dir: dir, Keyfile: kf, Params: cheap, AskSecret: noPW})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.CreatedVault || s2.CreatedKeys || s2.Slot != 0 {
		t.Fatalf("reopen created vault=%v keys=%v slot=%d", s2.CreatedVault, s2.CreatedKeys, s2.Slot)
	}
	if !bytes.Equal(sci, s2.Keys.Sci.Public().Bytes()) || !bytes.Equal(opPub, s2.Keys.Signer.Public().Bytes()) {
		t.Fatal("keys changed across reopen")
	}
}

func TestPasswordBootstrapCheapKDF(t *testing.T) {
	dir := t.TempDir()
	var prompts []string
	var secrets [][]byte
	ask := func(label string) ([]byte, error) {
		prompts = append(prompts, label)
		b := []byte("correct horse battery staple")
		secrets = append(secrets, b)
		return b, nil
	}
	s, err := Ensure(Options{Dir: dir, Params: cheap, AskSecret: ask})
	if err != nil {
		t.Fatal(err)
	}
	if len(prompts) != 2 || !s.CreatedVault || !s.CreatedKeys {
		t.Fatalf("prompts=%v created=%v/%v", prompts, s.CreatedVault, s.CreatedKeys)
	}
	for _, b := range secrets {
		for _, c := range b {
			if c != 0 {
				t.Fatal("passphrase not wiped after use")
			}
		}
	}
	sci := append([]byte(nil), s.Keys.Sci.Public().Bytes()...)
	s.Close()

	if _, err := Ensure(Options{Dir: dir, Params: cheap, AskSecret: fixedSecret("wrong horse battery staple")}); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	got := []byte("correct horse battery staple")
	s2, err := Ensure(Options{Dir: dir, Params: cheap, AskSecret: func(string) ([]byte, error) { return got, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.CreatedVault || s2.CreatedKeys || s2.Slot != 0 {
		t.Fatalf("reopen created vault=%v keys=%v slot=%d", s2.CreatedVault, s2.CreatedKeys, s2.Slot)
	}
	if !bytes.Equal(sci, s2.Keys.Sci.Public().Bytes()) {
		t.Fatal("scientist key changed across reopen")
	}
	for _, c := range got {
		if c != 0 {
			t.Fatal("unlock passphrase not wiped after use")
		}
	}
}

func TestBootstrapRejectsShortAndMismatch(t *testing.T) {
	for _, tc := range []struct {
		pw1, pw2 string
		want     error
	}{
		{"short", "short", ErrPassphrase},
		{"long enough passphrase", "different passphrase", ErrMismatch},
	} {
		dir := t.TempDir()
		n := 0
		ask := func(string) ([]byte, error) {
			n++
			if n == 1 {
				return []byte(tc.pw1), nil
			}
			return []byte(tc.pw2), nil
		}
		if _, err := Ensure(Options{Dir: dir, Params: cheap, AskSecret: ask}); !errors.Is(err, tc.want) {
			t.Fatalf("%q/%q: got %v want %v", tc.pw1, tc.pw2, err, tc.want)
		}
		if vault.Exists(filepath.Join(dir, "vault")) {
			t.Fatal("vault created despite failed bootstrap")
		}
	}
}

func TestExistingVaultCreatesIdentityOnce(t *testing.T) {
	dir := t.TempDir()
	v, err := vault.Create(filepath.Join(dir, "vault"), vault.Password, "lab", []byte("correct horse battery staple"), cheap)
	if err != nil {
		t.Fatal(err)
	}
	if v.Has(objName) {
		t.Fatal("fresh vault already has identity")
	}
	v.Lock()
	ask := fixedSecret("correct horse battery staple")
	s, err := Ensure(Options{Dir: dir, Params: cheap, AskSecret: ask})
	if err != nil {
		t.Fatal(err)
	}
	if s.CreatedVault || !s.CreatedKeys {
		t.Fatalf("created vault=%v keys=%v", s.CreatedVault, s.CreatedKeys)
	}
	sci := s.Keys.Sci.Public().Bytes()
	s.Close()
	s2, err := Ensure(Options{Dir: dir, Params: cheap, AskSecret: ask})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.CreatedKeys || !bytes.Equal(sci, s2.Keys.Sci.Public().Bytes()) {
		t.Fatal("identity was recreated or changed")
	}
}

func TestKeyfileSlotUnlockAndErrors(t *testing.T) {
	dir := t.TempDir()
	kf := bytes.Repeat([]byte{9}, 64)
	path := filepath.Join(dir, "usb.key")
	if err := os.WriteFile(path, kf, 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := vault.Create(filepath.Join(dir, "vault"), vault.Keyfile, "usb", kf, pw.Params{})
	if err != nil {
		t.Fatal(err)
	}
	v.Lock()
	if _, err := Ensure(Options{Dir: dir, Keyfile: filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("missing keyfile accepted")
	}
	s, err := Ensure(Options{Dir: dir, AskLine: func(string) (string, error) { return path, nil }})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Ensure(Options{Dir: dir, Keyfile: path, AskLine: func(string) (string, error) {
		t.Fatal("asked for path with -keyfile")
		return "", nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	s2.Close()
}

func TestNoSupportedSlot(t *testing.T) {
	dir := t.TempDir()
	v, err := vault.Create(filepath.Join(dir, "vault"), vault.Recovery, "recovery", bytes.Repeat([]byte{7}, 64), pw.Params{})
	if err != nil {
		t.Fatal(err)
	}
	v.Lock()
	if _, err := Ensure(Options{Dir: dir}); !errors.Is(err, ErrNoSlot) {
		t.Fatalf("got %v want ErrNoSlot", err)
	}
}

func TestCorruptIdentityReleasesVault(t *testing.T) {
	dir := t.TempDir()
	kf := filepath.Join(dir, "op.key")
	s, err := Ensure(Options{Dir: dir, Keyfile: kf})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Vault.Put(objName, []byte("bad")); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Ensure(Options{Dir: dir, Keyfile: kf}); !errors.Is(err, ErrIdentity) {
		t.Fatalf("got %v want ErrIdentity", err)
	}
	l, err := vault.Open(filepath.Join(dir, "vault"))
	if err != nil {
		t.Fatal(err)
	}
	secret := mustRead(t, kf)
	v, _, err := l.Unlock(vault.Keyfile, secret)
	clear(secret)
	if err != nil {
		t.Fatalf("vault left locked after identity error: %v", err)
	}
	v.Lock()
}

func TestLedgerSealedToRealScientistKey(t *testing.T) {
	dir := t.TempDir()
	s, err := Ensure(Options{Dir: dir, Keyfile: filepath.Join(dir, "op.key")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ldir := filepath.Join(dir, "ledger")
	l, err := ledger.Open(ldir, s.Keys.Sci.Public())
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("real scientist note 42")
	if _, err := l.Append(ledger.Entry{Origin: "opnode", Actor: "operator", Kind: "test", Body: msg}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	l, err = ledger.Open(ldir, s.Keys.Sci.Public())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e, err := l.Decrypt(0, s.Keys.Sci)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e.Body, msg) {
		t.Fatalf("decrypted body %q", e.Body)
	}
	other, err := hybrid.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Decrypt(0, other); !errors.Is(err, hybrid.ErrNotRecipient) {
		t.Fatalf("other scientist key: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(ldir, "ledger.qlog"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, msg) {
		t.Fatal("plaintext found in ledger file")
	}
}
