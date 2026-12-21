package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadKeysDevAndReal(t *testing.T) {
	t.Run("real", func(t *testing.T) {
		dir := t.TempDir()
		k, sess, err := loadKeys(false, dir, filepath.Join(dir, "op.key"))
		if err != nil {
			t.Fatal(err)
		}
		if sess == nil || k.Sci == nil || k.Signer == nil || k.SignerPQ == nil || k.Eon != nil {
			t.Fatal("real path did not load vault keys / used dev eon")
		}
		sess.Close()
		for _, f := range []string{"DEV-ONLY-INSECURE-mock-keys.bin", "DEV-ONLY-INSECURE-vault.keyfile", "ledger/DEV-ONLY-INSECURE-mock-keys.bin"} {
			if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
				t.Fatalf("real path wrote %s", f)
			}
		}
	})
	t.Run("dev", func(t *testing.T) {
		dir := t.TempDir()
		k, sess, err := loadKeys(true, dir, "")
		if err != nil {
			t.Fatal(err)
		}
		if sess != nil || k.Sci == nil || k.Eon == nil {
			t.Fatal("dev path broken")
		}
		if _, err := os.Stat(filepath.Join(dir, "ledger", "DEV-ONLY-INSECURE-mock-keys.bin")); err != nil {
			t.Fatal(err)
		}
	})
}
