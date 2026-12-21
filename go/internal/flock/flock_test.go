//go:build unix || windows

package flock

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestExclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x")
	a, _ := os.Create(p)
	if err := Try(a); err != nil {
		t.Fatal(err)
	}
	b, _ := os.Open(p) // a separate open file description, like a second process
	if err := Try(b); !errors.Is(err, ErrInUse) {
		t.Fatal("second lock succeeded:", err)
	}
	a.Close()
	if err := Try(b); err != nil {
		t.Fatal("lock not released on close:", err)
	}
}
