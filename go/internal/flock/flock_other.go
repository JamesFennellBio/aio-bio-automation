//go:build !unix

package flock

import (
	"errors"
	"os"
)

var ErrInUse = errors.New("in use by another Q-SLIMS process")

// Try: no advisory locking on this platform yet (windows: LockFileEx, later).
func Try(f *os.File) error { return nil }
