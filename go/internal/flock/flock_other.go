//go:build !unix && !windows

package flock

import (
	"errors"
	"os"
)

var ErrInUse = errors.New("in use by another Q-SLIMS process")

// Try: no advisory locking on this platform yet.
func Try(f *os.File) error { return nil }
