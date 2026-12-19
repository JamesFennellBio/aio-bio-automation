//go:build unix

// Package flock: one writer per ledger / vault. a second process that tries
// to open the same one gets ErrInUse instead of interleaving its writes.
package flock

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

var ErrInUse = errors.New("in use by another Q-SLIMS process")

// Try takes an exclusive, non-blocking lock on f. the kernel drops it when f
// is closed or the process dies, so a crash never leaves a stale lock.
func Try(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return fmt.Errorf("%s: %w", f.Name(), ErrInUse)
	}
	return err
}
