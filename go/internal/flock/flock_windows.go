//go:build windows

// Package flock: one writer per ledger / vault. a second process that tries
// to open the same one gets ErrInUse instead of interleaving its writes.
package flock

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

var ErrInUse = errors.New("in use by another Q-SLIMS process")

// Try takes an exclusive, non-blocking lock on f. the kernel drops it when f
// is closed or the process dies, so a crash never leaves a stale lock.
func Try(f *os.File) error {
	var ol windows.Overlapped
	err := windows.LockFileEx(windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, ^uint32(0), ^uint32(0), &ol)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return fmt.Errorf("%s: %w", f.Name(), ErrInUse)
	}
	return err
}
