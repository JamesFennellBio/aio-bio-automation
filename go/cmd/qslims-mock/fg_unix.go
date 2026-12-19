//go:build linux || darwin || freebsd || netbsd || openbsd

package main

// air (and anything else that Setpgid's its child) runs us in a BACKGROUND
// process group. the moment bubbletea touches the tty the kernel hits us with
// SIGTTOU/SIGTTIN and we sit there stopped (state T) forever. so: ignore those,
// grab the foreground, and hand it back on the way out.

import (
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

func takeForeground(tty *os.File) (restore func()) {
	fd := int(tty.Fd())
	orig, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if err != nil {
		return func() {}
	}
	me := unix.Getpgrp()
	if orig == me {
		return func() {} // already foreground (plain `go run`), nothing to do
	}
	signal.Ignore(syscall.SIGTTOU, syscall.SIGTTIN)
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPGRP, me); err != nil {
		return func() {}
	}
	return func() { _ = unix.IoctlSetPointerInt(fd, unix.TIOCSPGRP, orig) }
}
