//go:build darwin || freebsd || netbsd || openbsd

package opkeys

import "golang.org/x/sys/unix"

const (
	termiosGet = unix.TIOCGETA
	termiosSet = unix.TIOCSETA
)
