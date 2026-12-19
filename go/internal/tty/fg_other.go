//go:build !(linux || darwin || freebsd || netbsd || openbsd)

package tty

import "os"

func TakeForeground(*os.File) func() { return func() {} }
