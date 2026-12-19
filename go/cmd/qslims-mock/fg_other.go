//go:build !(linux || darwin || freebsd || netbsd || openbsd)

package main

import "os"

func takeForeground(*os.File) func() { return func() {} }
