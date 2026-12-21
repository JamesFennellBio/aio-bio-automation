//go:build !(linux || darwin || freebsd || netbsd || openbsd)

package opkeys

import (
	"errors"
	"os"
)

var errNoHidden = errors.New("opkeys: hidden terminal input is not supported on this OS")

func disableEcho(*os.File) (func(), error) { return nil, errNoHidden }
