//go:build linux || darwin || freebsd || netbsd || openbsd

package opkeys

import (
	"errors"
	"os"
	"testing"
)

func TestDisableEchoOnPipeIsNotTTY(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if restore, err := disableEcho(r); !errors.Is(err, errNotTTY) || restore != nil {
		t.Fatalf("pipe: restore=%v err=%v", restore != nil, err)
	}
}
