package opkeys

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

var errNotTTY = errors.New("opkeys: not a terminal")

func terminal() (in *os.File, out io.Writer, closef func()) {
	if f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		return f, f, func() { f.Close() }
	}
	return os.Stdin, os.Stderr, func() {}
}

func askSecret(label string) ([]byte, error) {
	in, out, closef := terminal()
	defer closef()
	fmt.Fprint(out, label+": ")
	restore, err := disableEcho(in)
	if err != nil && !errors.Is(err, errNotTTY) {
		return nil, err
	}
	line, rerr := bufio.NewReader(in).ReadBytes('\n')
	if restore != nil {
		restore()
	}
	fmt.Fprintln(out)
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		clear(line)
		return nil, rerr
	}
	n := len(line)
	for n > 0 && (line[n-1] == '\n' || line[n-1] == '\r') {
		n--
	}
	sec := append([]byte(nil), line[:n]...)
	clear(line)
	return sec, nil
}

func askLine(label string) (string, error) {
	in, out, closef := terminal()
	defer closef()
	fmt.Fprint(out, label+": ")
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}
