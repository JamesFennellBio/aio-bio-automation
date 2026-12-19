// qslims-altar: the airgapped Altar. a SEPARATE program from the opnode on purpose:
// it never links the network stack's callers, never opens the ledger for
// writing, and refuses to hold a ceremony while any network interface is up.
//
//	qslims-altar ceremony -eon 5 -name "The Long Sand" -k 3 \
//	    -bearers "Dr. Kynes,Dr. Yueh,Dr. Fenring,Dr. Hawat,Dr. Idaho" -out /media/altar
//	qslims-altar verify  -manifest eon-5.public.json rune.txt
//	qslims-altar recover -manifest eon-5.public.json [-ledger DIR -show 20] r1.txt r2.txt r3.txt
package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"qslims/internal/crypto/sss"
)

func usage() {
	fmt.Fprint(os.Stderr, `qslims-altar — the Altar of the Eon

  ceremony   hold an Eon Ceremony: forge PK_EON, carve runes, publish the manifest
  verify     check one rune file: intact, and one of this eon's published runes
  recover    regrow PK_EON from k rune files (optionally decrypt a ledger with it)

run "qslims-altar <command> -h" for flags.
`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "ceremony":
		err = ceremony(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	case "recover":
		err = recoverCmd(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "✖", err)
		os.Exit(1)
	}
}

// readRuneFile finds the ᚱ1: line in a rune file (the rest is human text).
func readRuneFile(path string) (sss.Rune, error) {
	f, err := os.Open(path)
	if err != nil {
		return sss.Rune{}, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); strings.HasPrefix(l, "ᚱ1:") {
			r, err := sss.ParseText(l)
			if err != nil {
				return r, fmt.Errorf("%s: %w", path, err)
			}
			return r, nil
		}
	}
	return sss.Rune{}, fmt.Errorf("%s: no ᚱ1: rune line found", path)
}
