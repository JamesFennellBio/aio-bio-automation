package main

import (
	"flag"
	"fmt"
	"strings"

	"qslims/internal/crypto/sss"
	"qslims/internal/eon"
	"qslims/internal/ledger"
)

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	mpath := fs.String("manifest", "", "the eon's public manifest (eon-N.public.json)")
	fs.Parse(args)
	if *mpath == "" || fs.NArg() != 1 {
		return fmt.Errorf("usage: qslims-altar verify -manifest eon-N.public.json rune.txt")
	}
	m, err := eon.Load(*mpath)
	if err != nil {
		return err
	}
	r, err := readRuneFile(fs.Arg(0))
	if err != nil {
		return err
	}
	fp := r.Fingerprint()
	for _, pub := range m.Runes {
		if pub.Fingerprint == fp {
			fmt.Printf("✓ rune %d of %d for %s · EON %d %q · sha256 %s\n  intact, and published in the manifest.\n",
				pub.Index, len(m.Runes), pub.Bearer, m.Eon, m.Name, fp)
			return nil
		}
	}
	return fmt.Errorf("rune is intact but NOT one of EON %d's published runes (sha256 %s)", m.Eon, fp)
}

func recoverCmd(args []string) error {
	fs := flag.NewFlagSet("recover", flag.ExitOnError)
	mpath := fs.String("manifest", "", "the eon's public manifest")
	ldir := fs.String("ledger", "", "optional: a ledger directory to decrypt with the regrown PK_EON")
	show := fs.Int("show", 20, "with -ledger: how many of the newest entries to print")
	fs.Parse(args)
	if *mpath == "" || fs.NArg() == 0 {
		return fmt.Errorf("usage: qslims-altar recover -manifest eon-N.public.json rune1.txt rune2.txt …")
	}
	m, err := eon.Load(*mpath)
	if err != nil {
		return err
	}
	var runes []sss.Rune
	for _, p := range fs.Args() {
		r, err := readRuneFile(p)
		if err != nil {
			return err
		}
		runes = append(runes, r)
		fmt.Printf("  ᚱ %s (rune %d) read\n", r.Bearer, r.Share.X)
	}
	sk, err := eon.Recover(m, runes)
	eon.Wipe(runes)
	if err != nil {
		return err
	}
	fmt.Printf("✓ PK_EON of EON %d %q regrown from %d of %d runes · matches manifest (id %s)\n",
		m.Eon, m.Name, len(runes), len(m.Runes), m.KeyID)
	if *ldir == "" {
		return nil
	}
	l, err := ledger.Open(*ldir, sk.Public())
	if err != nil {
		return err
	}
	defer l.Close()
	n := l.Len()
	from := uint64(0)
	if uint64(*show) < n {
		from = n - uint64(*show)
	}
	fmt.Printf("\nledger %s · %d entries · root %s\n", *ldir, n, l.Root().Hex())
	opened := 0
	for seq := from; seq < n; seq++ {
		e, err := l.Decrypt(seq, sk)
		if err != nil {
			fmt.Printf("  #%-6d ✖ %v\n", seq, err)
			continue
		}
		opened++
		line, attach, _ := strings.Cut(string(e.Body), "\n")
		if attach != "" {
			line += fmt.Sprintf("  [+%d B sealed]", len(attach)-1)
		}
		fmt.Printf("  #%-6d %s  %-12s %-10s %-14s %s\n", seq, e.Time.Local().Format("2006-01-02 15:04:05"),
			e.Origin, e.Actor, e.Kind, line)
	}
	fmt.Printf("\n%d/%d shown entries decrypted with PK_EON.\n", opened, n-from)
	return nil
}
