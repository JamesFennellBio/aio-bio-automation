package canon

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"qslims/internal/crypto/qhash"
	"qslims/internal/mmr"
)

func ent(seq uint64) Entry {
	var e Entry
	e.Seq = seq
	rand.Read(e.Open[:])
	rand.Read(e.Cipher[:])
	return e
}

func TestSequenceRootAndPersistence(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := []Entry{ent(0), ent(1)}
	b := []Entry{ent(0), ent(1), ent(2)}
	next, err := s.Submit("opnode-1", a[:1])
	if err != nil || next != 1 {
		t.Fatal("submit 1:", next, err)
	}
	if next, err = s.Submit("opnode-2", b[:1]); err != nil || next != 1 {
		t.Fatal("submit 2:", next, err)
	}
	if next, err = s.Submit("opnode-1", a[1:]); err != nil || next != 2 {
		t.Fatal("submit 3:", next, err)
	}
	if next, err = s.Submit("opnode-2", b[1:2]); err != nil || next != 2 {
		t.Fatal("submit 4:", next, err)
	}
	if s.Leaves() != 8 {
		t.Fatalf("leaves %d, want 8", s.Leaves())
	}
	// server-sequenced order: n1s0, n2s0, n1s1, n2s1 (two leaves each)
	order := [][2]qhash.Sum{
		{qhash.Sum(a[0].Open), qhash.Sum(a[0].Cipher)},
		{qhash.Sum(b[0].Open), qhash.Sum(b[0].Cipher)},
		{qhash.Sum(a[1].Open), qhash.Sum(a[1].Cipher)},
		{qhash.Sum(b[1].Open), qhash.Sum(b[1].Cipher)},
	}
	ref := mmr.New()
	for _, p := range order {
		ref.Append(p[0])
		ref.Append(p[1])
	}
	if s.Root() != ref.Root() {
		t.Fatal("canonical root does not match the sequenced leaf order")
	}
	root := s.Root()
	for pos := uint64(0); pos < 8; pos++ {
		lf, err := s.LeafAt(pos)
		if err != nil || lf.Pos != pos {
			t.Fatal("leaf", pos, lf, err)
		}
		pr, err := s.Prove(pos)
		if err != nil || !mmr.Verify(root, lf.Hash, pr) {
			t.Fatal("proof failed for leaf", pos, err)
		}
	}
	// idempotent resubmit
	if _, err := s.Submit("opnode-1", a); err != nil {
		t.Fatal("idempotent resubmit refused:", err)
	}
	if s.Leaves() != 8 {
		t.Fatal("idempotent resubmit added leaves")
	}
	// equivocation: same seq, different hash
	evil := ent(0)
	if _, err := s.Submit("opnode-1", []Entry{evil}); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("equivocation: %v", err)
	}
	if s.Leaves() != 8 {
		t.Fatal("equivocation appended leaves")
	}
	// gap
	if _, err := s.Submit("opnode-1", []Entry{ent(3)}); !errors.Is(err, ErrGap) {
		t.Fatalf("gap: %v", err)
	}
	s.Close()

	// reopen: same root, same sequence state, next seq remembered
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Leaves() != 8 || s.Root() != root || s.Next("opnode-1") != 2 || s.Next("opnode-2") != 2 {
		t.Fatal("reopened store drifted:", s.Leaves(), s.Next("opnode-1"), s.Next("opnode-2"))
	}
	if _, err := s.Submit("opnode-2", b[2:]); err != nil {
		t.Fatal("submit after reopen:", err)
	}
	if s.Leaves() != 10 {
		t.Fatal("leaves after reopen submit:", s.Leaves())
	}
	// resubmit of old entries still idempotent after reopen
	if _, err := s.Submit("opnode-1", a); err != nil {
		t.Fatal("resubmit after reopen:", err)
	}
}

func TestTornTailIsCut(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Submit("opnode-1", []Entry{ent(0)}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	path := filepath.Join(dir, leavesFile)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"pos":2,"node":"opnode-1","seq":1,"slot":0,"hash":"`) // torn line
	f.Close()
	s, err = Open(dir)
	if err != nil {
		t.Fatal("torn tail should be cut, not refused:", err)
	}
	defer s.Close()
	if s.Leaves() != 2 {
		t.Fatal("leaves:", s.Leaves())
	}
	if _, err := s.Submit("opnode-1", []Entry{ent(1)}); err != nil {
		t.Fatal("append after torn-tail cut:", err)
	}
}
