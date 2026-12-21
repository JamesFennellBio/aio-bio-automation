package ledger

import (
	"testing"
	"time"

	"qslims/internal/mmr"
)

func TestAppendBatch(t *testing.T) {
	k := mkKeys(t)
	dir := t.TempDir()
	l := open(t, dir, k)
	l.now = func() time.Time { return time.Unix(1700000000, 42).UTC() }
	entries := []Entry{
		{Origin: "opnode-1", Actor: "jfen", Kind: "ui.view", Body: []byte("a")},
		{Origin: "opnode-1", Actor: "jfen", Kind: "ui.theme", Body: []byte("b")},
		{Origin: "opnode-1", Actor: "jfen", Kind: "ui.mode", Body: []byte("c")},
	}
	rs, err := l.AppendBatch(entries)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 3 || l.Len() != 3 || l.Leaves() != 6 {
		t.Fatalf("batch accounting: len=%d receipts=%d leaves=%d", l.Len(), len(rs), l.Leaves())
	}
	if entries[0].Seq != 0 || !entries[0].Time.IsZero() {
		t.Fatal("AppendBatch mutated caller entries")
	}
	if rs[2].Root != l.Root() || rs[2].Leaves != 6 {
		t.Fatal("last receipt is not the current root")
	}
	for i, r := range rs {
		if r.Seq != uint64(i) || r.Leaves != uint64(2*(i+1)) || r.OpenLeaf != uint64(2*i) || r.CipherLeaf != uint64(2*i+1) {
			t.Fatalf("receipt %d: %+v", i, r)
		}
	}
	// a mixed batch after a single Append continues the sequence
	if _, err := l.Append(Entry{Kind: "single", Body: []byte("d")}); err != nil {
		t.Fatal(err)
	}
	rs2, err := l.AppendBatch([]Entry{{Kind: "after", Body: []byte("e")}, {Kind: "last", Body: []byte("f")}})
	if err != nil || len(rs2) != 2 || rs2[0].Seq != 4 || rs2[1].Seq != 5 {
		t.Fatalf("append after batch: %v %+v", err, rs2)
	}
	if empty, err := l.AppendBatch(nil); err != nil || len(empty) != 0 {
		t.Fatalf("empty batch: %v %v", empty, err)
	}
	if l.Len() != 6 || l.Leaves() != 12 {
		t.Fatalf("len=%d leaves=%d", l.Len(), l.Leaves())
	}
	root := l.Root()
	for seq := uint64(0); seq < 6; seq++ {
		e, err := l.Decrypt(seq, k.sci1)
		if err != nil || e.Seq != seq {
			t.Fatalf("decrypt %d: %v %+v", seq, err, e)
		}
		if seq < 3 && !e.Time.Equal(time.Unix(1700000000, 42).UTC()) {
			t.Fatalf("batch time %d: %v", seq, e.Time)
		}
		oh, ch, err := l.Hashes(seq)
		if err != nil {
			t.Fatal(err)
		}
		po, pc, err := l.Prove(seq)
		if err != nil || !mmr.Verify(root, oh, po) || !mmr.Verify(root, ch, pc) {
			t.Fatalf("proof %d: %v", seq, err)
		}
	}
	l.Close()
	l2 := open(t, dir, k)
	defer l2.Close()
	if l2.Root() != root || l2.Len() != 6 || l2.Recovered() != "" {
		t.Fatal("reopen changed batch ledger")
	}
}

func TestAppendBatchSyncTrue(t *testing.T) {
	k := mkKeys(t)
	l, err := Open(t.TempDir(), k.sci1.Public(), k.eon.Public())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	rs, err := l.AppendBatch([]Entry{{Kind: "x"}, {Kind: "y"}, {Kind: "z"}})
	if err != nil || len(rs) != 3 || l.Len() != 3 || l.Leaves() != 6 || rs[2].Root != l.Root() {
		t.Fatalf("sync batch: %v %+v", err, rs)
	}
}

func TestAppendBatchWriteErrorRollsBack(t *testing.T) {
	k := mkKeys(t)
	l := open(t, t.TempDir(), k)
	defer l.Close()
	if _, err := l.Append(Entry{Kind: "before"}); err != nil {
		t.Fatal(err)
	}
	root, n := l.Root(), l.Len()
	_ = l.f.Close() // writes now fail
	if _, err := l.AppendBatch([]Entry{{Kind: "x"}, {Kind: "y"}}); err == nil {
		t.Fatal("batch write on closed file succeeded")
	}
	if l.Len() != n || l.Root() != root {
		t.Fatal("failed batch changed ledger state")
	}
}

func TestAppendBatchConcurrent(t *testing.T) {
	k := mkKeys(t)
	l := open(t, t.TempDir(), k)
	defer l.Close()
	const workers, each = 4, 5
	done := make(chan error, workers)
	for w := 0; w < workers; w++ {
		go func() {
			var err error
			for i := 0; i < each; i++ {
				_, err = l.AppendBatch([]Entry{{Kind: "c"}, {Kind: "c"}})
				if err != nil {
					break
				}
			}
			done <- err
		}()
	}
	for w := 0; w < workers; w++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if l.Len() != workers*each*2 || l.Leaves() != workers*each*4 {
		t.Fatalf("len=%d leaves=%d", l.Len(), l.Leaves())
	}
}
