package mmr

import (
	"encoding/binary"
	"math/bits"
	"testing"

	"qslims/internal/crypto/qhash"
)

func data(i uint64) Hash {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], i)
	return qhash.Fast(b[:])
}

// reference: build each mountain as a plain recursive merkle tree. slow, obvious.
func refTree(leaves []Hash) Hash {
	if len(leaves) == 1 {
		return LeafHash(leaves[0])
	}
	h := len(leaves) / 2
	return nodeHash(refTree(leaves[:h]), refTree(leaves[h:]))
}

func refRoot(ds []Hash) Hash {
	n := uint64(len(ds))
	var peaks []Hash
	var lo uint64
	for b := 63; b >= 0; b-- {
		if n&(1<<b) == 0 {
			continue
		}
		sz := uint64(1) << b
		peaks = append(peaks, refTree(ds[lo:lo+sz]))
		lo += sz
	}
	return bag(n, peaks)
}

func TestMatchesReference(t *testing.T) {
	m := New()
	var ds []Hash
	for i := uint64(0); i < 300; i++ {
		d := data(i)
		if got := m.Append(d); got != i {
			t.Fatalf("leaf index %d, want %d", got, i)
		}
		ds = append(ds, d)
		if m.Root() != refRoot(ds) {
			t.Fatalf("root mismatch at %d leaves", i+1)
		}
		if uint64(len(m.nodes)) != Size(i+1) {
			t.Fatalf("size %d want %d", len(m.nodes), Size(i+1))
		}
		if len(m.Peaks()) != bits.OnesCount64(i+1) {
			t.Fatal("peak count")
		}
		if m.nodes[LeafPos(i)] != LeafHash(d) {
			t.Fatalf("LeafPos(%d) wrong", i)
		}
	}
}

func TestProofsAllLeaves(t *testing.T) {
	for _, n := range []uint64{1, 2, 3, 7, 8, 11, 64, 100, 255} {
		m := New()
		for i := uint64(0); i < n; i++ {
			m.Append(data(i))
		}
		root := m.Root()
		for i := uint64(0); i < n; i++ {
			p, err := m.Prove(i)
			if err != nil {
				t.Fatal(err)
			}
			if !Verify(root, data(i), p) {
				t.Fatalf("n=%d leaf %d: valid proof rejected", n, i)
			}
			if Verify(root, data(i+1000), p) {
				t.Fatalf("n=%d leaf %d: wrong data accepted", n, i)
			}
			// claim the proof is for a different index
			if n > 1 {
				q := p
				q.Leaf = (i + 1) % n
				if Verify(root, data(i), q) {
					t.Fatalf("n=%d leaf %d: index lie accepted", n, i)
				}
			}
			// tamper with each sibling
			for j := range p.Path {
				q := p
				q.Path = append([]Hash(nil), p.Path...)
				q.Path[j][0] ^= 1
				if Verify(root, data(i), q) {
					t.Fatalf("n=%d leaf %d: tampered sibling %d accepted", n, i, j)
				}
			}
		}
		if _, err := m.Prove(n); err != ErrRange {
			t.Fatal("out-of-range proof")
		}
	}
}

// same peaks, different claimed size must give a different root
func TestRootCommitsToSize(t *testing.T) {
	m := New()
	for i := uint64(0); i < 5; i++ {
		m.Append(data(i))
	}
	if bag(5, m.Peaks()) == bag(6, m.Peaks()) {
		t.Fatal("root does not commit to leaf count")
	}
}

func TestFromNodes(t *testing.T) {
	m := New()
	for i := uint64(0); i < 77; i++ {
		m.Append(data(i))
	}
	r, err := FromNodes(m.Nodes())
	if err != nil || r.Root() != m.Root() || r.Leaves() != 77 {
		t.Fatalf("rebuild: %v", err)
	}
	// corrupt an internal node
	bad := m.Nodes()
	bad[2][5] ^= 1 // node 2 = parent of leaves 0,1
	if _, err := FromNodes(bad); err == nil {
		t.Fatal("corrupt store accepted")
	}
	// torn write mid-merge: with 76 leaves the last append (leaf 75, idx 0b1001011)
	// pushed a leaf + 2 parents. dropping the final parent leaves a half-built mountain.
	m76 := New()
	for i := uint64(0); i < 76; i++ {
		m76.Append(data(i))
	}
	if _, err := FromNodes(m76.Nodes()[:len(m76.Nodes())-1]); err == nil {
		t.Fatal("store truncated mid-merge accepted")
	}
	// whereas cutting exactly at a leaf boundary is just a smaller, valid range
	if r, err := FromNodes(m.Nodes()[:Size(76)]); err != nil || r.Leaves() != 76 {
		t.Fatalf("valid prefix rejected: %v", err)
	}
}

func BenchmarkAppend(b *testing.B) {
	m := New()
	d := data(1)
	for i := 0; i < b.N; i++ {
		m.Append(d)
	}
}
