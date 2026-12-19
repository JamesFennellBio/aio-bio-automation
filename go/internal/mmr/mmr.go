// Package mmr: Merkle Mountain Range over BLAKE3. the thing every opnode and
// the server must agree on.
//
// nodes are stored in post-order ("insertion order"): a leaf is pushed, then any
// parents it completes. with L leaves there are 2L - popcount(L) nodes.
//
// domain separation (so a leaf can never pass as a node or a root):
//
//	leaf  = BLAKE3(0x00 ‖ data_hash)
//	node  = BLAKE3(0x01 ‖ left ‖ right)
//	root  = BLAKE3(0x02 ‖ leafCount u64 BE ‖ peak_0 ‖ … ‖ peak_m)   (peaks high→low)
//
// the root commits to the leaf count, so two ranges with the same peaks but
// different sizes can't share a root.
package mmr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"

	"lukechampine.com/blake3"

	"qslims/internal/crypto/qhash"
)

type Hash = qhash.Sum

const (
	tagLeaf = 0x00
	tagNode = 0x01
	tagRoot = 0x02
)

func LeafHash(data Hash) Hash {
	var b [1 + 32]byte
	b[0] = tagLeaf
	copy(b[1:], data[:])
	return blake3.Sum256(b[:])
}

func nodeHash(l, r Hash) Hash {
	var b [1 + 64]byte
	b[0] = tagNode
	copy(b[1:], l[:])
	copy(b[33:], r[:])
	return blake3.Sum256(b[:])
}

func bag(leaves uint64, peaks []Hash) Hash {
	b := make([]byte, 0, 9+32*len(peaks))
	b = append(b, tagRoot)
	b = binary.BigEndian.AppendUint64(b, leaves)
	for _, p := range peaks {
		b = append(b, p[:]...)
	}
	return blake3.Sum256(b)
}

// Size: node count for a range with this many leaves.
func Size(leaves uint64) uint64 { return 2*leaves - uint64(bits.OnesCount64(leaves)) }

// LeafPos: post-order position of leaf i.
func LeafPos(i uint64) uint64 { return 2*i - uint64(bits.OnesCount64(i)) }

type MMR struct {
	nodes  []Hash
	leaves uint64
}

func New() *MMR { return &MMR{} }

// FromNodes rebuilds from a stored node list. it re-derives every parent from
// the leaves and refuses if anything stored disagrees, so a tampered or
// half-written store can't sneak in.
func FromNodes(nodes []Hash) (*MMR, error) {
	m := New()
	i := 0
	for i < len(nodes) {
		pos := uint64(len(m.nodes))
		m.Append(Hash{}) // placeholder leaf, fixed below
		m.nodes[pos] = nodes[i]
		m.rehashFrom(pos)
		for j := pos; j < uint64(len(m.nodes)); j++ {
			if int(j) >= len(nodes) {
				return nil, fmt.Errorf("mmr: store truncated mid-mountain at node %d", j)
			}
			if m.nodes[j] != nodes[j] {
				return nil, fmt.Errorf("mmr: store corrupt at node %d", j)
			}
		}
		i = len(m.nodes)
	}
	return m, nil
}

// rehashFrom recomputes the parents above a just-replaced leaf at pos.
func (m *MMR) rehashFrom(pos uint64) {
	p := pos
	h := 0
	for q := p + 1; q < uint64(len(m.nodes)); q++ {
		left := q - (1 << (h + 1)) // q-1 is the right child, q - 2^(h+1) the left
		m.nodes[q] = nodeHash(m.nodes[left], m.nodes[q-1])
		h++
	}
}

// AppendLeaf is Append for raw data: hashes it with BLAKE3 first.
func (m *MMR) AppendLeaf(data []byte) uint64 { return m.Append(qhash.Fast(data)) }

// Append adds a leaf (by the hash of its data) and returns its leaf index.
func (m *MMR) Append(dataHash Hash) uint64 {
	idx := m.leaves
	m.nodes = append(m.nodes, LeafHash(dataHash))
	// number of merges = number of trailing 1 bits of the old leaf count
	for h := 0; h < bits.TrailingZeros64(^idx); h++ {
		n := uint64(len(m.nodes))
		right := m.nodes[n-1]
		left := m.nodes[n-1-(1<<(h+1)-1)]
		m.nodes = append(m.nodes, nodeHash(left, right))
	}
	m.leaves++
	return idx
}

func (m *MMR) Leaves() uint64 { return m.leaves }
func (m *MMR) Nodes() []Hash  { return append([]Hash(nil), m.nodes...) }

// peakPositions: post-order positions of the peaks, highest mountain first.
func peakPositions(leaves uint64) (pos []uint64, heights []int) {
	var off uint64
	for b := 63; b >= 0; b-- {
		if leaves&(1<<b) == 0 {
			continue
		}
		size := uint64(1)<<(b+1) - 1
		off += size
		pos = append(pos, off-1)
		heights = append(heights, b)
	}
	return pos, heights
}

func (m *MMR) Peaks() []Hash {
	pos, _ := peakPositions(m.leaves)
	out := make([]Hash, len(pos))
	for i, p := range pos {
		out[i] = m.nodes[p]
	}
	return out
}

// PeakHeights: for the pretty mountains in the LEDGER view.
func (m *MMR) PeakHeights() []int { _, h := peakPositions(m.leaves); return h }

func (m *MMR) Root() Hash { return bag(m.leaves, m.Peaks()) }

// ── proofs ──────────────────────────────────────────────────────────────────

type Proof struct {
	Leaf    uint64 // leaf index
	Leaves  uint64 // range size the proof is against
	Path    []Hash // siblings, bottom → top, within the leaf's mountain
	Left    []bool // Left[i] = sibling i is on the LEFT
	Peaks   []Hash // all peaks; the leaf's own is recomputed, not trusted
	PeakIdx int
}

var ErrRange = errors.New("mmr: leaf index out of range")

func (m *MMR) Prove(leaf uint64) (Proof, error) {
	if leaf >= m.leaves {
		return Proof{}, ErrRange
	}
	pr := Proof{Leaf: leaf, Leaves: m.leaves, Peaks: m.Peaks()}
	pos, heights := peakPositions(m.leaves)
	var lo uint64 // first leaf index under the current mountain
	for pi, h := range heights {
		n := uint64(1) << h
		if leaf >= lo+n {
			lo += n
			continue
		}
		pr.PeakIdx = pi
		// walk down from the peak, remember siblings, then reverse
		r, ht, first := pos[pi], h, lo
		var path []Hash
		var left []bool
		for ht > 0 {
			half := uint64(1) << (ht - 1)
			lroot := r - (uint64(1) << ht) // left child root
			rroot := r - 1                 // right child root
			if leaf < first+half {
				path = append(path, m.nodes[rroot])
				left = append(left, false)
				r = lroot
			} else {
				path = append(path, m.nodes[lroot])
				left = append(left, true)
				r, first = rroot, first+half
			}
			ht--
		}
		for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
			path[i], path[j] = path[j], path[i]
			left[i], left[j] = left[j], left[i]
		}
		pr.Path, pr.Left = path, left
		return pr, nil
	}
	return Proof{}, ErrRange // unreachable
}

// Verify: does dataHash sit at proof.Leaf in the range whose root is root?
func Verify(root Hash, dataHash Hash, p Proof) bool {
	if p.Leaf >= p.Leaves || p.PeakIdx < 0 || p.PeakIdx >= len(p.Peaks) || len(p.Path) != len(p.Left) {
		return false
	}
	_, heights := peakPositions(p.Leaves)
	if len(heights) != len(p.Peaks) || heights[p.PeakIdx] != len(p.Path) {
		return false
	}
	// the leaf must actually fall under the claimed mountain at the claimed spot
	var lo uint64
	for i := 0; i < p.PeakIdx; i++ {
		lo += 1 << heights[i]
	}
	off := p.Leaf - lo
	if p.Leaf < lo || off >= 1<<heights[p.PeakIdx] {
		return false
	}
	h := LeafHash(dataHash)
	for i, sib := range p.Path {
		wantLeft := off&(1<<i) != 0
		if p.Left[i] != wantLeft {
			return false
		}
		if wantLeft {
			h = nodeHash(sib, h)
		} else {
			h = nodeHash(h, sib)
		}
	}
	peaks := append([]Hash(nil), p.Peaks...)
	peaks[p.PeakIdx] = h
	return bag(p.Leaves, peaks) == root
}
