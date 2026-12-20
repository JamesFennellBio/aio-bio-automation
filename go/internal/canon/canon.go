// Package canon: the server-sequenced Merkle Mountain Range.
//
// each opnode's ledger has its own local MMR over pairs of BLAKE3 leaves:
// BLAKE3(open entry) and BLAKE3(sealed cipher envelope). the canonical MMR is
// the ONE shared mountain range: the server decides the order (arrival /
// sequence order) in which opnode leaf pairs are appended, persists that
// sequence, and every opnode gets the exact same root to verify and co-sign.
//
// store layout: DIR/leaves.jsonl, one JSON record per canonical leaf.
// a torn final line (crash during append) is cut back on Open; corruption in
// the middle is refused, like the ledger.
package canon

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"qslims/internal/crypto/qhash"
	"qslims/internal/mmr"
)

var (
	ErrEquivocation = errors.New("canon: node equivocated: different hash for an already sequenced entry")
	ErrGap          = errors.New("canon: entry sequence gap")
)

const leavesFile = "leaves.jsonl"

// Entry: one opnode ledger entry's two leaf data-hashes.
type Entry struct {
	Seq    uint64
	Open   [32]byte
	Cipher [32]byte
}

// Leaf: metadata for one canonical leaf position.
type Leaf struct {
	Pos  uint64
	Node string
	Seq  uint64
	Slot uint8 // 0 = open hash, 1 = cipher hash
	Hash qhash.Sum
}

type leafJSON struct {
	Pos  uint64 `json:"pos"`
	Node string `json:"node"`
	Seq  uint64 `json:"seq"`
	Slot uint8  `json:"slot"`
	Hash string `json:"hash"`
}

type key struct {
	node string
	seq  uint64
}

type Store struct {
	mu    sync.Mutex
	dir   string
	f     *os.File
	m     *mmr.MMR
	recs  []Leaf
	byKey map[key][2]uint64 // (node, seq) → canonical positions of open, cipher
	next  map[string]uint64 // next local seq expected from node
}

// Open opens (or creates) the canonical sequence in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, leavesFile)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, f: f, m: mmr.New(), byKey: map[key][2]uint64{}, next: map[string]uint64{}}
	if err := s.load(); err != nil {
		f.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.f.Close() }

func parseLeaf(line []byte) (leafJSON, error) {
	var lj leafJSON
	if err := json.Unmarshal(bytes.TrimSpace(line), &lj); err != nil {
		return lj, err
	}
	return lj, nil
}

func (s *Store) load() error {
	r := bufio.NewReader(s.f)
	var off int64
	for {
		line, rerr := r.ReadBytes('\n')
		if len(line) > 0 {
			complete := line[len(line)-1] == '\n'
			lj, perr := parseLeaf(line)
			if perr != nil {
				if rerr == io.EOF { // torn final line: cut it, keep everything before
					if err := s.f.Truncate(off); err != nil {
						return err
					}
					break
				}
				return fmt.Errorf("canon: corrupt leaves.jsonl at offset %d: %w", off, perr)
			}
			raw, herr := hex.DecodeString(lj.Hash)
			if herr != nil || len(raw) != 32 || lj.Pos != uint64(len(s.recs)) || lj.Slot > 1 {
				return fmt.Errorf("canon: corrupt leaf record at offset %d", off)
			}
			var h qhash.Sum
			copy(h[:], raw)
			if !complete { // valid final record missing its newline: repair it
				if _, err := s.f.WriteAt([]byte("\n"), off+int64(len(line))); err != nil {
					return err
				}
			}
			if err := s.apply(lj.Node, lj.Seq, lj.Slot, h); err != nil {
				return err
			}
			off += int64(len(line))
			if !complete {
				off++
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if _, err := s.f.Seek(off, io.SeekStart); err != nil {
		return err
	}
	return nil
}

func (s *Store) apply(node string, seq uint64, slot uint8, h qhash.Sum) error {
	if node == "" {
		return errors.New("canon: empty node name")
	}
	k := key{node, seq}
	pos, seen := s.byKey[k]
	if slot == 0 {
		if seen { // open half already sequenced: duplicate or equivocation
			if s.recs[pos[0]].Hash == h {
				return nil
			}
			return ErrEquivocation
		}
		if s.next[node] != seq {
			return fmt.Errorf("%w: %s: got seq %d, want %d", ErrGap, node, seq, s.next[node])
		}
		idx := s.m.Append(h)
		s.byKey[k] = [2]uint64{idx, 0}
		s.recs = append(s.recs, Leaf{Pos: idx, Node: node, Seq: seq, Slot: slot, Hash: h})
		return nil
	}
	if seen && pos[1] != 0 { // cipher half already sequenced
		if s.recs[pos[1]].Hash == h {
			return nil
		}
		return ErrEquivocation
	}
	if !seen || pos[1] != 0 || seq != s.next[node] {
		return fmt.Errorf("%w: %s: cipher leaf for seq %d has no open leaf", ErrGap, node, seq)
	}
	idx := s.m.Append(h)
	s.byKey[k] = [2]uint64{pos[0], idx}
	s.next[node] = seq + 1
	s.recs = append(s.recs, Leaf{Pos: idx, Node: node, Seq: seq, Slot: slot, Hash: h})
	return nil
}

// Submit sequences a node's consecutive entries. resubmitting identical
// entries is idempotent (reconnect-safe); a different hash for an already
// sequenced (node, seq) is equivocation and refused.
func (s *Store) Submit(node string, entries []Entry) (next uint64, err error) {
	if node == "" {
		return 0, errors.New("canon: empty node name")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var buf bytes.Buffer
	// validate + build the append buffer before mutating anything we persist
	nextSeq := s.next[node]
	type pending struct {
		e Entry
		p [2]uint64
	}
	var adds []pending
	for _, e := range entries {
		k := key{node, e.Seq}
		if p, ok := s.byKey[k]; ok {
			w0, w1 := s.recs[p[0]].Hash, s.recs[p[1]].Hash
			if w0 != qhash.Sum(e.Open) || w1 != qhash.Sum(e.Cipher) {
				return 0, fmt.Errorf("%w: %s seq %d", ErrEquivocation, node, e.Seq)
			}
			continue
		}
		if e.Seq != nextSeq {
			return 0, fmt.Errorf("%w: %s: got seq %d, want %d", ErrGap, node, e.Seq, nextSeq)
		}
		base := s.m.Leaves() + uint64(len(adds))*2
		adds = append(adds, pending{e: e, p: [2]uint64{base, base + 1}})
		nextSeq++
	}
	for _, a := range adds {
		for _, lj := range []leafJSON{
			{Pos: a.p[0], Node: node, Seq: a.e.Seq, Slot: 0, Hash: hex.EncodeToString(a.e.Open[:])},
			{Pos: a.p[1], Node: node, Seq: a.e.Seq, Slot: 1, Hash: hex.EncodeToString(a.e.Cipher[:])},
		} {
			j, _ := json.Marshal(lj)
			buf.Write(j)
			buf.WriteByte('\n')
		}
	}
	if buf.Len() > 0 {
		if _, err := s.f.Write(buf.Bytes()); err != nil {
			return 0, err
		}
		if err := s.f.Sync(); err != nil {
			return 0, err
		}
	}
	for _, a := range adds {
		if err := s.apply(node, a.e.Seq, 0, qhash.Sum(a.e.Open)); err != nil {
			return 0, err
		}
		if err := s.apply(node, a.e.Seq, 1, qhash.Sum(a.e.Cipher)); err != nil {
			return 0, err
		}
	}
	return s.next[node], nil
}

func (s *Store) Leaves() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.Leaves()
}

func (s *Store) Root() qhash.Sum {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.Root()
}

// Next: the next local entry seq the canonical store expects from node.
func (s *Store) Next(node string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next[node]
}

func (s *Store) LeafAt(pos uint64) (Leaf, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if pos >= uint64(len(s.recs)) {
		return Leaf{}, mmr.ErrRange
	}
	return s.recs[pos], nil
}

// Prove a canonical leaf's inclusion against the current canonical root.
func (s *Store) Prove(pos uint64) (mmr.Proof, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m.Prove(pos)
}
