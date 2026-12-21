// Package ledger: the append-only log every action goes into.
//
// for each entry:
//
//	open    = canonical binary encoding of the Entry
//	cipher  = hybrid.Seal(open, aad=seq, PK_SCI(s)…, PK_EON)
//	leaves  += BLAKE3(open), BLAKE3(cipher)        ← two MMR leaves, always a pair
//
// ON DISK only the cipher + the open HASH are kept. the plaintext lives nowhere
// at rest; reading a log back needs a scientist key or k runes (PK_EON).
// the cipher is what gets broadcast publicly; anyone can recompute its leaf.
//
// the record file is the source of truth. the MMR is rebuilt from it on open
// (BLAKE3 is fast: ~300ns/leaf), so there is no second file to drift out of sync.
//
// record: len u32 | seq u64 | open_hash[32] | envelope | check[8]
// check = BLAKE3(seq ‖ open_hash ‖ envelope)[:8]. a bad check on the LAST record
// is a torn write and gets truncated; anywhere else it's corruption and we refuse.
package ledger

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/crypto/qhash"
	"qslims/internal/flock"
	"qslims/internal/mmr"
)

const (
	entryMagic = "QLOG"
	entryVer   = 1
	fileName   = "ledger.qlog"
	maxRecord  = 64 << 20 // a single log entry over 64 MiB is a bug, not a log
)

var (
	ErrCorrupt = errors.New("ledger: record file corrupt")
	ErrNoSeq   = errors.New("ledger: no such sequence number")
	ErrBinding = errors.New("ledger: decrypted entry does not match its open hash")
)

// Entry is one thing that happened.
type Entry struct {
	Seq    uint64
	Time   time.Time
	Origin string // "server", "opnode-3", "BR-01"
	Actor  string // who: user id, "system", rule id
	Kind   string // "file.open", "rule.push", "ui.view", "eon.rune", …
	Body   []byte // kind-specific payload
}

func putStr(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// MarshalBinary: canonical. same Entry → same bytes → same open hash, on every node.
func (e Entry) MarshalBinary() ([]byte, error) {
	b := append([]byte(entryMagic), entryVer)
	b = binary.BigEndian.AppendUint64(b, e.Seq)
	b = binary.BigEndian.AppendUint64(b, uint64(e.Time.UnixNano()))
	b = putStr(b, e.Origin)
	b = putStr(b, e.Actor)
	b = putStr(b, e.Kind)
	b = putStr(b, string(e.Body))
	return b, nil
}

func (e *Entry) UnmarshalBinary(d []byte) error {
	if len(d) < 5+16 || string(d[:4]) != entryMagic || d[4] != entryVer {
		return fmt.Errorf("ledger: bad entry header")
	}
	e.Seq = binary.BigEndian.Uint64(d[5:])
	e.Time = time.Unix(0, int64(binary.BigEndian.Uint64(d[13:]))).UTC()
	p := d[21:]
	str := func() (string, error) {
		if len(p) < 4 {
			return "", io.ErrUnexpectedEOF
		}
		n := int(binary.BigEndian.Uint32(p))
		if len(p) < 4+n {
			return "", io.ErrUnexpectedEOF
		}
		s := string(p[4 : 4+n])
		p = p[4+n:]
		return s, nil
	}
	var err error
	var body string
	for _, dst := range []*string{&e.Origin, &e.Actor, &e.Kind, &body} {
		if *dst, err = str(); err != nil {
			return fmt.Errorf("ledger: truncated entry")
		}
	}
	if len(p) != 0 {
		return fmt.Errorf("ledger: trailing bytes in entry")
	}
	e.Body = []byte(body)
	return nil
}

// Receipt: what you get back from Append. enough to prove inclusion later.
type Receipt struct {
	Seq        uint64
	OpenLeaf   uint64
	CipherLeaf uint64
	OpenHash   qhash.Sum
	CipherHash qhash.Sum
	Root       qhash.Sum
	Leaves     uint64
}

type Ledger struct {
	mu           sync.Mutex
	f            *os.File
	m            *mmr.MMR
	recipients   []*hybrid.PublicKey
	offsets      []int64 // file offset of record for seq i
	openHashes   []qhash.Sum
	cipherHashes []qhash.Sum
	end          int64
	recovered    string
	salvage      bool // cut at the first corrupt record instead of refusing
	Sync         bool // fsync every append (default true). logs are the point.
	now          func() time.Time
}

// Open opens (or creates) the ledger in dir. recipients = PK_SCI(s) + PK_EON;
// every new entry is sealed to all of them. one process at a time: a second
// Open of the same ledger fails with flock.ErrInUse.
func Open(dir string, recipients ...*hybrid.PublicKey) (*Ledger, error) {
	return openLedger(dir, false, recipients)
}

// Salvage opens a ledger that Open refuses (ErrCorrupt), keeping every record
// before the first bad one. the bad record and EVERYTHING after it is saved
// byte-for-byte to ledger.qlog.corrupt-<unix> before the file is truncated:
// nothing is deleted, but nothing after the corruption is trusted either.
// this is an explicit operator action, never automatic.
func Salvage(dir string, recipients ...*hybrid.PublicKey) (*Ledger, error) {
	return openLedger(dir, true, recipients)
}

func openLedger(dir string, salvage bool, recipients []*hybrid.PublicKey) (*Ledger, error) {
	if len(recipients) == 0 {
		return nil, errors.New("ledger: need at least one recipient (PK_EON)")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, fileName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := flock.Try(f); err != nil {
		f.Close()
		return nil, fmt.Errorf("ledger: %w", err)
	}
	l := &Ledger{f: f, m: mmr.New(), recipients: recipients, Sync: true, now: time.Now, salvage: salvage}
	if err := l.replay(); err != nil {
		f.Close()
		return nil, err
	}
	return l, nil
}

func (l *Ledger) Close() error { return l.f.Close() }

func check(seq uint64, openHash qhash.Sum, env []byte) []byte {
	b := binary.BigEndian.AppendUint64(nil, seq)
	b = append(b, openHash[:]...)
	b = append(b, env...)
	s := qhash.Fast(b)
	return s[:8]
}

// replay reads every record, verifies it, rebuilds the MMR. truncates a torn tail.
func (l *Ledger) replay() error {
	if _, err := l.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReader(l.f)
	var off int64
	for {
		var hdr [4]byte
		_, err := io.ReadFull(r, hdr[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			return l.cutTail(off, "short length header")
		}
		n := int64(binary.BigEndian.Uint32(hdr[:]))
		if n < 8+32+8 || n > maxRecord {
			// a garbage length in the MIDDLE of the file means we can't find the
			// next record: that's corruption, never silently delete what follows.
			if l.size()-off-4 >= 8+32+8 {
				return l.corrupt(off, fmt.Sprintf("bad record length %d at offset %d", n, off))
			}
			return l.cutTail(off, "bad length in tail")
		}
		rec := make([]byte, n)
		if _, err := io.ReadFull(r, rec); err != nil {
			return l.cutTail(off, "short record") // EOF inside the record: definitely the tail
		}
		seq := binary.BigEndian.Uint64(rec)
		var oh qhash.Sum
		copy(oh[:], rec[8:40])
		env := rec[40 : n-8]
		if !bytes.Equal(check(seq, oh, env), rec[n-8:]) {
			// is there more after this? then it's corruption, not a torn write
			if _, perr := r.Peek(1); perr == nil {
				return l.corrupt(off, fmt.Sprintf("bad checksum at seq %d (offset %d)", seq, off))
			}
			return l.cutTail(off, "bad checksum on final record")
		}
		if seq != uint64(len(l.offsets)) {
			return l.corrupt(off, fmt.Sprintf("seq %d at position %d", seq, len(l.offsets)))
		}
		l.offsets = append(l.offsets, off)
		l.openHashes = append(l.openHashes, oh)
		ch := qhash.Fast(env)
		l.cipherHashes = append(l.cipherHashes, ch)
		l.m.Append(oh)
		l.m.Append(ch)
		off += 4 + n
	}
	l.end = off
	return nil
}

// Recovered describes a torn tail cut off at Open, if any ("" = clean).
// the cut bytes are saved next to the ledger as ledger.qlog.torn-<unix>.
func (l *Ledger) Recovered() string { return l.recovered }

func (l *Ledger) size() int64 {
	st, err := l.f.Stat()
	if err != nil {
		return 0
	}
	return st.Size()
}

func (l *Ledger) corrupt(off int64, why string) error {
	if !l.salvage {
		return fmt.Errorf("%w: %s (if you accept losing everything from there on: salvage)", ErrCorrupt, why)
	}
	return l.cut(off, "SALVAGED: "+why, "corrupt")
}

// cutTail: the last record was only half written (crash / power loss).
// keep the bytes for forensics, then truncate so appends continue cleanly.
func (l *Ledger) cutTail(off int64, why string) error { return l.cut(off, "torn tail: "+why, "torn") }

func (l *Ledger) cut(off int64, why, suffix string) error {
	sz := l.size()
	tail := make([]byte, sz-off)
	if _, err := l.f.ReadAt(tail, off); err != nil && err != io.EOF {
		return err
	}
	name := fmt.Sprintf("%s.%s-%d", l.f.Name(), suffix, time.Now().Unix())
	if err := os.WriteFile(name, tail, 0o600); err != nil {
		return fmt.Errorf("ledger: saving torn tail: %w", err)
	}
	if err := l.f.Truncate(off); err != nil {
		return err
	}
	l.end = off
	l.recovered = fmt.Sprintf("cut %d bytes at offset %d (%s), kept %d entries, saved the cut bytes to %s",
		len(tail), off, why, len(l.offsets), filepath.Base(name))
	return nil
}

// Append seals the entry to every recipient, writes it, adds both leaves.
// Seq and (if zero) Time are filled in by the ledger.
func (l *Ledger) Append(e Entry) (Receipt, error) {
	rs, err := l.AppendBatch([]Entry{e})
	if err != nil {
		return Receipt{}, err
	}
	return rs[0], nil
}

// AppendBatch is Append for a burst of entries: same record format, seq order
// and two leaves per entry, but one lock and one fsync for the whole batch.
// On any write/sync error nothing is committed and the file is cut back.
func (l *Ledger) AppendBatch(entries []Entry) ([]Receipt, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	type rec struct {
		rec    []byte
		oh, ch qhash.Sum
		seq    uint64
	}
	prepared := make([]rec, len(entries))
	var buf []byte
	baseSeq := uint64(len(l.offsets))
	for i := range entries {
		e := entries[i]
		e.Seq = baseSeq + uint64(i)
		if e.Time.IsZero() {
			e.Time = l.now()
		}
		open, _ := e.MarshalBinary()
		oh := qhash.Fast(open)
		aad := binary.BigEndian.AppendUint64(nil, e.Seq)
		env, err := hybrid.Seal(open, aad, l.recipients...)
		qhash.Wipe(open)
		if err != nil {
			return nil, err
		}
		ch := qhash.Fast(env)
		n := 8 + 32 + len(env) + 8
		r := binary.BigEndian.AppendUint32(nil, uint32(n))
		r = binary.BigEndian.AppendUint64(r, e.Seq)
		r = append(r, oh[:]...)
		r = append(r, env...)
		r = append(r, check(e.Seq, oh, env)...)
		prepared[i] = rec{r, oh, ch, e.Seq}
		buf = append(buf, r...)
	}
	start := l.end
	if _, err := l.f.WriteAt(buf, start); err != nil {
		if terr := l.f.Truncate(start); terr != nil {
			return nil, errors.Join(err, terr)
		}
		return nil, err
	}
	if l.Sync {
		if err := l.f.Sync(); err != nil {
			if terr := l.f.Truncate(start); terr != nil {
				return nil, errors.Join(err, terr)
			}
			return nil, err
		}
	}
	out := make([]Receipt, len(prepared))
	off := start
	for i, p := range prepared {
		l.offsets = append(l.offsets, off)
		l.openHashes = append(l.openHashes, p.oh)
		l.cipherHashes = append(l.cipherHashes, p.ch)
		off += int64(len(p.rec))
		l.end = off
		ol := l.m.Append(p.oh)
		cl := l.m.Append(p.ch)
		out[i] = Receipt{Seq: p.seq, OpenLeaf: ol, CipherLeaf: cl, OpenHash: p.oh, CipherHash: p.ch,
			Root: l.m.Root(), Leaves: l.m.Leaves()}
	}
	return out, nil
}

func (l *Ledger) Root() qhash.Sum { l.mu.Lock(); defer l.mu.Unlock(); return l.m.Root() }
func (l *Ledger) Len() uint64     { l.mu.Lock(); defer l.mu.Unlock(); return uint64(len(l.offsets)) }
func (l *Ledger) Leaves() uint64  { l.mu.Lock(); defer l.mu.Unlock(); return l.m.Leaves() }
func (l *Ledger) PeakHeights() []int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m.PeakHeights()
}

// Cipher returns the public (broadcastable) envelope for seq.
func (l *Ledger) Cipher(seq uint64) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cipher(seq)
}

func (l *Ledger) cipher(seq uint64) ([]byte, error) {
	if seq >= uint64(len(l.offsets)) {
		return nil, ErrNoSeq
	}
	var hdr [4]byte
	if _, err := l.f.ReadAt(hdr[:], l.offsets[seq]); err != nil {
		return nil, err
	}
	rec := make([]byte, binary.BigEndian.Uint32(hdr[:]))
	if _, err := l.f.ReadAt(rec, l.offsets[seq]+4); err != nil {
		return nil, err
	}
	return rec[40 : len(rec)-8], nil
}

// Decrypt reads entry seq with a recipient key (a PK_SCI, or PK_EON regrown
// from runes) and proves the plaintext is the one whose hash is in the MMR.
func (l *Ledger) Decrypt(seq uint64, sk *hybrid.PrivateKey) (Entry, error) {
	l.mu.Lock()
	env, err := l.cipher(seq)
	var oh qhash.Sum
	if err == nil {
		oh = l.openHashes[seq]
	}
	l.mu.Unlock()
	if err != nil {
		return Entry{}, err
	}
	open, err := hybrid.Open(env, binary.BigEndian.AppendUint64(nil, seq), sk)
	if err != nil {
		return Entry{}, err
	}
	defer qhash.Wipe(open)
	if qhash.Fast(open) != oh {
		return Entry{}, ErrBinding
	}
	var e Entry
	if err := e.UnmarshalBinary(open); err != nil {
		return Entry{}, err
	}
	if e.Seq != seq {
		return Entry{}, ErrBinding
	}
	return e, nil
}

// Prove returns inclusion proofs for both leaves of entry seq.
func (l *Ledger) Prove(seq uint64) (open, cipher mmr.Proof, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if seq >= uint64(len(l.offsets)) {
		return open, cipher, ErrNoSeq
	}
	if open, err = l.m.Prove(2 * seq); err != nil {
		return
	}
	cipher, err = l.m.Prove(2*seq + 1)
	return
}

// Hashes returns the two leaf data-hashes of entry seq: BLAKE3(open), BLAKE3(cipher).
func (l *Ledger) Hashes(seq uint64) (open, cipher qhash.Sum, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	env, err := l.cipher(seq)
	if err != nil {
		return open, cipher, err
	}
	return l.openHashes[seq], qhash.Fast(env), nil
}

// LeafPairs returns up to max entries' (open, cipher) leaf hashes starting at
// from. it is what an opnode submits to the server's canonical MMR.
func (l *Ledger) LeafPairs(from uint64, max int) ([][2]qhash.Sum, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := uint64(len(l.offsets))
	if from > n {
		return nil, ErrNoSeq
	}
	if max <= 0 || from+uint64(max) > n {
		max = int(n - from)
	}
	out := make([][2]qhash.Sum, max)
	for i := 0; i < max; i++ {
		out[i] = [2]qhash.Sum{l.openHashes[from+uint64(i)], l.cipherHashes[from+uint64(i)]}
	}
	return out, nil
}

// VerifyEntry proves both leaves of seq against the current root, using only
// public data (stored open hash + the broadcastable cipher). what the LEDGER
// view runs when you press Enter on a leaf.
func (l *Ledger) VerifyEntry(seq uint64) (bool, error) {
	oh, ch, err := l.Hashes(seq)
	if err != nil {
		return false, err
	}
	po, pc, err := l.Prove(seq)
	if err != nil {
		return false, err
	}
	root := l.Root()
	return mmr.Verify(root, oh, po) && mmr.Verify(root, ch, pc), nil
}
