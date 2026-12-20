// Package ring: fixed-capacity segmented circular rings of PK_EON-wrapped log
// envelopes.
//
// Every scientist keeps a ring (20 GiB by default). The ring stores ONLY the
// sealed cipher envelopes (the bytes of ledger.Cipher(seq)) — never plaintext.
// Whoever holds the ring is blind: without PK_EON (or k runes to regrow it)
// the records cannot be read. Sealing/opening stays in internal/crypto and
// internal/ledger; this package only upholds ordering, capacity and integrity.
//
// On disk:
//
//	DIR/ring.meta              magic QRMT, version, capacity/segment layout, BLAKE3 check
//	DIR/seg-NNNNNNNN.ring      64-byte header (QSEG, version, slot, generation,
//	                           segment data cap, BLAKE3 check) + record stream
//
// record: len u32 | seq u64 | cipher payload | check[32]
// check = BLAKE3("qslims v1 ring record\0" || seq || len || payload)
//
// Segments are used in circular slot order 0..N-1,0.., generation increments
// each time a slot is rewritten. When the active segment has no room for the
// next record, the next slot is started; if that slot is live, it is the
// oldest segment and is overwritten whole (wrap-around evicts oldest).
//
// Reopening scans the segment headers/records and rebuilds the index. A torn
// final record in the newest (active) segment is auto-cut and the cut bytes are
// kept in seg-NNNNNNNN.ring.torn-<unix>; corruption anywhere else is refused
// with ErrCorrupt. Record sequence numbers are monotonic over the life of the
// ring (oldest live seq advances as segments are evicted).
package ring

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"qslims/internal/crypto/qhash"
)

const (
	// DefaultCapacity is the production ring capacity: 20 GiB per scientist.
	DefaultCapacity int64 = 20 << 30 // 20 GiB
	// DefaultSegmentSize is the production segment record-area size: 64 MiB.
	DefaultSegmentSize int64 = 64 << 20 // 64 MiB

	metaMagic       = "QRMT"
	metaVersion     = 1
	metaSize        = 72 // 4 magic + 1 ver + 3 pad + 4*8 fields + 32 checksum
	segMagic        = "QSEG"
	segVersion      = 1
	headerSize      = 64 // 4 magic + 1 ver + 1 flags + 2 pad + 3*8 fields + 32 checksum
	recordOverhead  = 4 + 8 + 32
	minRecordBody   = 8 + 32 // seq + checksum, no payload
	maxSegmentSlots = 1 << 20
)

var (
	ErrCorrupt  = errors.New("ring: corrupt ring data")
	ErrTornTail = errors.New("ring: torn final record")
	ErrNoSeq    = errors.New("ring: no such sequence number")
	ErrTooLarge = errors.New("ring: record does not fit in a segment")
	ErrClosed   = errors.New("ring: closed")
	ErrConfig   = errors.New("ring: configuration mismatch")
	ErrReadOnly = errors.New("ring: read-only")
	ErrExists   = errors.New("ring: already initialized")
)

var recordDomain = []byte("qslims v1 ring record\x00")

// Options configures a ring. The zero value uses the production defaults
// (20 GiB capacity, 64 MiB segments), fsyncs appends, and opens read-write.
// Capacity/SegmentSize of 0 mean "unspecified": on a new ring the defaults are
// used; on an existing ring the stored layout is reused. Explicit values on an
// existing ring must match the stored layout (else ErrConfig).
type Options struct {
	Capacity    int64 // total framed record capacity in bytes (rounded up to whole segments)
	SegmentSize int64 // per-segment record-area size in bytes
	NoSync      bool  // skip fsync on append/cut (tests/speed; default false = sync)
	ReadOnly    bool  // never create, cut or write
}

// Receipt identifies where a record landed.
type Receipt struct {
	Seq   uint64    // monotonic ring sequence number
	Bytes int       // payload (cipher envelope) bytes
	Disk  int64     // framed bytes occupied in the segment (overhead + payload)
	Slot  int       // segment slot written
	Gen   uint64    // slot generation (increments on wrap/overwrite)
	Hash  qhash.Sum // BLAKE3 of the payload
}

// Stats describes the live ring contents.
type Stats struct {
	Capacity      int64  // total framed record capacity (slots * segment data cap)
	Used          int64  // live framed record bytes
	PayloadUsed   int64  // live cipher payload bytes (no framing)
	SegmentSize   int64  // per-segment record-area capacity
	Segments      int    // live segments currently holding records
	TotalSegments int    // total segment slots in the ring
	Records       uint64 // live records
	Wrapped       uint64 // number of times an old segment slot was overwritten
	Oldest        uint64 // oldest live sequence number (valid when HasRecords)
	Newest        uint64 // newest live sequence number (valid when HasRecords)
	HasRecords    bool
}

type metaConfig struct {
	capacity    int64 // configured capacity (as passed/defaulted)
	segmentSize int64 // configured segment size (as passed/defaulted)
	slotCap     int64 // effective data capacity of each segment
	slots       int   // number of segment slots
}

type segHeader struct {
	slot int
	gen  uint64
	cap  int64
}

type segState struct {
	slot        int
	gen         uint64
	cap         int64
	baseSeq     uint64 // first (oldest) record seq in this segment
	count       uint64
	used        int64    // framed bytes used in the data area
	payloadUsed int64    // payload bytes
	offsets     []uint32 // record start offsets relative to data area start
	f           *os.File
}

// Ring is a fixed-capacity segmented circular ring of sealed cipher records.
type Ring struct {
	mu        sync.RWMutex
	dir       string
	metaPath  string
	meta      metaConfig
	segs      []*segState // chronological non-empty live segments
	active    *segState   // active segment (empty or the last of segs)
	nextSeq   uint64
	closed    bool
	readOnly  bool
	noSync    bool
	recovered string
}

// Open opens (or creates, if the directory is uninitialized) a ring in dir.
// Read-write Open auto-cuts a torn final record in the active segment; the cut
// bytes are saved next to the segment and described by Recovered. Corruption
// anywhere else is refused with ErrCorrupt.
func Open(dir string, opts Options) (*Ring, error) { return openRing(dir, opts, false) }

// Init creates a new ring in dir, refusing if dir already holds a ring
// (ErrExists). It is the explicit CLI/init path; Open also creates lazily.
func Init(dir string, opts Options) (*Ring, error) { return openRing(dir, opts, true) }

func openRing(dir string, opts Options, mustBeNew bool) (*Ring, error) {
	if dir == "" {
		return nil, errors.New("ring: dir is required")
	}
	if opts.Capacity < 0 || opts.SegmentSize < 0 {
		return nil, fmt.Errorf("ring: capacity and segment size must be positive (got %d/%d)", opts.Capacity, opts.SegmentSize)
	}
	metaPath := filepath.Join(dir, "ring.meta")
	var meta metaConfig
	mb, err := os.ReadFile(metaPath)
	switch {
	case err == nil:
		if mustBeNew {
			return nil, fmt.Errorf("%w: %s", ErrExists, dir)
		}
		if meta, err = parseMeta(mb); err != nil {
			return nil, err
		}
		if opts.Capacity != 0 && opts.Capacity != meta.capacity {
			return nil, fmt.Errorf("%w: capacity %d != stored %d", ErrConfig, opts.Capacity, meta.capacity)
		}
		if opts.SegmentSize != 0 && opts.SegmentSize != meta.segmentSize {
			return nil, fmt.Errorf("%w: segment size %d != stored %d", ErrConfig, opts.SegmentSize, meta.segmentSize)
		}
	case errors.Is(err, os.ErrNotExist):
		if opts.ReadOnly {
			return nil, fmt.Errorf("ring: %s is not initialized (read-only open)", dir)
		}
		c := opts.Capacity
		if c == 0 {
			c = DefaultCapacity
		}
		s := opts.SegmentSize
		if s == 0 {
			s = DefaultSegmentSize
		}
		meta, err = layoutFor(c, s)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := writeFileAtomic(metaPath, encodeMeta(meta)); err != nil {
			return nil, fmt.Errorf("ring: write meta: %w", err)
		}
	default:
		return nil, err
	}

	r := &Ring{
		dir:      dir,
		metaPath: metaPath,
		meta:     meta,
		readOnly: opts.ReadOnly,
		noSync:   opts.NoSync,
	}
	if err := r.load(); err != nil {
		r.closeSegmentFiles()
		return nil, err
	}
	return r, nil
}

// layoutFor computes the exact segment layout: capacity rounds up to whole
// segments (Stats.Capacity reports the effective slots*slotCap). If the
// capacity is smaller than the segment size, one segment of exactly that
// capacity is used.
func layoutFor(capacity, segmentSize int64) (metaConfig, error) {
	if capacity <= 0 || segmentSize <= 0 {
		return metaConfig{}, fmt.Errorf("ring: capacity and segment size must be positive (got %d/%d)", capacity, segmentSize)
	}
	var slots int
	var slotCap int64
	if capacity < segmentSize {
		slots = 1
		slotCap = capacity
	} else {
		n := capacity / segmentSize
		if capacity%segmentSize != 0 {
			n++
		}
		if n > maxSegmentSlots {
			return metaConfig{}, fmt.Errorf("ring: capacity/segment-size yields %d segments (max %d)", n, maxSegmentSlots)
		}
		slots = int(n)
		slotCap = segmentSize
	}
	if slotCap < recordOverhead+1 {
		return metaConfig{}, fmt.Errorf("ring: segment size %d too small (need at least %d bytes of record area)", slotCap, recordOverhead+1)
	}
	if slotCap > math.MaxUint32 {
		return metaConfig{}, fmt.Errorf("ring: segment size %d too large (max %d)", slotCap, int64(math.MaxUint32))
	}
	if int64(slots) > math.MaxInt64/slotCap {
		return metaConfig{}, fmt.Errorf("ring: capacity %d overflows", capacity)
	}
	return metaConfig{capacity: capacity, segmentSize: segmentSize, slotCap: slotCap, slots: slots}, nil
}

func encodeMeta(m metaConfig) []byte {
	b := make([]byte, metaSize)
	copy(b[0:4], metaMagic)
	b[4] = metaVersion
	binary.BigEndian.PutUint64(b[8:], uint64(m.capacity))
	binary.BigEndian.PutUint64(b[16:], uint64(m.segmentSize))
	binary.BigEndian.PutUint64(b[24:], uint64(m.slotCap))
	binary.BigEndian.PutUint64(b[32:], uint64(m.slots))
	sum := qhash.Fast(b[:40])
	copy(b[40:], sum[:])
	return b
}

func parseMeta(b []byte) (metaConfig, error) {
	if len(b) != metaSize || string(b[0:4]) != metaMagic || b[4] != metaVersion {
		return metaConfig{}, fmt.Errorf("%w: bad ring meta header", ErrCorrupt)
	}
	if b[5] != 0 || b[6] != 0 || b[7] != 0 {
		return metaConfig{}, fmt.Errorf("%w: unsupported ring meta flags", ErrCorrupt)
	}
	sum := qhash.Fast(b[:40])
	if !bytes.Equal(sum[:], b[40:]) {
		return metaConfig{}, fmt.Errorf("%w: ring meta checksum mismatch", ErrCorrupt)
	}
	m := metaConfig{
		capacity:    int64(binary.BigEndian.Uint64(b[8:])),
		segmentSize: int64(binary.BigEndian.Uint64(b[16:])),
		slotCap:     int64(binary.BigEndian.Uint64(b[24:])),
		slots:       int(binary.BigEndian.Uint64(b[32:])),
	}
	want, err := layoutFor(m.capacity, m.segmentSize)
	if err != nil {
		return metaConfig{}, err
	}
	if m.slotCap != want.slotCap || m.slots != want.slots {
		return metaConfig{}, fmt.Errorf("%w: ring meta layout inconsistent", ErrCorrupt)
	}
	return m, nil
}

func encodeHeader(h segHeader) []byte {
	b := make([]byte, headerSize)
	copy(b[0:4], segMagic)
	b[4] = segVersion
	// b[5] flags, b[6:8] reserved = 0
	binary.BigEndian.PutUint64(b[8:], uint64(h.slot))
	binary.BigEndian.PutUint64(b[16:], h.gen)
	binary.BigEndian.PutUint64(b[24:], uint64(h.cap))
	sum := qhash.Fast(b[:32])
	copy(b[32:], sum[:])
	return b
}

func parseHeader(b []byte, wantSlot int, slotCap int64) (segHeader, error) {
	if len(b) != headerSize || string(b[0:4]) != segMagic || b[4] != segVersion {
		return segHeader{}, fmt.Errorf("%w: bad segment header in slot %d", ErrCorrupt, wantSlot)
	}
	if b[5] != 0 || b[6] != 0 || b[7] != 0 {
		return segHeader{}, fmt.Errorf("%w: unsupported segment header flags in slot %d", ErrCorrupt, wantSlot)
	}
	sum := qhash.Fast(b[:32])
	if !bytes.Equal(sum[:], b[32:]) {
		return segHeader{}, fmt.Errorf("%w: segment header checksum mismatch in slot %d", ErrCorrupt, wantSlot)
	}
	h := segHeader{
		slot: int(binary.BigEndian.Uint64(b[8:])),
		gen:  binary.BigEndian.Uint64(b[16:]),
		cap:  int64(binary.BigEndian.Uint64(b[24:])),
	}
	if h.slot != wantSlot {
		return segHeader{}, fmt.Errorf("%w: segment slot %d stored in slot %d file", ErrCorrupt, h.slot, wantSlot)
	}
	if h.gen < 1 {
		return segHeader{}, fmt.Errorf("%w: segment slot %d has generation 0", ErrCorrupt, wantSlot)
	}
	if h.cap != slotCap {
		return segHeader{}, fmt.Errorf("%w: segment slot %d cap %d != ring cap %d", ErrCorrupt, wantSlot, h.cap, slotCap)
	}
	return h, nil
}

func recordCheck(seq uint64, payload []byte) qhash.Sum {
	buf := make([]byte, 0, len(recordDomain)+12+len(payload))
	buf = append(buf, recordDomain...)
	buf = binary.BigEndian.AppendUint64(buf, seq)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(payload)))
	buf = append(buf, payload...)
	return qhash.Fast(buf)
}

func encodeRecord(seq uint64, payload []byte) []byte {
	b := make([]byte, 0, recordOverhead+len(payload))
	b = binary.BigEndian.AppendUint32(b, uint32(len(payload)))
	b = binary.BigEndian.AppendUint64(b, seq)
	b = append(b, payload...)
	ck := recordCheck(seq, payload)
	b = append(b, ck[:]...)
	return b
}

func segPath(dir string, slot int) string {
	return filepath.Join(dir, fmt.Sprintf("seg-%08d.ring", slot))
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".ringtmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (r *Ring) closeSegmentFiles() {
	seen := make(map[*segState]bool)
	for _, s := range r.segs {
		if s.f != nil && !seen[s] {
			seen[s] = true
			s.f.Close()
		}
	}
	if r.active != nil && r.active.f != nil && !seen[r.active] {
		r.active.f.Close()
	}
}

type discoveredSeg struct {
	slot int
	hdr  segHeader
	path string
}

// discoverSegments reads and validates every segment header, returning them in
// chronological creation order (generation ascending, then slot ascending) and
// checking that the circular slot/generation progression is contiguous.
func discoverSegments(dir string, m metaConfig) ([]discoveredSeg, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	bySlot := make(map[int]string)
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "seg-") || !strings.HasSuffix(name, ".ring") {
			continue
		}
		mid := strings.TrimSuffix(strings.TrimPrefix(name, "seg-"), ".ring")
		slot, err := strconv.Atoi(mid)
		if err != nil || slot < 0 || slot >= m.slots {
			return nil, fmt.Errorf("%w: bad segment filename %s", ErrCorrupt, name)
		}
		if _, dup := bySlot[slot]; dup {
			return nil, fmt.Errorf("%w: duplicate segment file for slot %d", ErrCorrupt, slot)
		}
		bySlot[slot] = filepath.Join(dir, name)
	}
	out := make([]discoveredSeg, 0, len(bySlot))
	for slot, path := range bySlot {
		var hb [headerSize]byte
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		_, rerr := io.ReadFull(f, hb[:])
		f.Close()
		if rerr != nil {
			return nil, fmt.Errorf("%w: short segment header in slot %d", ErrCorrupt, slot)
		}
		hdr, err := parseHeader(hb[:], slot, m.slotCap)
		if err != nil {
			return nil, err
		}
		out = append(out, discoveredSeg{slot: slot, hdr: hdr, path: path})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].hdr.gen != out[j].hdr.gen {
			return out[i].hdr.gen < out[j].hdr.gen
		}
		return out[i].slot < out[j].slot
	})
	for i := 1; i < len(out); i++ {
		prev, cur := out[i-1].hdr, out[i].hdr
		sameCycleNext := cur.gen == prev.gen && prev.slot+1 < m.slots && cur.slot == prev.slot+1
		nextCycle := prev.slot == m.slots-1 && cur.slot == 0 && cur.gen == prev.gen+1
		if !sameCycleNext && !nextCycle {
			return nil, fmt.Errorf("%w: non-contiguous segment progression slot %d/gen %d -> slot %d/gen %d",
				ErrCorrupt, prev.slot, prev.gen, cur.slot, cur.gen)
		}
	}
	return out, nil
}

type tornInfo struct {
	why   string
	off   int64 // data-area offset where the torn tail starts
	bytes int64 // total tail bytes from off to end of file
}

// scanSegmentFile reads the record stream of one segment, verifying framing,
// sequence continuity and BLAKE3 checksums. Only the active (newest) segment
// may end in a torn final record; it is reported via tornInfo and not treated
// as corruption. Any other bad framing/checksum returns ErrCorrupt.
func scanSegmentFile(f *os.File, hdr segHeader, active bool) (*segState, *tornInfo, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	size := st.Size()
	if size < headerSize {
		return nil, nil, fmt.Errorf("%w: short segment file in slot %d", ErrCorrupt, hdr.slot)
	}
	dataLen := size - headerSize
	if dataLen > hdr.cap {
		return nil, nil, fmt.Errorf("%w: segment slot %d exceeds its capacity (%d > %d)", ErrCorrupt, hdr.slot, dataLen, hdr.cap)
	}
	seg := &segState{slot: hdr.slot, gen: hdr.gen, cap: hdr.cap, f: f}
	maxPayload := hdr.cap - recordOverhead
	sr := io.NewSectionReader(f, headerSize, dataLen)
	br := bufio.NewReaderSize(sr, 256<<10)
	var pos int64
	var prevSeq uint64
	for {
		start := pos
		var lh [4]byte
		_, rerr := io.ReadFull(br, lh[:])
		if rerr == io.EOF {
			break
		}
		if rerr == io.ErrUnexpectedEOF {
			if active {
				return seg, &tornInfo{why: "short record length header", off: start, bytes: dataLen - start}, nil
			}
			return nil, nil, fmt.Errorf("%w: short length header at data offset %d in slot %d", ErrCorrupt, start, hdr.slot)
		}
		if rerr != nil {
			return nil, nil, rerr
		}
		pos += 4
		n := int64(binary.BigEndian.Uint32(lh[:]))
		if n > maxPayload {
			if active && dataLen-pos < minRecordBody {
				return seg, &tornInfo{why: "bad length in tail", off: start, bytes: dataLen - start}, nil
			}
			return nil, nil, fmt.Errorf("%w: bad record length %d at data offset %d in slot %d", ErrCorrupt, n, start, hdr.slot)
		}
		bodyLen := 8 + n + 32
		if pos+bodyLen > dataLen {
			if active {
				return seg, &tornInfo{why: "short record", off: start, bytes: dataLen - start}, nil
			}
			return nil, nil, fmt.Errorf("%w: short record at data offset %d in slot %d", ErrCorrupt, start, hdr.slot)
		}
		var sb [8]byte
		if _, err := io.ReadFull(br, sb[:]); err != nil {
			return nil, nil, fmt.Errorf("%w: truncated record header in slot %d", ErrCorrupt, hdr.slot)
		}
		seq := binary.BigEndian.Uint64(sb[:])
		payload := make([]byte, n)
		if _, err := io.ReadFull(br, payload); err != nil {
			return nil, nil, fmt.Errorf("%w: truncated record payload in slot %d", ErrCorrupt, hdr.slot)
		}
		var ck [32]byte
		if _, err := io.ReadFull(br, ck[:]); err != nil {
			return nil, nil, fmt.Errorf("%w: truncated record checksum in slot %d", ErrCorrupt, hdr.slot)
		}
		want := recordCheck(seq, payload)
		if !bytes.Equal(want[:], ck[:]) {
			if active && pos+bodyLen == dataLen {
				return seg, &tornInfo{why: "bad checksum on final record", off: start, bytes: dataLen - start}, nil
			}
			return nil, nil, fmt.Errorf("%w: bad record checksum at seq %d (data offset %d, slot %d)", ErrCorrupt, seq, start, hdr.slot)
		}
		if seg.count > 0 && seq != prevSeq+1 {
			return nil, nil, fmt.Errorf("%w: seq %d after %d in slot %d", ErrCorrupt, seq, prevSeq, hdr.slot)
		}
		if seg.count == 0 {
			seg.baseSeq = seq
		}
		seg.offsets = append(seg.offsets, uint32(start))
		seg.count++
		seg.used += int64(4) + bodyLen
		seg.payloadUsed += n
		pos += bodyLen
		prevSeq = seq
	}
	if pos != dataLen {
		return nil, nil, fmt.Errorf("%w: segment slot %d trailing bytes", ErrCorrupt, hdr.slot)
	}
	return seg, nil, nil
}

// load scans the on-disk segments and builds the in-memory state.
func (r *Ring) load() error {
	discovered, err := discoverSegments(r.dir, r.meta)
	if err != nil {
		return err
	}
	var opened []*os.File
	closeOpened := func() {
		for _, f := range opened {
			f.Close()
		}
	}
	type tornCut struct {
		seg  *segState
		torn *tornInfo
		path string
	}
	var cut *tornCut
	segs := make([]*segState, 0, len(discovered))
	var active *segState
	for i, d := range discovered {
		flags := os.O_RDONLY
		if !r.readOnly {
			flags = os.O_RDWR
		}
		f, err := os.OpenFile(d.path, flags, 0)
		if err != nil {
			closeOpened()
			return err
		}
		opened = append(opened, f)
		activeSeg := i == len(discovered)-1
		seg, torn, err := scanSegmentFile(f, d.hdr, activeSeg)
		if err != nil {
			closeOpened()
			return err
		}
		if !activeSeg && seg.count == 0 {
			closeOpened()
			return fmt.Errorf("%w: empty segment in slot %d before active segment", ErrCorrupt, d.slot)
		}
		if torn != nil {
			if cut != nil {
				closeOpened()
				return fmt.Errorf("%w: multiple torn segments", ErrCorrupt)
			}
			cut = &tornCut{seg: seg, torn: torn, path: d.path}
		}
		if seg.count > 0 {
			segs = append(segs, seg)
		}
		active = seg
	}
	// Validate sequence continuity across the live segments.
	for i := 1; i < len(segs); i++ {
		want := segs[i-1].baseSeq + segs[i-1].count
		if segs[i].baseSeq != want {
			closeOpened()
			return fmt.Errorf("%w: sequence discontinuity: slot %d starts at seq %d, expected %d",
				ErrCorrupt, segs[i].slot, segs[i].baseSeq, want)
		}
	}
	totalRecords := uint64(0)
	for _, s := range segs {
		totalRecords += s.count
	}
	if cut != nil {
		offAbs := headerSize + cut.torn.off
		if r.readOnly {
			r.recovered = fmt.Sprintf("torn tail (%s) at data offset %d in slot %d left in place (read-only); %d complete records loaded",
				cut.torn.why, cut.torn.off, cut.seg.slot, totalRecords)
		} else {
			f := cut.seg.f
			cutBytes := make([]byte, cut.torn.bytes)
			if _, err := f.ReadAt(cutBytes, offAbs); err != nil && err != io.EOF {
				closeOpened()
				return fmt.Errorf("ring: reading torn tail: %w", err)
			}
			name, err := saveTornBytes(cut.path, cutBytes)
			if err != nil {
				closeOpened()
				return err
			}
			if err := f.Truncate(offAbs); err != nil {
				closeOpened()
				return err
			}
			if !r.noSync {
				if err := f.Sync(); err != nil {
					closeOpened()
					return err
				}
			}
			r.recovered = fmt.Sprintf("cut %d bytes at data offset %d in slot %d (torn tail: %s), kept %d records, saved the cut bytes to %s",
				len(cutBytes), cut.torn.off, cut.seg.slot, cut.torn.why, totalRecords, filepath.Base(name))
		}
	}
	// Everything scanned stays open; closeOpened should not run after this point.
	opened = nil
	r.segs = segs
	r.active = active
	if len(segs) > 0 {
		last := segs[len(segs)-1]
		r.nextSeq = last.baseSeq + last.count
	} else {
		r.nextSeq = 0
	}
	return nil
}

func saveTornBytes(segFile string, tail []byte) (string, error) {
	base := fmt.Sprintf("%s.torn-%d", segFile, time.Now().Unix())
	name := base
	for i := 1; ; i++ {
		if _, err := os.Stat(name); errors.Is(err, os.ErrNotExist) {
			break
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
	if err := os.WriteFile(name, tail, 0o600); err != nil {
		return "", fmt.Errorf("ring: saving torn tail: %w", err)
	}
	return name, nil
}

// Append stores one sealed cipher record (never plaintext). It copies the
// input; callers may reuse their buffer. Sequence numbers increase by one per
// record across the lifetime of the ring. When the active segment is full the
// next slot is started; if that slot is live it is the oldest segment and is
// overwritten whole, evicting its records.
func (r *Ring) Append(record []byte) (Receipt, error) {
	if len(record) > math.MaxUint32 {
		return Receipt{}, ErrTooLarge
	}
	recSize := int64(recordOverhead) + int64(len(record))
	if recSize > r.meta.slotCap {
		return Receipt{}, fmt.Errorf("%w: record is %d bytes framed, segment holds %d", ErrTooLarge, recSize, r.meta.slotCap)
	}
	return r.appendLocked(record, recSize)
}

func (r *Ring) appendLocked(record []byte, recSize int64) (Receipt, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return Receipt{}, ErrClosed
	}
	if r.readOnly {
		return Receipt{}, ErrReadOnly
	}
	if r.active == nil {
		seg, err := r.createSegment(0, 1)
		if err != nil {
			return Receipt{}, err
		}
		r.active = seg
	} else if r.active.used+recSize > r.meta.slotCap {
		if err := r.advanceSegment(); err != nil {
			return Receipt{}, err
		}
	}
	seg := r.active
	seq := r.nextSeq
	rec := encodeRecord(seq, record)
	off := int64(headerSize) + seg.used
	n, werr := seg.f.WriteAt(rec, off)
	if werr != nil || n != len(rec) {
		seg.f.Truncate(off)
		if werr == nil {
			werr = io.ErrShortWrite
		}
		return Receipt{}, fmt.Errorf("ring: write record: %w", werr)
	}
	if !r.noSync {
		if err := seg.f.Sync(); err != nil {
			return Receipt{}, fmt.Errorf("ring: sync record: %w", err)
		}
	}
	if seg.count == 0 {
		seg.baseSeq = seq
	}
	seg.offsets = append(seg.offsets, uint32(seg.used))
	seg.used += int64(len(rec))
	seg.payloadUsed += int64(len(record))
	seg.count++
	if seg.count == 1 {
		// The active segment becomes live now.
		r.segs = append(r.segs, seg)
	}
	r.nextSeq = seq + 1
	return Receipt{
		Seq:   seq,
		Bytes: len(record),
		Disk:  int64(len(rec)),
		Slot:  seg.slot,
		Gen:   seg.gen,
		Hash:  qhash.Fast(record),
	}, nil
}

// advanceSegment starts the next circular slot, overwriting the oldest live
// segment if every slot is in use.
func (r *Ring) advanceSegment() error {
	if r.active == nil {
		return fmt.Errorf("%w: no active segment", ErrCorrupt)
	}
	nextSlot := (r.active.slot + 1) % r.meta.slots
	var gen uint64 = 1
	// Find the old state occupying nextSlot, if any. With one slot the next
	// slot is the active slot itself; otherwise it is either unused or the
	// oldest live segment.
	var old *segState
	if nextSlot == r.active.slot {
		old = r.active
	} else {
		for _, s := range r.segs {
			if s.slot == nextSlot {
				old = s
				break
			}
		}
	}
	if old != nil {
		if old != r.active && (len(r.segs) == 0 || r.segs[0] != old) {
			return fmt.Errorf("%w: next slot %d is not the oldest live segment", ErrCorrupt, nextSlot)
		}
		gen = old.gen + 1
	}
	// Create the new segment file first (atomic rename over any old file).
	newSeg, err := r.createSegment(nextSlot, gen)
	if err != nil {
		return err
	}
	// Evict old metadata/file if it was live.
	if old != nil {
		if old == r.active {
			r.active = nil
		}
		if len(r.segs) > 0 && r.segs[0] == old {
			r.segs = r.segs[1:]
		} else {
			for i, s := range r.segs {
				if s == old {
					r.segs = append(r.segs[:i], r.segs[i+1:]...)
					break
				}
			}
		}
		if old.f != nil && old.f != newSeg.f {
			old.f.Close()
		}
	}
	r.active = newSeg
	return nil
}

func (r *Ring) createSegment(slot int, gen uint64) (*segState, error) {
	hdr := segHeader{slot: slot, gen: gen, cap: r.meta.slotCap}
	data := encodeHeader(hdr)
	dir := r.dir
	f, err := os.CreateTemp(dir, ".ringseg-*")
	if err != nil {
		return nil, err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return nil, err
	}
	if !r.noSync {
		if err := f.Sync(); err != nil {
			return nil, err
		}
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	path := segPath(dir, slot)
	if err := os.Rename(tmp, path); err != nil {
		return nil, err
	}
	cleanup = false
	nf, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return &segState{slot: slot, gen: gen, cap: r.meta.slotCap, f: nf}, nil
}

// Read returns a copy of the sealed cipher record with ring sequence seq.
// Returns ErrNoSeq if seq was never written or has been evicted by wrap-around.
func (r *Ring) Read(seq uint64) ([]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil, ErrClosed
	}
	seg, idx, ok := r.locate(seq)
	if !ok {
		return nil, ErrNoSeq
	}
	return readRecordAt(seg, idx)
}

func (r *Ring) locate(seq uint64) (*segState, int, bool) {
	i := sort.Search(len(r.segs), func(i int) bool {
		return r.segs[i].baseSeq+r.segs[i].count > seq
	})
	if i >= len(r.segs) {
		return nil, 0, false
	}
	s := r.segs[i]
	if seq < s.baseSeq {
		return nil, 0, false
	}
	return s, int(seq - s.baseSeq), true
}

func readRecordAt(s *segState, idx int) ([]byte, error) {
	if idx < 0 || uint64(idx) >= s.count {
		return nil, ErrNoSeq
	}
	rel := int64(s.offsets[idx])
	expectedSeq := s.baseSeq + uint64(idx)
	var lh [4]byte
	if _, err := s.f.ReadAt(lh[:], headerSize+rel); err != nil {
		return nil, fmt.Errorf("%w: read record length in slot %d: %v", ErrCorrupt, s.slot, err)
	}
	n := int64(binary.BigEndian.Uint32(lh[:]))
	if n > s.cap-recordOverhead {
		return nil, fmt.Errorf("%w: bad record length %d in slot %d", ErrCorrupt, n, s.slot)
	}
	rest := make([]byte, 8+n+32)
	if _, err := s.f.ReadAt(rest, headerSize+rel+4); err != nil {
		return nil, fmt.Errorf("%w: read record in slot %d: %v", ErrCorrupt, s.slot, err)
	}
	seq := binary.BigEndian.Uint64(rest[:8])
	payload := rest[8 : 8+n]
	ck := rest[8+n:]
	if seq != expectedSeq {
		return nil, fmt.Errorf("%w: slot %d record seq %d != expected %d", ErrCorrupt, s.slot, seq, expectedSeq)
	}
	want := recordCheck(seq, payload)
	if !bytes.Equal(want[:], ck) {
		return nil, fmt.Errorf("%w: record checksum mismatch at seq %d in slot %d", ErrCorrupt, seq, s.slot)
	}
	out := make([]byte, n)
	copy(out, payload)
	return out, nil
}

// ForEach visits live records oldest to newest, passing a freshly read cipher
// record. The ring read lock is held during the callback; the callback must
// not call back into the ring. Returning a non-nil error stops iteration and
// returns that error.
func (r *Ring) ForEach(fn func(seq uint64, record []byte) error) error {
	if fn == nil {
		return errors.New("ring: ForEach callback is nil")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return ErrClosed
	}
	maxPayload := r.meta.slotCap - recordOverhead
	for _, s := range r.segs {
		sr := io.NewSectionReader(s.f, headerSize, s.used)
		br := bufio.NewReaderSize(sr, 256<<10)
		var consumed int64
		for i := uint64(0); i < s.count; i++ {
			var lh [4]byte
			if _, err := io.ReadFull(br, lh[:]); err != nil {
				return fmt.Errorf("%w: short record length at slot %d index %d", ErrCorrupt, s.slot, i)
			}
			n := int64(binary.BigEndian.Uint32(lh[:]))
			if n > maxPayload {
				return fmt.Errorf("%w: bad record length %d at slot %d index %d", ErrCorrupt, n, s.slot, i)
			}
			rest := make([]byte, 8+n+32)
			if _, err := io.ReadFull(br, rest); err != nil {
				return fmt.Errorf("%w: short record at slot %d index %d", ErrCorrupt, s.slot, i)
			}
			seq := binary.BigEndian.Uint64(rest[:8])
			payload := rest[8 : 8+n]
			ck := rest[8+n:]
			wantSeq := s.baseSeq + i
			if seq != wantSeq {
				return fmt.Errorf("%w: slot %d record seq %d != expected %d", ErrCorrupt, s.slot, seq, wantSeq)
			}
			want := recordCheck(seq, payload)
			if !bytes.Equal(want[:], ck) {
				return fmt.Errorf("%w: record checksum mismatch at seq %d in slot %d", ErrCorrupt, seq, s.slot)
			}
			consumed += int64(4 + 8 + n + 32)
			if err := fn(seq, payload); err != nil {
				return err
			}
		}
		if consumed != s.used {
			return fmt.Errorf("%w: slot %d used bytes changed (%d != %d)", ErrCorrupt, s.slot, consumed, s.used)
		}
	}
	return nil
}

// Stats returns a snapshot of the ring layout and live contents.
func (r *Ring) Stats() Stats {
	r.mu.RLock()
	defer r.mu.RUnlock()
	st := Stats{
		Capacity:      int64(r.meta.slots) * r.meta.slotCap,
		SegmentSize:   r.meta.slotCap,
		Segments:      len(r.segs),
		TotalSegments: r.meta.slots,
	}
	for _, s := range r.segs {
		st.Used += s.used
		st.PayloadUsed += s.payloadUsed
		st.Records += s.count
		st.Wrapped += s.gen - 1
		if !st.HasRecords {
			st.Oldest = s.baseSeq
			st.HasRecords = true
		}
		st.Newest = s.baseSeq + s.count - 1
	}
	if r.active != nil && r.active.count == 0 {
		// Existing but empty active segment still records overwrite generation.
		st.Wrapped += r.active.gen - 1
	}
	return st
}

// Recovered describes a torn tail cut at Open (or left in place when opened
// read-only); "" means clean. Read-only Opens never modify the file.
func (r *Ring) Recovered() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.recovered
}

// Verify re-reads the ring metadata and every segment/record from disk and
// checks headers, BLAKE3 checksums, sequence continuity, layout, and that the
// on-disk state matches what this Ring has loaded. A torn final record is
// reported as ErrTornTail; other damage as ErrCorrupt.
func (r *Ring) Verify() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return ErrClosed
	}
	mb, err := os.ReadFile(r.metaPath)
	if err != nil {
		return fmt.Errorf("%w: read meta: %v", ErrCorrupt, err)
	}
	diskMeta, err := parseMeta(mb)
	if err != nil {
		return err
	}
	if diskMeta != r.meta {
		return fmt.Errorf("%w: meta on disk differs from opened ring", ErrCorrupt)
	}
	discovered, err := discoverSegments(r.dir, diskMeta)
	if err != nil {
		return err
	}
	var segs []*segState
	var active *segState
	opened := make([]*os.File, 0, len(discovered))
	defer func() {
		for _, f := range opened {
			f.Close()
		}
	}()
	for i, d := range discovered {
		f, err := os.Open(d.path)
		if err != nil {
			return err
		}
		opened = append(opened, f)
		activeSeg := i == len(discovered)-1
		seg, torn, err := scanSegmentFile(f, d.hdr, activeSeg)
		if err != nil {
			return err
		}
		if torn != nil {
			return fmt.Errorf("%w: slot %d data offset %d (%s, %d bytes)",
				ErrTornTail, d.slot, torn.off, torn.why, torn.bytes)
		}
		if !activeSeg && seg.count == 0 {
			return fmt.Errorf("%w: empty segment in slot %d before active segment", ErrCorrupt, d.slot)
		}
		if seg.count > 0 {
			segs = append(segs, seg)
		}
		active = seg
	}
	for i := 1; i < len(segs); i++ {
		want := segs[i-1].baseSeq + segs[i-1].count
		if segs[i].baseSeq != want {
			return fmt.Errorf("%w: sequence discontinuity at slot %d (seq %d, expected %d)",
				ErrCorrupt, segs[i].slot, segs[i].baseSeq, want)
		}
	}
	// Compare with the state loaded in memory so external deletion/replacement
	// of a newest segment (which might otherwise look like a shorter suffix)
	// is caught too.
	if len(segs) != len(r.segs) {
		return fmt.Errorf("%w: live segment count %d != opened %d", ErrCorrupt, len(segs), len(r.segs))
	}
	for i := range segs {
		a, b := segs[i], r.segs[i]
		if a.slot != b.slot || a.gen != b.gen || a.count != b.count || a.baseSeq != b.baseSeq || a.used != b.used || a.payloadUsed != b.payloadUsed {
			return fmt.Errorf("%w: segment slot %d on disk differs from opened ring", ErrCorrupt, a.slot)
		}
	}
	switch {
	case active == nil && r.active == nil:
	case active == nil || r.active == nil:
		return fmt.Errorf("%w: active segment presence differs from opened ring", ErrCorrupt)
	default:
		if active.slot != r.active.slot || active.gen != r.active.gen || active.count != r.active.count || active.used != r.active.used {
			return fmt.Errorf("%w: active segment differs from opened ring", ErrCorrupt)
		}
	}
	next := uint64(0)
	if len(segs) > 0 {
		last := segs[len(segs)-1]
		next = last.baseSeq + last.count
	}
	if next != r.nextSeq {
		return fmt.Errorf("%w: next sequence on disk %d != opened %d", ErrCorrupt, next, r.nextSeq)
	}
	st := Stats{Capacity: int64(diskMeta.slots) * diskMeta.slotCap}
	for _, s := range segs {
		st.Used += s.used
	}
	if st.Used > st.Capacity {
		return fmt.Errorf("%w: used %d exceeds capacity %d", ErrCorrupt, st.Used, st.Capacity)
	}
	return nil
}

// Close closes the open segment files. It is safe to call more than once.
func (r *Ring) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	var errs []error
	seen := make(map[*segState]bool)
	for _, s := range r.segs {
		if s.f != nil && !seen[s] {
			seen[s] = true
			if err := s.f.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if r.active != nil && r.active.f != nil && !seen[r.active] {
		if err := r.active.f.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// CipherSource is the slice of *ledger.Ledger needed to mirror cipher
// envelopes into a ring (Len + Cipher); internal/ring does not import
// internal/ledger.
type CipherSource interface {
	Len() uint64
	Cipher(seq uint64) ([]byte, error)
}

// MirrorResult reports how many ledger cipher envelopes were appended.
type MirrorResult struct {
	From     uint64 // first ledger seq mirrored
	To       uint64 // one past last ledger seq mirrored
	Appended int    // envelopes appended to the ring
	Bytes    int64  // payload bytes appended
}

// MirrorLedger appends src.Cipher(seq) for seq in [fromSeq, src.Len()) to r.
// Only sealed ledger cipher envelopes are read; no plaintext is touched. On
// error it stops and returns how many were appended before the failure.
func MirrorLedger(r *Ring, src CipherSource, fromSeq uint64) (MirrorResult, error) {
	res := MirrorResult{From: fromSeq, To: fromSeq}
	if r == nil || src == nil {
		return res, errors.New("ring: MirrorLedger needs a ring and a cipher source")
	}
	n := src.Len()
	if fromSeq > n {
		return res, fmt.Errorf("%w: from seq %d beyond ledger length %d", ErrNoSeq, fromSeq, n)
	}
	for seq := fromSeq; seq < n; seq++ {
		c, err := src.Cipher(seq)
		if err != nil {
			return res, err
		}
		rec, err := r.Append(c)
		if err != nil {
			return res, err
		}
		res.Appended++
		res.Bytes += int64(rec.Bytes)
		res.To = seq + 1
	}
	return res, nil
}
