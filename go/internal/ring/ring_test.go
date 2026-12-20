package ring

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/crypto/qhash"
	"qslims/internal/ledger"
)

func openT(t *testing.T, dir string, capBytes, segBytes int64) *Ring {
	t.Helper()
	r, err := Open(dir, Options{Capacity: capBytes, SegmentSize: segBytes, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func mustAppend(t *testing.T, r *Ring, payload []byte) Receipt {
	t.Helper()
	rec, err := r.Append(payload)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func payloadOf(n int, tag byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = tag + byte(i%251)
	}
	return b
}

func TestDefaultsInitAndConfig(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "ring")
	r, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	st := r.Stats()
	if st.Capacity != 20<<30 || st.SegmentSize != 64<<20 || st.TotalSegments != 320 {
		t.Fatalf("defaults: %+v", st)
	}
	if st.Records != 0 || st.Used != 0 || st.HasRecords || st.Segments != 0 {
		t.Fatalf("fresh stats: %+v", st)
	}
	if err := r.Verify(); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	// Only meta is created; no 20 GiB allocation / no segment files yet.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "ring.meta" {
		t.Fatalf("fresh dir entries = %v", entries)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir perm = %o, want 700", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Join(dir, "ring.meta")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("meta perm = %o, want 600", fi.Mode().Perm())
	}
	if _, err := Init(dir, Options{}); !errors.Is(err, ErrExists) {
		t.Fatalf("Init existing: %v", err)
	}
	if _, err := Open(dir, Options{Capacity: 1024}); !errors.Is(err, ErrConfig) {
		t.Fatalf("mismatched capacity: %v", err)
	}
	if _, err := Open(filepath.Join(base, "missing"), Options{ReadOnly: true}); err == nil {
		t.Fatal("read-only open of missing ring succeeded")
	}

	small, err := Init(filepath.Join(base, "small"), Options{Capacity: 1024, SegmentSize: 512})
	if err != nil {
		t.Fatal(err)
	}
	st = small.Stats()
	if st.Capacity != 1024 || st.SegmentSize != 512 || st.TotalSegments != 2 {
		t.Fatalf("small layout: %+v", st)
	}
	small.Close()

	// Capacity rounds up to whole segments.
	rounded, err := Init(filepath.Join(base, "rounded"), Options{Capacity: 1000, SegmentSize: 400})
	if err != nil {
		t.Fatal(err)
	}
	st = rounded.Stats()
	if st.TotalSegments != 3 || st.SegmentSize != 400 || st.Capacity != 1200 {
		t.Fatalf("rounded layout: %+v", st)
	}
	rounded.Close()

	if _, err := Init(filepath.Join(base, "tiny"), Options{Capacity: 10, SegmentSize: 10}); err == nil {
		t.Fatal("tiny segment accepted")
	}
}

func TestAppendReadReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ring")
	r := openT(t, dir, 4096, 1024)
	payloads := [][]byte{
		payloadOf(10, 1),
		payloadOf(50, 2),
		payloadOf(100, 3),
		payloadOf(700, 4), // does not fit remaining slot 0 -> slot 1
	}
	sizes := []int{10, 50, 100, 700}
	for i, p := range payloads {
		rec := mustAppend(t, r, p)
		if rec.Seq != uint64(i) || rec.Bytes != len(p) || rec.Disk != int64(recordOverhead+len(p)) {
			t.Fatalf("receipt %d: %+v", i, rec)
		}
		if rec.Hash.Hex() != qhashHex(p) {
			t.Fatalf("receipt %d hash mismatch", i)
		}
	}
	st := r.Stats()
	if st.Capacity != 4096 || st.TotalSegments != 4 || st.SegmentSize != 1024 || st.Segments != 2 {
		t.Fatalf("stats layout: %+v", st)
	}
	var wantUsed, wantPayload int64
	for _, n := range sizes {
		wantUsed += int64(recordOverhead + n)
		wantPayload += int64(n)
	}
	if st.Used != wantUsed || st.PayloadUsed != wantPayload || st.Records != 4 {
		t.Fatalf("stats usage: %+v", st)
	}
	if !st.HasRecords || st.Oldest != 0 || st.Newest != 3 || st.Wrapped != 0 {
		t.Fatalf("stats seq/wrap: %+v", st)
	}
	for i, p := range payloads {
		got, err := r.Read(uint64(i))
		if err != nil || !bytes.Equal(got, p) {
			t.Fatalf("read %d: %v", i, err)
		}
		got[0] ^= 0xff // copy, must not mutate stored data
		again, _ := r.Read(uint64(i))
		if !bytes.Equal(again, p) {
			t.Fatalf("read %d mutated underlying data", i)
		}
	}
	if _, err := r.Read(4); !errors.Is(err, ErrNoSeq) {
		t.Fatalf("read missing seq: %v", err)
	}
	if err := r.Verify(); err != nil {
		t.Fatal(err)
	}
	if r.Recovered() != "" {
		t.Fatalf("unexpected recovered: %q", r.Recovered())
	}

	// Close, reopen with zero options (reuses stored layout), verify persistence.
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read(0); !errors.Is(err, ErrClosed) {
		t.Fatalf("read after close: %v", err)
	}
	if _, err := r.Append([]byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("append after close: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}

	r2, err := Open(dir, Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	st2 := r2.Stats()
	if st2 != st {
		t.Fatalf("reopen stats changed:\n got %+v\nwant %+v", st2, st)
	}
	for i, p := range payloads {
		got, err := r2.Read(uint64(i))
		if err != nil || !bytes.Equal(got, p) {
			t.Fatalf("reopen read %d: %v", i, err)
		}
	}
	rec := mustAppend(t, r2, payloadOf(33, 9))
	if rec.Seq != 4 {
		t.Fatalf("append after reopen seq = %d, want 4", rec.Seq)
	}
	var iter []uint64
	var iterBytes int
	if err := r2.ForEach(func(seq uint64, rec []byte) error {
		iter = append(iter, seq)
		iterBytes += len(rec)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(iter) != "[0 1 2 3 4]" {
		t.Fatalf("ForEach order = %v", iter)
	}
	if iterBytes != len(payloads[0])+len(payloads[1])+len(payloads[2])+len(payloads[3])+33 {
		t.Fatalf("ForEach bytes = %d", iterBytes)
	}
	if err := r2.Verify(); err != nil {
		t.Fatal(err)
	}

	// Segment and meta files must be 0600.
	for _, name := range []string{"ring.meta", "seg-00000000.ring", "seg-00000001.ring"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm = %o, want 600", name, fi.Mode().Perm())
		}
	}
}

func qhashHex(b []byte) string {
	return qhash.Fast(b).Hex()
}

func TestWrapOverwritesOldestExactBoundaries(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ring")
	// 3 slots x 256 bytes; max payload = 256-44 = 212, so each max record
	// exactly fills a segment.
	r := openT(t, dir, 768, 256)
	maxPayload := 212
	if _, err := r.Append(make([]byte, maxPayload+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize record: %v", err)
	}
	for i := 0; i < 6; i++ {
		rec := mustAppend(t, r, payloadOf(maxPayload, byte(i+1)))
		if rec.Seq != uint64(i) {
			t.Fatalf("seq = %d, want %d", rec.Seq, i)
		}
		if rec.Slot != i%3 {
			t.Fatalf("record %d slot = %d, want %d", i, rec.Slot, i%3)
		}
		if rec.Gen != uint64(i/3+1) {
			t.Fatalf("record %d gen = %d, want %d", i, rec.Gen, i/3+1)
		}
	}
	st := r.Stats()
	if st.Capacity != 768 || st.Used != 768 || st.PayloadUsed != 3*int64(maxPayload) {
		t.Fatalf("wrap stats usage: %+v", st)
	}
	if st.Records != 3 || st.Segments != 3 || st.TotalSegments != 3 || st.Wrapped != 3 {
		t.Fatalf("wrap stats: %+v", st)
	}
	if st.Oldest != 3 || st.Newest != 5 || !st.HasRecords {
		t.Fatalf("wrap seq: %+v", st)
	}
	for seq := uint64(0); seq < 3; seq++ {
		if _, err := r.Read(seq); !errors.Is(err, ErrNoSeq) {
			t.Fatalf("evicted seq %d readable: %v", seq, err)
		}
	}
	var gotSeqs []uint64
	if err := r.ForEach(func(seq uint64, rec []byte) error {
		gotSeqs = append(gotSeqs, seq)
		if !bytes.Equal(rec, payloadOf(maxPayload, byte(seq+1))) {
			return fmt.Errorf("seq %d payload mismatch", seq)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(gotSeqs) != "[3 4 5]" {
		t.Fatalf("live seqs = %v", gotSeqs)
	}
	if err := r.Verify(); err != nil {
		t.Fatal(err)
	}
	r.Close()

	// Reopen preserves wrap state and generation-derived wrap count.
	r2, err := Open(dir, Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	st2 := r2.Stats()
	if st2 != st {
		t.Fatalf("reopen wrap stats changed:\n got %+v\nwant %+v", st2, st)
	}
	if err := r2.Verify(); err != nil {
		t.Fatal(err)
	}
	rec := mustAppend(t, r2, payloadOf(maxPayload, 7))
	if rec.Seq != 6 || rec.Slot != 0 || rec.Gen != 3 {
		t.Fatalf("post-reopen wrap receipt: %+v", rec)
	}
	if _, err := r2.Read(3); !errors.Is(err, ErrNoSeq) {
		t.Fatalf("oldest segment not evicted on reopen wrap: %v", err)
	}
	st3 := r2.Stats()
	if st3.Oldest != 4 || st3.Newest != 6 || st3.Wrapped != 4 || st3.Records != 3 {
		t.Fatalf("second wrap stats: %+v", st3)
	}
	r2.Close()

	// Exact fill of remaining space: two 150-byte framed records fill a
	// 300-byte slot exactly, then a 300-byte framed record fills the next.
	dir2 := filepath.Join(t.TempDir(), "ring")
	e := openT(t, dir2, 600, 300) // 2 slots x 300; max payload 256
	for i := 0; i < 2; i++ {
		rec := mustAppend(t, e, payloadOf(106, byte(i+1))) // framed 150
		if rec.Slot != 0 || rec.Disk != 150 {
			t.Fatalf("boundary rec %d: %+v", i, rec)
		}
	}
	rec = mustAppend(t, e, payloadOf(256, 4)) // framed exactly 300
	if rec.Slot != 1 || rec.Seq != 2 || rec.Disk != 300 {
		t.Fatalf("exact full second slot: %+v", rec)
	}
	st = e.Stats()
	if st.Used != 600 || st.Capacity != 600 || st.Records != 3 || st.Segments != 2 {
		t.Fatalf("exact boundary stats: %+v", st)
	}
	rec = mustAppend(t, e, []byte{0xaa})
	if rec.Seq != 3 || rec.Slot != 0 || rec.Gen != 2 {
		t.Fatalf("wrap after exact fill: %+v", rec)
	}
	st = e.Stats()
	if st.Oldest != 2 || st.Newest != 3 || st.Records != 2 || st.Wrapped != 1 {
		t.Fatalf("evicted oldest segment whole: %+v", st)
	}
	if _, err := e.Read(1); !errors.Is(err, ErrNoSeq) {
		t.Fatalf("oldest segment record 1 survived eviction: %v", err)
	}
	if err := e.Verify(); err != nil {
		t.Fatal(err)
	}
	e.Close()

	// A single-slot ring wraps onto itself.
	dir3 := filepath.Join(t.TempDir(), "ring")
	one := openT(t, dir3, 300, 300)
	mustAppend(t, one, payloadOf(200, 1)) // framed 244
	mustAppend(t, one, payloadOf(10, 2))  // framed 54 -> 298 in slot 0
	rec = mustAppend(t, one, payloadOf(10, 3))
	if rec.Seq != 2 || rec.Slot != 0 || rec.Gen != 2 {
		t.Fatalf("single-slot wrap: %+v", rec)
	}
	st = one.Stats()
	if st.Oldest != 2 || st.Newest != 2 || st.Records != 1 || st.Wrapped != 1 || st.Used != 54 || st.PayloadUsed != 10 {
		t.Fatalf("single-slot stats: %+v", st)
	}
	if _, err := one.Read(1); !errors.Is(err, ErrNoSeq) {
		t.Fatalf("single-slot old record survived: %v", err)
	}
	if err := one.Verify(); err != nil {
		t.Fatal(err)
	}
	one.Close()
	one2, err := Open(dir3, Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	if st2 := one2.Stats(); st2 != st {
		t.Fatalf("single-slot reopen stats: %+v vs %+v", st2, st)
	}
	if rec = mustAppend(t, one2, payloadOf(200, 4)); rec.Seq != 3 || rec.Gen != 2 {
		t.Fatalf("single-slot fill: %+v", rec)
	}
	if rec = mustAppend(t, one2, payloadOf(10, 5)); rec.Seq != 4 || rec.Gen != 3 {
		t.Fatalf("single-slot next wrap: %+v", rec)
	}
	one2.Close()
}

func appendRaw(t *testing.T, path string, b []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTornTailAutoCut(t *testing.T) {
	cases := []struct {
		name  string
		tail  func(nextSeq uint64) []byte
		whyIn string
	}{
		{
			name:  "short length header",
			tail:  func(uint64) []byte { return []byte{0x00, 0x01} },
			whyIn: "short record length header",
		},
		{
			name: "short payload",
			tail: func(seq uint64) []byte {
				b := binary.BigEndian.AppendUint32(nil, 100)
				b = binary.BigEndian.AppendUint64(b, seq)
				return append(b, 1, 2, 3, 4, 5)
			},
			whyIn: "short record",
		},
		{
			name: "bad checksum final record",
			tail: func(seq uint64) []byte {
				rec := encodeRecord(seq, []byte("half written cipher"))
				rec[len(rec)-1] ^= 0xff
				return rec
			},
			whyIn: "bad checksum on final record",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "ring")
			r := openT(t, dir, 4096, 1024)
			for i := 0; i < 3; i++ {
				mustAppend(t, r, payloadOf(20, byte(i+1)))
			}
			stBefore := r.Stats()
			r.Close()
			seg := segPath(dir, 0)
			st, _ := os.Stat(seg)
			origSize := st.Size()
			tail := tc.tail(stBefore.Newest + 1)
			appendRaw(t, seg, tail)

			r2, err := Open(dir, Options{NoSync: true})
			if err != nil {
				t.Fatalf("torn tail not auto-cut: %v", err)
			}
			if st := r2.Stats(); st != stBefore {
				t.Fatalf("torn tail changed committed records:\n got %+v\nwant %+v", st, stBefore)
			}
			msg := r2.Recovered()
			if !strings.Contains(msg, "torn tail") || !strings.Contains(msg, tc.whyIn) {
				t.Fatalf("Recovered() = %q, want torn tail + %q", msg, tc.whyIn)
			}
			if fi, _ := os.Stat(seg); fi.Size() != origSize {
				t.Fatalf("segment size = %d, want %d", fi.Size(), origSize)
			}
			saved, _ := filepath.Glob(seg + ".torn-*")
			if len(saved) != 1 {
				t.Fatalf("saved torn files = %v", saved)
			}
			cut, _ := os.ReadFile(saved[0])
			if !bytes.Equal(cut, tail) {
				t.Fatalf("saved torn bytes differ from tail")
			}
			if fi, _ := os.Stat(saved[0]); fi.Mode().Perm() != 0o600 {
				t.Fatalf("torn file perm = %o", fi.Mode().Perm())
			}
			if err := r2.Verify(); err != nil {
				t.Fatalf("verify after cut: %v", err)
			}
			rec := mustAppend(t, r2, payloadOf(20, 9))
			if rec.Seq != stBefore.Newest+1 {
				t.Fatalf("append after cut seq = %d, want %d", rec.Seq, stBefore.Newest+1)
			}
			r2.Close()
		})
	}
}

func TestMidFileCorruptionRefused(t *testing.T) {
	setup := func(t *testing.T) (string, *Ring) {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "ring")
		r := openT(t, dir, 4096, 1024)
		mustAppend(t, r, payloadOf(30, 1))
		mustAppend(t, r, payloadOf(30, 2))
		mustAppend(t, r, payloadOf(30, 3))
		return dir, r
	}
	t.Run("payload flip mid-file", func(t *testing.T) {
		dir, r := setup(t)
		seg := segPath(dir, 0)
		r.Close()
		b, _ := os.ReadFile(seg)
		before := len(b)
		b[headerSize+12+3] ^= 0xff // first record payload, records follow
		os.WriteFile(seg, b, 0o600)
		if _, err := Open(dir, Options{NoSync: true}); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("want ErrCorrupt, got %v", err)
		}
		if fi, _ := os.Stat(seg); fi.Size() != int64(before) {
			t.Fatal("corrupt active segment was truncated")
		}
		if torn, _ := filepath.Glob(seg + ".torn-*"); len(torn) != 0 {
			t.Fatalf("corruption saved as torn: %v", torn)
		}
	})
	t.Run("garbage length mid-file", func(t *testing.T) {
		dir, r := setup(t)
		seg := segPath(dir, 0)
		r.Close()
		b, _ := os.ReadFile(seg)
		before := len(b)
		binary.BigEndian.PutUint32(b[headerSize:], 0xFFFFFFF0)
		os.WriteFile(seg, b, 0o600)
		if _, err := Open(dir, Options{NoSync: true}); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("want ErrCorrupt, got %v", err)
		}
		if fi, _ := os.Stat(seg); fi.Size() != int64(before) {
			t.Fatal("corrupt file truncated")
		}
	})
	t.Run("corrupt header", func(t *testing.T) {
		dir, r := setup(t)
		seg := segPath(dir, 0)
		r.Close()
		b, _ := os.ReadFile(seg)
		before := len(b)
		b[20] ^= 0xff
		os.WriteFile(seg, b, 0o600)
		if _, err := Open(dir, Options{NoSync: true}); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("want ErrCorrupt, got %v", err)
		}
		if fi, _ := os.Stat(seg); fi.Size() != int64(before) {
			t.Fatal("corrupt header file truncated")
		}
	})
	t.Run("corrupt meta", func(t *testing.T) {
		dir, r := setup(t)
		mp := filepath.Join(dir, "ring.meta")
		r.Close()
		b, _ := os.ReadFile(mp)
		b[30] ^= 0xff
		os.WriteFile(mp, b, 0o600)
		if _, err := Open(dir, Options{}); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("want ErrCorrupt, got %v", err)
		}
	})
	t.Run("torn in older segment is corruption", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ring")
		// 2 slots x 512; 200-byte payload = 244 framed, two fill slot 0 (488),
		// third record goes to slot 1; then the active segment is slot 1.
		r := openT(t, dir, 1024, 512)
		for i := 0; i < 3; i++ {
			mustAppend(t, r, payloadOf(200, byte(i+1)))
		}
		r.Close()
		seg0 := segPath(dir, 0)
		appendRaw(t, seg0, []byte{0xaa, 0xbb})
		st, _ := os.Stat(seg0)
		before := st.Size()
		if _, err := Open(dir, Options{NoSync: true}); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("torn older segment: want ErrCorrupt, got %v", err)
		}
		if fi, _ := os.Stat(seg0); fi.Size() != before {
			t.Fatal("older segment truncated")
		}
		if torn, _ := filepath.Glob(seg0 + ".torn-*"); len(torn) != 0 {
			t.Fatalf("older segment corruption saved as torn: %v", torn)
		}
	})
	t.Run("torn in active after wrap", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "ring")
		r := openT(t, dir, 1024, 512)
		for i := 0; i < 5; i++ { // wraps: slot0 gen2 holds seq4
			mustAppend(t, r, payloadOf(200, byte(i+1)))
		}
		before := r.Stats()
		r.Close()
		appendRaw(t, segPath(dir, 0), []byte{0, 1})
		r2, err := Open(dir, Options{NoSync: true})
		if err != nil {
			t.Fatal(err)
		}
		defer r2.Close()
		if st := r2.Stats(); st != before {
			t.Fatalf("wrap torn stats changed: %+v vs %+v", st, before)
		}
		if !strings.Contains(r2.Recovered(), "torn tail") {
			t.Fatalf("recovered = %q", r2.Recovered())
		}
		if err := r2.Verify(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestVerifyTamperWhileOpen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ring")
	r := openT(t, dir, 4096, 1024)
	defer r.Close()
	mustAppend(t, r, payloadOf(40, 1))
	mustAppend(t, r, payloadOf(40, 2))
	if err := r.Verify(); err != nil {
		t.Fatal(err)
	}
	seg := segPath(dir, 0)
	b, _ := os.ReadFile(seg)
	orig := append([]byte(nil), b...)
	// Flip a byte in the first record's payload (records follow it).
	b[headerSize+12] ^= 0xff
	if err := os.WriteFile(seg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(); err == nil || !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Verify tampered: %v", err)
	}
	// Read also checks integrity.
	if _, err := r.Read(0); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Read tampered: %v", err)
	}
	if err := os.WriteFile(seg, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Verify(); err != nil {
		t.Fatalf("Verify restored: %v", err)
	}
}

func TestVerifyDetectsTornAndMissingSegment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ring")
	r := openT(t, dir, 4096, 1024)
	mustAppend(t, r, payloadOf(40, 1))
	appendRaw(t, segPath(dir, 0), []byte{0xff, 0xff, 0xff})
	if err := r.Verify(); !errors.Is(err, ErrTornTail) {
		t.Fatalf("Verify torn: %v", err)
	}
	r.Close()

	// Read-only open does not cut a torn tail; Verify still reports it.
	ro, err := Open(dir, Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ro.Recovered(), "read-only") {
		t.Fatalf("read-only recovered = %q", ro.Recovered())
	}
	if st := ro.Stats(); st.Records != 1 {
		t.Fatalf("read-only stats records = %d", st.Records)
	}
	if _, err := ro.Append([]byte("x")); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("read-only append: %v", err)
	}
	if err := ro.Verify(); !errors.Is(err, ErrTornTail) {
		t.Fatalf("read-only Verify torn: %v", err)
	}
	ro.Close()

	// Deleting a live segment file is caught by Verify.
	dir2 := filepath.Join(t.TempDir(), "ring")
	r2 := openT(t, dir2, 1024, 512)
	for i := 0; i < 3; i++ { // spans slots 0 and 1
		mustAppend(t, r2, payloadOf(200, byte(i+1)))
	}
	if err := os.Remove(segPath(dir2, 1)); err != nil {
		t.Fatal(err)
	}
	if err := r2.Verify(); err == nil {
		t.Fatal("Verify passed with a live segment deleted")
	}
	r2.Close()
}

func TestBlindMirrorLedger(t *testing.T) {
	seed := make([]byte, hybrid.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	eon, err := hybrid.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	sci, err := hybrid.Generate()
	if err != nil {
		t.Fatal(err)
	}
	lDir := filepath.Join(t.TempDir(), "ledger")
	l, err := ledger.Open(lDir, sci.Public(), eon.Public())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Sync = false
	const entries = 6
	var marker = []byte("SECRET-PLAINTEXT-MARKER")
	for i := 0; i < entries; i++ {
		body := append(append([]byte{}, marker...), []byte(fmt.Sprintf("-#%d-patient-zero", i))...)
		if _, err := l.Append(ledger.Entry{Origin: "opnode-1", Actor: "jfen", Kind: "file.open", Body: body}); err != nil {
			t.Fatal(err)
		}
	}

	ringDir := filepath.Join(t.TempDir(), "ring")
	r := openT(t, ringDir, 32768, 8192)
	res, err := MirrorLedger(r, l, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.From != 0 || res.To != entries || res.Appended != entries || res.Bytes <= 0 {
		t.Fatalf("mirror result: %+v", res)
	}
	st := r.Stats()
	if st.Records != entries {
		t.Fatalf("ring records = %d, want %d", st.Records, entries)
	}
	var total int64
	for seq := uint64(0); seq < entries; seq++ {
		want, err := l.Cipher(seq)
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.Read(seq)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("ring seq %d is not ledger.Cipher(%d)", seq, seq)
		}
		if bytes.Contains(got, marker) {
			t.Fatalf("plaintext leaked into ring record %d", seq)
		}
		total += int64(len(want))
	}
	if st.PayloadUsed != total {
		t.Fatalf("payload bytes = %d, want %d", st.PayloadUsed, total)
	}
	if err := r.Verify(); err != nil {
		t.Fatal(err)
	}
	r.Close()

	// Nothing on disk in the ring directory may contain the plaintext marker.
	err = filepath.Walk(ringDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, marker) {
			return fmt.Errorf("plaintext marker found in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Partial mirror + error when fromSeq is past the ledger end.
	ringDir2 := filepath.Join(t.TempDir(), "ring2")
	r2 := openT(t, ringDir2, 32768, 8192)
	defer r2.Close()
	res, err = MirrorLedger(r2, l, 2)
	if err != nil {
		t.Fatal(err)
	}
	if res.From != 2 || res.To != entries || res.Appended != entries-2 {
		t.Fatalf("partial mirror: %+v", res)
	}
	want2, _ := l.Cipher(2)
	got2, _ := r2.Read(0)
	if !bytes.Equal(got2, want2) {
		t.Fatal("partial mirror did not start at ledger seq 2")
	}
	if _, err := MirrorLedger(r2, l, entries+1); !errors.Is(err, ErrNoSeq) {
		t.Fatalf("from beyond ledger: %v", err)
	}
	if _, err := MirrorLedger(nil, l, 0); err == nil {
		t.Fatal("nil ring accepted")
	}
}

func TestConcurrentAppendReadStatus(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ring")
	// 8 slots x 1024 -> wraps under concurrent load; max payload 980.
	r := openT(t, dir, 8*1024, 1024)
	defer r.Close()

	const writers = 4
	const perWriter = 25
	payloads := make(map[uint64][]byte)
	var pmu sync.Mutex
	var wg sync.WaitGroup
	errCh := make(chan error, writers+2)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				p := []byte(fmt.Sprintf("writer-%d-record-%03d-", w, i))
				p = append(p, payloadOf(120, byte(w*31+i))...)
				rec, err := r.Append(p)
				if err != nil {
					errCh <- err
					return
				}
				pmu.Lock()
				payloads[rec.Seq] = p
				pmu.Unlock()
			}
		}(w)
	}
	// Concurrent stats/status and read/iterate observers.
	var obs sync.WaitGroup
	stop := make(chan struct{})
	for k := 0; k < 2; k++ {
		obs.Add(1)
		go func(k int) {
			defer obs.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				st := r.Stats()
				if st.Used > st.Capacity || st.Records == 0 && st.HasRecords {
					errCh <- fmt.Errorf("inconsistent stats: %+v", st)
					return
				}
				_ = r.Verify()
				if st.HasRecords {
					_, err := r.Read(st.Newest)
					if err != nil && !errors.Is(err, ErrNoSeq) {
						errCh <- err
						return
					}
				}
				if err := r.ForEach(func(seq uint64, rec []byte) error {
					if len(rec) == 0 {
						return errors.New("empty record")
					}
					return nil
				}); err != nil {
					errCh <- err
					return
				}
			}
		}(k)
	}
	wg.Wait()
	close(stop)
	obs.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	st := r.Stats()
	if st.Records == 0 || st.Newest != writers*perWriter-1 || st.Wrapped == 0 {
		t.Fatalf("final concurrent stats: %+v", st)
	}
	count := 0
	if err := r.ForEach(func(seq uint64, rec []byte) error {
		count++
		pmu.Lock()
		want, ok := payloads[seq]
		pmu.Unlock()
		if !ok || !bytes.Equal(rec, want) {
			return fmt.Errorf("seq %d payload mismatch", seq)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if uint64(count) != st.Records || count < 1 {
		t.Fatalf("ForEach count %d != stats records %d", count, st.Records)
	}
	if err := r.Verify(); err != nil {
		t.Fatal(err)
	}
}
