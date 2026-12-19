package ledger

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/crypto/qhash"
	"qslims/internal/crypto/sss"
	"qslims/internal/flock"
	"qslims/internal/mmr"
)

type keys struct {
	sci1, sci2, eon *hybrid.PrivateKey
	eonSeed         []byte
}

func mkKeys(t *testing.T) keys {
	seed := make([]byte, hybrid.SeedSize)
	rand.Read(seed)
	eon, _ := hybrid.FromSeed(seed)
	s1, _ := hybrid.Generate()
	s2, _ := hybrid.Generate()
	return keys{s1, s2, eon, seed}
}

func open(t *testing.T, dir string, k keys) *Ledger {
	l, err := Open(dir, k.sci1.Public(), k.sci2.Public(), k.eon.Public())
	if err != nil {
		t.Fatal(err)
	}
	l.Sync = false // tests: speed over durability
	return l
}

func fill(t *testing.T, l *Ledger, n int) []Receipt {
	var rs []Receipt
	for i := 0; i < n; i++ {
		r, err := l.Append(Entry{Origin: "opnode-1", Actor: "jfen", Kind: "file.open",
			Body: []byte("run_014.csv #" + string(rune('A'+i%26)))})
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, r)
	}
	return rs
}

func TestAppendDecryptProve(t *testing.T) {
	k := mkKeys(t)
	l := open(t, t.TempDir(), k)
	defer l.Close()
	rs := fill(t, l, 20)
	if l.Leaves() != 40 || rs[19].Leaves != 40 || rs[19].Root != l.Root() {
		t.Fatal("leaf accounting: every entry must add exactly 2 leaves")
	}
	for seq := uint64(0); seq < 20; seq++ {
		for _, sk := range []*hybrid.PrivateKey{k.sci1, k.sci2, k.eon} {
			e, err := l.Decrypt(seq, sk)
			if err != nil || e.Seq != seq || e.Kind != "file.open" || e.Actor != "jfen" {
				t.Fatalf("decrypt seq %d: %v %+v", seq, err, e)
			}
		}
		po, pc, err := l.Prove(seq)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := l.Cipher(seq)
		// the PUBLIC check: anyone with the broadcast cipher can verify inclusion
		if !mmr.Verify(l.Root(), qhash.Fast(c), pc) {
			t.Fatalf("cipher leaf proof failed for seq %d", seq)
		}
		if !mmr.Verify(l.Root(), rs[seq].OpenHash, po) {
			t.Fatalf("open leaf proof failed for seq %d", seq)
		}
	}
	outsider, _ := hybrid.Generate()
	if _, err := l.Decrypt(3, outsider); !errors.Is(err, hybrid.ErrNotRecipient) {
		t.Fatalf("outsider decrypted: %v", err)
	}
}

// the disaster scenario from the spec: scientists are gone, k bearers bring
// their runes, PK_EON is regrown, the blindly-held logs become readable.
func TestEonRecoveryFromRunes(t *testing.T) {
	k := mkKeys(t)
	l := open(t, t.TempDir(), k)
	defer l.Close()
	fill(t, l, 5)
	runes, err := sss.Carve(4, k.eonSeed, 3, []string{"a", "b", "c", "d", "e"})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := sss.Recover([]sss.Rune{runes[1], runes[3], runes[4]})
	if err != nil {
		t.Fatal(err)
	}
	regrown, _ := hybrid.FromSeed(seed)
	e, err := l.Decrypt(4, regrown)
	if err != nil || e.Seq != 4 {
		t.Fatalf("regrown PK_EON could not read the log: %v", err)
	}
}

func TestReopenSameRoot(t *testing.T) {
	k := mkKeys(t)
	dir := t.TempDir()
	l := open(t, dir, k)
	fill(t, l, 33)
	root := l.Root()
	l.Close()
	l2 := open(t, dir, k)
	defer l2.Close()
	if l2.Root() != root || l2.Len() != 33 || l2.Recovered() != "" {
		t.Fatal("reopen changed the ledger")
	}
	r, _ := l2.Append(Entry{Kind: "x"})
	if r.Seq != 33 {
		t.Fatalf("appending after reopen gave seq %d", r.Seq)
	}
}

// crash mid-write: the half record is cut, saved for forensics, appends resume.
func TestTornTail(t *testing.T) {
	k := mkKeys(t)
	dir := t.TempDir()
	l := open(t, dir, k)
	fill(t, l, 10)
	root := l.Root()
	l.Close()
	path := filepath.Join(dir, fileName)
	st, _ := os.Stat(path)
	f, _ := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	f.Write([]byte{0, 0, 3, 0, 1, 2, 3}) // a record header + a few bytes, then "power loss"
	f.Close()
	l2 := open(t, dir, k)
	defer l2.Close()
	if l2.Root() != root || l2.Len() != 10 {
		t.Fatal("torn tail changed committed history")
	}
	if !strings.Contains(l2.Recovered(), "torn tail") {
		t.Fatalf("recovery not reported: %q", l2.Recovered())
	}
	if st2, _ := os.Stat(path); st2.Size() != st.Size() {
		t.Fatal("file not truncated back")
	}
	torn, _ := filepath.Glob(filepath.Join(dir, "*.torn-*"))
	if len(torn) != 1 {
		t.Fatal("torn bytes not saved for forensics")
	}
	if r, _ := l2.Append(Entry{Kind: "after.crash"}); r.Seq != 10 {
		t.Fatal("append after recovery")
	}
}

// a flipped byte in the MIDDLE must refuse to open, not "recover" by deleting.
func TestMidFileCorruption(t *testing.T) {
	k := mkKeys(t)
	dir := t.TempDir()
	l := open(t, dir, k)
	fill(t, l, 10)
	off := l.offsets[4]
	l.Close()
	path := filepath.Join(dir, fileName)
	b, _ := os.ReadFile(path)
	before := len(b)
	b[off+100] ^= 0xff
	os.WriteFile(path, b, 0o600)
	if _, err := Open(dir, k.eon.Public()); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
	if st, _ := os.Stat(path); st.Size() != int64(before) {
		t.Fatal("corrupt ledger was truncated: data destroyed")
	}
	// and a garbage length field mid-file
	b, _ = os.ReadFile(path)
	b[off+100] ^= 0xff // undo
	b[off] = 0xff      // length = huge
	os.WriteFile(path, b, 0o600)
	if _, err := Open(dir, k.eon.Public()); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("garbage length: want ErrCorrupt, got %v", err)
	}
}

// open hash binding: swapping two records' envelopes is caught
func TestEntryCodec(t *testing.T) {
	e := Entry{Seq: 7, Time: time.Unix(1700000000, 5).UTC(), Origin: "server", Actor: "R7", Kind: "rule.fire", Body: []byte{0, 1, 2}}
	b, _ := e.MarshalBinary()
	var d Entry
	if err := d.UnmarshalBinary(b); err != nil || d.Seq != 7 || !d.Time.Equal(e.Time) || string(d.Body) != "\x00\x01\x02" {
		t.Fatalf("codec: %v %+v", err, d)
	}
	if err := d.UnmarshalBinary(b[:len(b)-1]); err == nil {
		t.Fatal("truncated entry accepted")
	}
	if err := d.UnmarshalBinary(append(b, 0)); err == nil {
		t.Fatal("trailing bytes accepted")
	}
}

func BenchmarkAppend(b *testing.B) {
	seed := make([]byte, 32)
	eon, _ := hybrid.FromSeed(seed)
	sci, _ := hybrid.Generate()
	l, _ := Open(b.TempDir(), sci.Public(), eon.Public())
	l.Sync = false
	defer l.Close()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Append(Entry{Kind: "bench", Body: []byte("BR-01 DO 41.2")})
	}
}

// two processes appending to one ledger interleave and corrupt it: the second Open must fail
func TestSingleWriter(t *testing.T) {
	k := mkKeys(t)
	dir := t.TempDir()
	l := open(t, dir, k)
	if _, err := Open(dir, k.eon.Public()); !errors.Is(err, flock.ErrInUse) {
		t.Fatalf("second Open of a live ledger: %v", err)
	}
	l.Close()
	l2, err := Open(dir, k.eon.Public())
	if err != nil {
		t.Fatal("lock not released by Close:", err)
	}
	l2.Close()
}

// Salvage: keeps everything before the corruption, saves everything after, refuses nothing silently
func TestSalvage(t *testing.T) {
	k := mkKeys(t)
	dir := t.TempDir()
	l := open(t, dir, k)
	for i := 0; i < 10; i++ {
		l.Append(Entry{Kind: "x", Body: []byte(fmt.Sprint(i))})
	}
	l.Close()
	path := filepath.Join(dir, fileName)
	b, _ := os.ReadFile(path)
	// smash a length field in the middle (what two interleaved writers produce)
	l0, _ := Open(dir, k.eon.Public())
	mid := l0.offsets[4]
	l0.Close()
	binary.BigEndian.PutUint32(b[mid:], 0xFFFFFFF0)
	os.WriteFile(path, b, 0o600)
	if _, err := Open(dir, k.eon.Public()); !errors.Is(err, ErrCorrupt) {
		t.Fatal("Open accepted a corrupt ledger:", err)
	}
	s, err := Salvage(dir, k.eon.Public())
	if err != nil {
		t.Fatal(err)
	}
	if s.Len() != 4 || !strings.Contains(s.Recovered(), "SALVAGED") {
		t.Fatalf("kept %d: %s", s.Len(), s.Recovered())
	}
	saved, _ := filepath.Glob(path + ".corrupt-*")
	if len(saved) != 1 {
		t.Fatal("cut bytes not saved")
	}
	if c, _ := os.ReadFile(saved[0]); !bytes.Equal(c, b[mid:]) {
		t.Fatal("saved bytes are not exactly what was cut")
	}
	if _, err := s.Append(Entry{Kind: "after"}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if l3, err := Open(dir, k.eon.Public()); err != nil || l3.Len() != 5 {
		t.Fatal("salvaged ledger does not reopen cleanly:", err)
	} else {
		l3.Close()
	}
}
