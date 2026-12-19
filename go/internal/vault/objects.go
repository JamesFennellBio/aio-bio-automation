package vault

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"

	"qslims/internal/crypto/qhash"
)

// object file:  "QVOBJ001" ‖ objsalt[32] ‖ segment*
// segment:      XChaCha20-Poly1305(objkey, nonce = 0¹⁶ ‖ u64 index, plaintext ≤ 64 KiB,
//
//	AAD = uuid ‖ id ‖ u64 index ‖ last?1:0)
//
// plaintext stream = u16 len ‖ name ‖ content
const (
	objMagic = "QVOBJ001"
	segSize  = 64 << 10
	segCT    = segSize + chacha20poly1305.Overhead
	MaxDoc   = 64 << 20
)

type Entry struct {
	Name string
	Size int64
	Hash qhash.Sum // BLAKE3 of the plaintext (what goes in the ledger)
	Obj  qhash.Sum // BLAKE3 of the ciphertext object on disk
	Mod  time.Time
}

func (v *Vault) id(name string) string {
	h := blake3.New(32, v.kName)
	h.Write([]byte(name))
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func (v *Vault) objPath(id string) string { return filepath.Join(v.dir, objectDir, id+".qe") }

func (v *Vault) seal(id string, name string, data []byte) ([]byte, error) {
	var salt [32]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	key := qhash.KDF("qslims v1 vault object", keyLen, v.mk, salt[:])
	defer clear(key)
	a, _ := chacha20poly1305.NewX(key)
	pt := binary.BigEndian.AppendUint16(nil, uint16(len(name)))
	pt = append(append(pt, name...), data...)
	defer clear(pt)
	out := append([]byte(objMagic), salt[:]...)
	for i := 0; ; i++ {
		end := min(len(pt), (i+1)*segSize)
		last := end == len(pt)
		out = a.Seal(out, nonce(i), pt[i*segSize:end], v.segAAD(id, i, last))
		if last {
			return out, nil
		}
	}
}

func nonce(i int) []byte {
	n := make([]byte, chacha20poly1305.NonceSizeX)
	binary.BigEndian.PutUint64(n[16:], uint64(i))
	return n
}

func (v *Vault) segAAD(id string, i int, last bool) []byte {
	b := append(v.uuid[:0:0], v.uuid[:]...)
	b = append(b, id...)
	b = binary.BigEndian.AppendUint64(b, uint64(i))
	if last {
		return append(b, 1)
	}
	return append(b, 0)
}

func (v *Vault) open(id string, ct []byte) (name string, data []byte, err error) {
	if len(ct) < len(objMagic)+32+chacha20poly1305.Overhead || string(ct[:len(objMagic)]) != objMagic {
		return "", nil, ErrTampered
	}
	key := qhash.KDF("qslims v1 vault object", keyLen, v.mk, ct[len(objMagic):len(objMagic)+32])
	defer clear(key)
	a, _ := chacha20poly1305.NewX(key)
	body := ct[len(objMagic)+32:]
	var pt []byte
	for i := 0; ; i++ {
		n := min(len(body), segCT)
		last := n == len(body)
		seg, err := a.Open(nil, nonce(i), body[:n], v.segAAD(id, i, last))
		if err != nil {
			return "", nil, ErrTampered
		}
		pt = append(pt, seg...)
		body = body[n:]
		if last {
			break
		}
	}
	if len(pt) < 2 || int(binary.BigEndian.Uint16(pt)) > len(pt)-2 {
		return "", nil, ErrTampered
	}
	nl := int(binary.BigEndian.Uint16(pt))
	name = string(pt[2 : 2+nl])
	// an object copied over another name's file decrypts fine but lands here
	if v.id(name) != id {
		return "", nil, ErrTampered
	}
	return name, pt[2+nl:], nil
}

func (v *Vault) unlocked() error {
	if v.mk == nil {
		return ErrLocked
	}
	return nil
}

// Put writes (creates or replaces) a document. atomic: temp file + rename.
func (v *Vault) Put(name string, data []byte) (Entry, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.unlocked(); err != nil {
		return Entry{}, err
	}
	if len(data) > MaxDoc || len(name) == 0 || len(name) > 255 {
		return Entry{}, fmt.Errorf("vault: name or size out of range")
	}
	id := v.id(name)
	ct, err := v.seal(id, name, data)
	if err != nil {
		return Entry{}, err
	}
	if err := writeAtomic(v.objPath(id), ct, 0o600); err != nil {
		return Entry{}, err
	}
	return Entry{Name: name, Size: int64(len(data)), Hash: qhash.Fast(data), Obj: qhash.Fast(ct), Mod: time.Now()}, nil
}

func (v *Vault) Has(name string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.mk == nil {
		return false
	}
	_, err := os.Stat(v.objPath(v.id(name)))
	return err == nil
}

func (v *Vault) Get(name string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.unlocked(); err != nil {
		return nil, err
	}
	id := v.id(name)
	ct, err := os.ReadFile(v.objPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_, data, err := v.open(id, ct)
	return data, err
}

func (v *Vault) Delete(name string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.unlocked(); err != nil {
		return err
	}
	err := os.Remove(v.objPath(v.id(name)))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}

// Rename re-encrypts under the new name (the id and AAD are bound to the name).
func (v *Vault) Rename(from, to string) error {
	data, err := v.Get(from)
	if err != nil {
		return err
	}
	defer clear(data)
	if v.Has(to) {
		return ErrExists
	}
	if _, err := v.Put(to, data); err != nil {
		return err
	}
	return v.Delete(from)
}

// Bad: an object on disk that failed to decrypt. never silently skipped.
type Bad struct {
	File string
	Obj  qhash.Sum
	Err  error
}

// List decrypts every object (names are inside the ciphertext).
func (v *Vault) List() ([]Entry, []Bad, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := v.unlocked(); err != nil {
		return nil, nil, err
	}
	ents, err := os.ReadDir(filepath.Join(v.dir, objectDir))
	if err != nil {
		return nil, nil, err
	}
	var out []Entry
	var bad []Bad
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".qe") || !e.Type().IsRegular() {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".qe")
		ct, err := os.ReadFile(filepath.Join(v.dir, objectDir, e.Name()))
		if err != nil {
			bad = append(bad, Bad{File: e.Name(), Err: err})
			continue
		}
		name, data, err := v.open(id, ct)
		if err != nil {
			bad = append(bad, Bad{File: e.Name(), Obj: qhash.Fast(ct), Err: err})
			continue
		}
		fi, _ := e.Info()
		out = append(out, Entry{Name: name, Size: int64(len(data)), Hash: qhash.Fast(data), Obj: qhash.Fast(ct), Mod: fi.ModTime()})
		clear(data)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, bad, nil
}
