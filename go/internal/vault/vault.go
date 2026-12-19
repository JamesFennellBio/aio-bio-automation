// Package vault: LUKS-style encryption at rest for a scientist's documents.
//
// like LUKS: one random 256-bit master key (MK) encrypts everything; up to 32
// keyslots each hold MK wrapped under a key derived from one secret (password,
// keyfile, FIDO2 hmac-secret, haystack drive, recovery code). any one slot
// opens the vault; slots can be added and removed without re-encrypting data.
// unlike LUKS it's a directory of objects, not a block device: no root, no
// dm-crypt, works on any filesystem and any OS.
//
//	DIR/vault.qv        header: uuid, 32 slots, keyed-BLAKE3 MAC under MK
//	DIR/vault.qv.bak    identical copy (a torn header write can't lock you out)
//	DIR/objects/<id>.qe one encrypted document each
//
// crypto (all symmetric, so quantum-safe at 256 bits: Grover → 128):
//
//	KEK(password) = Argon2id(pw, salt32, 1 GiB, t=4)   (lite build: scrypt N=2¹⁷)
//	KEK(other)    = BLAKE3-KDF("qslims v1 vault slot <kind>", secret, salt32)
//	slot          = XChaCha20-Poly1305(KEK, nonce24, MK, AAD = uuid ‖ slot# ‖ kind ‖ label ‖ kdf ‖ salt)
//	header MAC    = keyed-BLAKE3(KDF("qslims v1 vault header", MK), header)
//	object id     = keyed-BLAKE3(KDF("qslims v1 vault names", MK), name)[:16]   (names hidden)
//	object key    = KDF("qslims v1 vault object", MK, random 32B per write)     (never reused)
//	object        = STREAM of 64 KiB XChaCha20-Poly1305 segments, counter nonces,
//	                AAD = uuid ‖ id ‖ segment# ‖ last-flag  (no truncation, reordering or swaps)
package vault

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"

	"qslims/internal/crypto/pw"
	"qslims/internal/crypto/qhash"
	"qslims/internal/flock"
)

const (
	Slots     = 32
	labelLen  = 32
	saltLen   = 32
	keyLen    = 32
	nonceLen  = chacha20poly1305.NonceSizeX
	wrapLen   = keyLen + chacha20poly1305.Overhead
	kdfLen    = 1 + 4 + 4 + 1 + 1 + 4 + 4 // alg memKiB time threads logN r p
	slotLen   = 1 + labelLen + kdfLen + saltLen + nonceLen + wrapLen
	magic     = "QVAULT01"
	hdrBody   = len(magic) + 16 + 8 + Slots*slotLen
	hdrLen    = hdrBody + 32
	headerF   = "vault.qv"
	backupF   = "vault.qv.bak"
	objectDir = "objects"
)

type Kind uint8

const (
	Empty Kind = iota
	Password
	Keyfile
	FIDO2
	Haystack
	Recovery
)

var kindNames = []string{"empty", "password", "keyfile", "fido2", "haystack", "recovery"}

func (k Kind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return fmt.Sprintf("kind%d", k)
}

var (
	ErrLocked    = errors.New("vault: no slot accepted that secret")
	ErrHeader    = errors.New("vault: header is corrupt or has been tampered with")
	ErrNoSlot    = errors.New("vault: all 32 keyslots are in use")
	ErrLastSlot  = errors.New("vault: refusing to remove the last keyslot (the vault would be unopenable forever)")
	ErrWeak      = errors.New("vault: password KDF parameters below the floor")
	ErrSecret    = errors.New("vault: secret too short")
	ErrExists    = errors.New("vault: already exists")
	ErrNotFound  = errors.New("vault: no such document")
	ErrTampered  = errors.New("vault: document failed authentication (tampered, swapped or corrupt)")
	ErrNotVault  = errors.New("vault: no vault here")
	errSlotRange = errors.New("vault: slot number out of range")
)

// password slots may not be weaker than this. (tests lower it.)
var floor = struct {
	argonMiB uint32
	argonT   uint32
	scryptN  uint8
}{64, 3, 15}

type slot struct {
	kind  Kind
	label string
	kdf   pw.Params // only for Password
	salt  [saltLen]byte
	nonce [nonceLen]byte
	wrap  [wrapLen]byte
}

type SlotInfo struct {
	N     int
	Kind  Kind
	Label string
	KDF   string // human description
}

// Vault: an unlocked vault. Lock() wipes the master key.
type Vault struct {
	mu    sync.Mutex
	dir   string
	uuid  [16]byte
	made  time.Time
	slots [Slots]slot
	mk    []byte
	kName []byte   // name-hiding key
	kHdr  []byte   // header MAC key
	lockF *os.File // held while unlocked: one writer per vault
}

// takeLock: the header is replaced by rename on every save, so the lock lives
// on a separate file that never moves.
func (v *Vault) takeLock() error {
	f, err := os.OpenFile(filepath.Join(v.dir, ".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := flock.Try(f); err != nil {
		f.Close()
		return fmt.Errorf("vault: %w", err)
	}
	v.lockF = f
	return nil
}

// ── header encoding ─────────────────────────────────────────────────────────

func (s *slot) aad(uuid [16]byte, n int) []byte {
	b := append([]byte(magic), uuid[:]...)
	b = append(b, byte(n), byte(s.kind))
	var lbl [labelLen]byte
	copy(lbl[:], s.label)
	b = append(b, lbl[:]...)
	b = append(b, encKDF(s.kdf)...)
	return append(b, s.salt[:]...)
}

var algCode = map[pw.Alg]byte{pw.Argon2id: 1, pw.Scrypt: 2}

func encKDF(p pw.Params) []byte {
	b := []byte{algCode[p.Alg]}
	b = binary.BigEndian.AppendUint32(b, p.MemKiB)
	b = binary.BigEndian.AppendUint32(b, p.Time)
	b = append(b, p.Threads, p.LogN)
	b = binary.BigEndian.AppendUint32(b, uint32(p.R))
	return binary.BigEndian.AppendUint32(b, uint32(p.P))
}

func decKDF(b []byte) pw.Params {
	p := pw.Params{MemKiB: binary.BigEndian.Uint32(b[1:]), Time: binary.BigEndian.Uint32(b[5:]),
		Threads: b[9], LogN: b[10], R: int(binary.BigEndian.Uint32(b[11:])), P: int(binary.BigEndian.Uint32(b[15:])),
		SaltLen: saltLen, KeyLen: keyLen}
	switch b[0] {
	case 1:
		p.Alg = pw.Argon2id
	case 2:
		p.Alg = pw.Scrypt
	}
	return p
}

func (v *Vault) encode() []byte {
	b := append([]byte(magic), v.uuid[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(v.made.Unix()))
	for i := range v.slots {
		s := &v.slots[i]
		b = append(b, byte(s.kind))
		var lbl [labelLen]byte
		copy(lbl[:], s.label)
		b = append(b, lbl[:]...)
		b = append(b, encKDF(s.kdf)...)
		b = append(b, s.salt[:]...)
		b = append(b, s.nonce[:]...)
		b = append(b, s.wrap[:]...)
	}
	if v.kHdr != nil {
		mac := blake3.New(32, v.kHdr)
		mac.Write(b)
		b = mac.Sum(b)
	} else {
		b = append(b, make([]byte, 32)...)
	}
	return b
}

func decode(b []byte) (*Vault, error) {
	if len(b) != hdrLen || string(b[:len(magic)]) != magic {
		return nil, ErrHeader
	}
	v := &Vault{}
	p := len(magic)
	copy(v.uuid[:], b[p:])
	p += 16
	v.made = time.Unix(int64(binary.BigEndian.Uint64(b[p:])), 0)
	p += 8
	for i := range v.slots {
		s := &v.slots[i]
		s.kind = Kind(b[p])
		p++
		s.label = string(bytes.TrimRight(b[p:p+labelLen], "\x00"))
		p += labelLen
		s.kdf = decKDF(b[p : p+kdfLen])
		p += kdfLen
		copy(s.salt[:], b[p:])
		p += saltLen
		copy(s.nonce[:], b[p:])
		p += nonceLen
		copy(s.wrap[:], b[p:])
		p += wrapLen
	}
	return v, nil
}

func (v *Vault) verifyMAC(b []byte) bool {
	mac := blake3.New(32, v.kHdr)
	mac.Write(b[:hdrBody])
	return subtle.ConstantTimeCompare(mac.Sum(nil), b[hdrBody:]) == 1
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// save: backup first, then primary. at every instant at least one of them is a
// complete, valid header.
func (v *Vault) save() error {
	b := v.encode()
	if err := writeAtomic(filepath.Join(v.dir, backupF), b, 0o600); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(v.dir, headerF), b, 0o600)
}

// ── keys ────────────────────────────────────────────────────────────────────

func (v *Vault) setMK(mk []byte) {
	v.mk = mk
	v.kName = qhash.KDF("qslims v1 vault names", keyLen, mk)
	v.kHdr = qhash.KDF("qslims v1 vault header", keyLen, mk)
}

func checkFloor(p pw.Params) error {
	switch p.Alg {
	case pw.Argon2id:
		if p.MemKiB < floor.argonMiB<<10 || p.Time < floor.argonT {
			return ErrWeak
		}
	case pw.Scrypt:
		if p.LogN < floor.scryptN {
			return ErrWeak
		}
	default:
		return ErrWeak
	}
	return nil
}

func kek(kind Kind, secret []byte, p pw.Params, salt []byte) ([]byte, error) {
	if kind == Password {
		p.SaltLen, p.KeyLen = saltLen, keyLen
		return pw.Derive(secret, salt, p)
	}
	if len(secret) < 32 {
		return nil, ErrSecret
	}
	return qhash.KDF("qslims v1 vault slot "+kind.String(), keyLen, secret, salt), nil
}

func (v *Vault) fill(n int, kind Kind, label string, secret []byte, p pw.Params) error {
	if kind == Password {
		if len(secret) < 8 {
			return ErrSecret
		}
		if err := checkFloor(p); err != nil {
			return err
		}
	} else {
		p = pw.Params{}
	}
	if !utf8.ValidString(label) || len(label) > labelLen {
		return fmt.Errorf("vault: label must be UTF-8, at most %d bytes", labelLen)
	}
	s := slot{kind: kind, label: label, kdf: p}
	rand.Read(s.salt[:])
	rand.Read(s.nonce[:])
	k, err := kek(kind, secret, p, s.salt[:])
	if err != nil {
		return err
	}
	defer clear(k)
	a, _ := chacha20poly1305.NewX(k)
	copy(s.wrap[:], a.Seal(nil, s.nonce[:], v.mk, s.aad(v.uuid, n)))
	v.slots[n] = s
	return nil
}

// ── lifecycle ───────────────────────────────────────────────────────────────

// Create makes a new vault in dir with one slot. p is ignored for non-password kinds.
func Create(dir string, kind Kind, label string, secret []byte, p pw.Params) (*Vault, error) {
	if _, err := os.Stat(filepath.Join(dir, headerF)); err == nil {
		return nil, ErrExists
	}
	if err := os.MkdirAll(filepath.Join(dir, objectDir), 0o700); err != nil {
		return nil, err
	}
	v := &Vault{dir: dir, made: time.Now().UTC()}
	if err := v.takeLock(); err != nil {
		return nil, err
	}
	rand.Read(v.uuid[:])
	mk := make([]byte, keyLen)
	if _, err := rand.Read(mk); err != nil {
		return nil, err
	}
	v.setMK(mk)
	if err := v.fill(0, kind, label, secret, p); err != nil {
		return nil, err
	}
	return v, v.save()
}

func Exists(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, headerF))
	return err == nil
}

// Locked: the header, readable without any secret (slot kinds and labels are not secret).
type Locked struct {
	dir string
	v   *Vault
	raw []byte
	// Repaired: the primary header was bad and the backup was used
	Repaired bool
}

func Open(dir string) (*Locked, error) {
	read := func(f string) (*Vault, []byte, error) {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			return nil, nil, err
		}
		v, err := decode(b)
		return v, b, err
	}
	v, raw, err := read(headerF)
	repaired := false
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !Exists(dir) {
			if _, e2 := os.Stat(filepath.Join(dir, backupF)); e2 != nil {
				return nil, ErrNotVault
			}
		}
		if v, raw, err = read(backupF); err != nil {
			return nil, ErrHeader
		}
		repaired = true
	}
	v.dir = dir
	return &Locked{dir: dir, v: v, raw: raw, Repaired: repaired}, nil
}

func (l *Locked) Slots() []SlotInfo { return l.v.slotInfo() }

// Unlock tries every slot of the given kind. a password slot costs a full
// Argon2id run, so with several password slots this takes several seconds.
func (l *Locked) Unlock(kind Kind, secret []byte) (*Vault, int, error) {
	fail := ErrLocked
	for n := range l.v.slots {
		if l.v.slots[n].kind == kind {
			v, err := l.UnlockSlot(n, secret)
			if err == nil {
				return v, n, nil
			}
			if errors.Is(err, ErrHeader) {
				fail = ErrHeader // the secret was right; the header was not
			}
			if errors.Is(err, flock.ErrInUse) {
				return nil, -1, err
			}
		}
	}
	return nil, -1, fail
}

func (l *Locked) UnlockSlot(n int, secret []byte) (*Vault, error) {
	if n < 0 || n >= Slots {
		return nil, errSlotRange
	}
	v := l.v
	s := &v.slots[n]
	if s.kind == Empty {
		return nil, ErrLocked
	}
	if s.kind == Password {
		// a header nobody has MAC-checked yet could carry absurd costs (DoS):
		// pw.Derive enforces its ceiling; we also refuse below the floor.
		if err := checkFloor(s.kdf); err != nil {
			return nil, ErrHeader
		}
	}
	k, err := kek(s.kind, secret, s.kdf, s.salt[:])
	if err != nil {
		return nil, ErrLocked
	}
	defer clear(k)
	a, _ := chacha20poly1305.NewX(k)
	mk, err := a.Open(nil, s.nonce[:], s.wrap[:], s.aad(v.uuid, n))
	if err != nil {
		return nil, ErrLocked
	}
	nv := &Vault{dir: v.dir, uuid: v.uuid, made: v.made, slots: v.slots}
	nv.setMK(mk)
	if !nv.verifyMAC(l.raw) {
		nv.Lock()
		return nil, ErrHeader
	}
	if err := nv.takeLock(); err != nil {
		nv.Lock()
		return nil, err
	}
	if l.Repaired { // the backup was good: restore the primary
		if err := nv.save(); err != nil {
			nv.Lock()
			return nil, err
		}
	}
	return nv, nil
}

func (v *Vault) Lock() {
	v.mu.Lock()
	defer v.mu.Unlock()
	clear(v.mk)
	clear(v.kName)
	clear(v.kHdr)
	v.mk, v.kName, v.kHdr = nil, nil, nil
	if v.lockF != nil {
		v.lockF.Close()
		v.lockF = nil
	}
}

func (v *Vault) Dir() string  { return v.dir }
func (v *Vault) UUID() string { return hex.EncodeToString(v.uuid[:]) }

func (v *Vault) slotInfo() []SlotInfo {
	var out []SlotInfo
	for n, s := range v.slots {
		if s.kind == Empty {
			continue
		}
		d := "BLAKE3-KDF"
		switch s.kdf.Alg {
		case pw.Argon2id:
			d = fmt.Sprintf("Argon2id %d MiB t=%d p=%d", s.kdf.MemKiB>>10, s.kdf.Time, s.kdf.Threads)
		case pw.Scrypt:
			d = fmt.Sprintf("scrypt N=2^%d r=%d", s.kdf.LogN, s.kdf.R)
		}
		out = append(out, SlotInfo{N: n, Kind: s.kind, Label: s.label, KDF: d})
	}
	return out
}

func (v *Vault) Slots() []SlotInfo {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.slotInfo()
}

// HeaderHash: BLAKE3 of the current header, for the ledger.
func (v *Vault) HeaderHash() qhash.Sum {
	v.mu.Lock()
	defer v.mu.Unlock()
	return qhash.Fast(v.encode())
}

// AddSlot puts MK into the first free slot under a new secret. returns the slot number.
// (for passwords this runs the full KDF: call it off the UI thread.)
func (v *Vault) AddSlot(kind Kind, label string, secret []byte, p pw.Params) (int, error) {
	if kind == Empty || int(kind) >= len(kindNames) {
		return -1, fmt.Errorf("vault: bad slot kind %d", kind)
	}
	v.mu.Lock()
	if v.mk == nil {
		v.mu.Unlock()
		return -1, ErrLocked
	}
	n := -1
	for i, s := range v.slots {
		if s.kind == Empty {
			n = i
			break
		}
	}
	if n < 0 {
		v.mu.Unlock()
		return -1, ErrNoSlot
	}
	v.slots[n].kind = kind // reserve it while the KDF runs
	mk := append([]byte(nil), v.mk...)
	uuid := v.uuid
	v.mu.Unlock()
	defer clear(mk)

	tmp := &Vault{uuid: uuid, mk: mk}
	if err := tmp.fill(n, kind, label, secret, p); err != nil {
		v.mu.Lock()
		v.slots[n] = slot{}
		v.mu.Unlock()
		return -1, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.slots[n] = tmp.slots[n]
	return n, v.save()
}

func (v *Vault) RemoveSlot(n int) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if n < 0 || n >= Slots {
		return errSlotRange
	}
	if v.mk == nil {
		return ErrLocked
	}
	live := 0
	for _, s := range v.slots {
		if s.kind != Empty {
			live++
		}
	}
	if v.slots[n].kind == Empty {
		return fmt.Errorf("vault: slot %d is already empty", n)
	}
	if live <= 1 {
		return ErrLastSlot
	}
	// overwrite, don't just mark: the old wrapped key must not survive in the file
	v.slots[n] = slot{}
	return v.save()
}

// NewKeyfile: 64 random bytes, written 0600. refuses to overwrite.
func NewKeyfile(path string) ([]byte, error) {
	k := make([]byte, 64)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write(k); err != nil {
		return nil, err
	}
	return k, f.Sync()
}
