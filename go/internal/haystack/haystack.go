// Package haystack implements Q-SLIMS Haystack recovery drives.
//
// A Haystack drive is a recovery medium, not a passkey. It looks like an
// ordinary directory (on a USB drive) with this layout:
//
//	DIR/
//	  haystack.json     manifest: format, version, Config, drive salt,
//	                    pin_protected / oracle_included flags.
//	                    It NEVER contains the needle filename or its content.
//	  keyslot.qhsl      "QHKS0001" ‖ nonce[24] ‖ XChaCha20-Poly1305(kek, secret)
//	  oracle.sha256     optional SHA-256 fingerprint of all needle files
//	                    (hex + newline); absent when the user chose no oracle.
//	  needles/00/...    the haystack: Config.Needles files of 32 random bytes,
//	  ...               spread uniformly over 256 opaque buckets, with opaque
//	  needles/ff/...    hex filenames. Nothing on the drive says which file
//	                    is the user's needle.
//
// Recovery takes ONE needle filename (plus the optional 3-digit PIN):
//
//	k₀ = ∅ (empty bytes)
//	kᵢ = Argon2id[mem, t, p]( needle ‖ u32be(i) ‖ PIN ‖ kᵢ₋₁ )   i = 1…Rounds
//	                     salt = SHA-256("qslims v1 haystack argon2id salt\x00" ‖ driveSalt)
//	                     keyLen = 32
//
// The chain output k_Rounds is domain-separated with
// qhash.KDF32("qslims v1 haystack keyslot key", k_Rounds) and used as the
// XChaCha20-Poly1305 key that opens keyslot.qhsl (AAD binds the manifest:
// version, Config, salt, pin_protected and oracle_included). A wrong needle
// or wrong PIN therefore fails authentication with no secret and no oracle
// on which to grind guesses: every attempt costs the full Argon2id chain.
//
// Production defaults (DefaultConfig) are the spec values: 1,000,000
// needles, 1000 rounds, Argon2id 1 GiB (1<<20 KiB), t=16, p=4, keyLen 32.
// Config is fully configurable so tests/benchmarks can use tiny parameters.
package haystack

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"qslims/internal/crypto/qhash"
)

const (
	// ManifestFile sits at the top of the drive and describes the drive.
	ManifestFile = "haystack.json"
	// KeyslotFile holds the sealed recovery secret.
	KeyslotFile = "keyslot.qhsl"
	// OracleFile holds the optional SHA-256 fingerprint of the needles.
	OracleFile = "oracle.sha256"
	// NeedlesDir holds the 256 bucket directories 00..ff of needle files.
	NeedlesDir = "needles"

	FormatName = "qslims-haystack-drive"
	Version    = 1

	// NeedleSize is the size of every random needle file in bytes.
	NeedleSize = 32
	// Buckets is the number of subdirectories under needles/ (00..ff).
	Buckets = 256
	// SaltSize is the drive salt length stored in the manifest.
	SaltSize = 32
	// Overhead is the XChaCha20-Poly1305 tag size.
	Overhead = 16

	keyslotMagic = "QHKS0001"
)

// Production / safety bounds. DefaultConfig matches the spec; the bounds
// only stop absurd manifests (e.g. a tampered drive asking for 64 GiB).
const (
	DefaultNeedles      = 1_000_000
	DefaultRounds       = 1000
	DefaultArgonMemKiB  = 1 << 20 // 1 GiB
	DefaultArgonTime    = 16
	DefaultArgonThreads = 4
	DefaultKeyLen       = 32

	MaxNeedles       = 16_000_000
	MaxRounds        = 100_000
	MaxArgonMemKiB   = 4 << 20 // ceiling when reading a manifest / Config
	MaxArgonTime     = 64
	MaxArgonThreads  = 16
	MaxSecretLen     = 4096
	MinSecretLen     = 1
	keyslotAADDomain = "qslims v1 haystack keyslot"
	chainSaltDomain  = "qslims v1 haystack argon2id salt\x00"
	keyslotKeyDomain = "qslims v1 haystack keyslot key"
)

// StandardNeedleCounts are the needle-count choices offered by the wizard.
// DefaultConfig.Needles (1,000,000) is the spec default.
var StandardNeedleCounts = []int{100_000, 500_000, 1_000_000, 2_000_000, 4_000_000}

// Errors. All API failures wrap one of these for errors.Is.
var (
	ErrConfig         = errors.New("haystack: invalid config")
	ErrPIN            = errors.New("haystack: PIN must be empty or exactly 3 digits")
	ErrSecret         = errors.New("haystack: secret length out of range")
	ErrNeedleName     = errors.New("haystack: invalid needle name")
	ErrNotEmpty       = errors.New("haystack: target directory is not empty")
	ErrNotDir         = errors.New("haystack: target is not a directory")
	ErrNotDrive       = errors.New("haystack: not a haystack drive")
	ErrTampered       = errors.New("haystack: tampered or malformed drive file")
	ErrAuth           = errors.New("haystack: wrong needle or PIN")
	ErrNoOracle       = errors.New("haystack: drive has no stored oracle")
	ErrOracleMismatch = errors.New("haystack: oracle mismatch (bit rot or tampering)")
	ErrEmptyDir       = errors.New("haystack: empty drive directory")
)

// Config fully describes a haystack drive's cost parameters.
// The zero value is NOT valid: use DefaultConfig() or set every field
// (tests use tiny values, e.g. 64–1024 needles, 2–16 rounds, small Argon).
type Config struct {
	Needles      int    `json:"needles"`
	Rounds       int    `json:"rounds"`
	ArgonMemKiB  uint32 `json:"argon_mem_kib"`
	ArgonTime    uint32 `json:"argon_time"`
	ArgonThreads uint8  `json:"argon_threads"`
	KeyLen       int    `json:"key_len"`
}

// DefaultConfig returns the production defaults from the Q-SLIMS spec:
// 1,000,000 × 32 B needles, 1000 Argon2id rounds at 1 GiB / t=16 / p=4.
func DefaultConfig() Config {
	return Config{
		Needles:      DefaultNeedles,
		Rounds:       DefaultRounds,
		ArgonMemKiB:  DefaultArgonMemKiB,
		ArgonTime:    DefaultArgonTime,
		ArgonThreads: DefaultArgonThreads,
		KeyLen:       DefaultKeyLen,
	}
}

// Validate checks the cost parameters against physical and safety bounds.
// Bounds are deliberately generous for benchmark/test configs; production
// callers should start from DefaultConfig().
func (c Config) Validate() error {
	if c.Needles < 1 || c.Needles > MaxNeedles {
		return fmt.Errorf("%w: needles %d out of range 1..%d", ErrConfig, c.Needles, MaxNeedles)
	}
	if c.Rounds < 1 || c.Rounds > MaxRounds {
		return fmt.Errorf("%w: rounds %d out of range 1..%d", ErrConfig, c.Rounds, MaxRounds)
	}
	if c.ArgonThreads < 1 || c.ArgonThreads > MaxArgonThreads {
		return fmt.Errorf("%w: argon threads %d out of range 1..%d", ErrConfig, c.ArgonThreads, MaxArgonThreads)
	}
	if c.ArgonTime < 1 || c.ArgonTime > MaxArgonTime {
		return fmt.Errorf("%w: argon time %d out of range 1..%d", ErrConfig, c.ArgonTime, MaxArgonTime)
	}
	if c.ArgonMemKiB < uint32(c.ArgonThreads)*8 {
		return fmt.Errorf("%w: argon mem %d KiB too small for %d threads (need >= 8 KiB/thread)", ErrConfig, c.ArgonMemKiB, c.ArgonThreads)
	}
	if c.ArgonMemKiB > MaxArgonMemKiB {
		return fmt.Errorf("%w: argon mem %d KiB exceeds ceiling %d KiB", ErrConfig, c.ArgonMemKiB, MaxArgonMemKiB)
	}
	if c.KeyLen != DefaultKeyLen {
		return fmt.Errorf("%w: keylen %d must be %d", ErrConfig, c.KeyLen, DefaultKeyLen)
	}
	return nil
}

// ValidatePIN checks the optional recovery PIN: either empty (no PIN) or
// exactly three ASCII digits.
func ValidatePIN(pin string) error {
	if pin == "" {
		return nil
	}
	if len(pin) != 3 {
		return fmt.Errorf("%w: got %d characters", ErrPIN, len(pin))
	}
	for i := 0; i < len(pin); i++ {
		if pin[i] < '0' || pin[i] > '9' {
			return fmt.Errorf("%w: non-digit", ErrPIN)
		}
	}
	return nil
}

// ValidateNeedleName rejects path traversal and filesystem-hostile names.
// Normal generated needles are 32 lowercase hex characters; human names
// (e.g. "tundra-pelican") are allowed if chosen at creation.
func ValidateNeedleName(name string) error {
	if name == "" || len(name) > 255 {
		return fmt.Errorf("%w: empty or too long", ErrNeedleName)
	}
	if name == "." || name == ".." || filepath.IsAbs(name) || filepath.Base(name) != name {
		return fmt.Errorf("%w: %q is not a bare filename", ErrNeedleName, name)
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("%w: %q contains path separator or NUL", ErrNeedleName, name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: %q contains control character", ErrNeedleName, name)
		}
	}
	return nil
}

// Progress phases delivered to ProgressFunc callbacks.
const (
	PhaseNeedles = "needles"
	PhaseRound   = "round"
	PhaseKeyslot = "keyslot"
	PhaseOracle  = "oracle"
	PhaseDone    = "done"
)

// Progress is one creation or recovery progress event. Callbacks are
// invoked synchronously from the goroutine doing the work (never hold a
// lock the UI needs while calling).
type Progress struct {
	Phase  string
	Done   int
	Total  int
	Round  int
	Rounds int
}

// ProgressFunc receives progress events. It may be nil. The worker checks
// ctx between rounds/needles; a slow callback delays the work.
type ProgressFunc func(Progress)

func notify(fn ProgressFunc, p Progress) {
	if fn != nil {
		fn(p)
	}
}

// CreateOpts configures Create/CreateContext.
type CreateOpts struct {
	Config Config
	// PIN is empty for no PIN, or exactly 3 ASCII digits.
	PIN string
	// Oracle includes oracle.sha256 (SHA-256 of all needles) on the drive.
	Oracle bool
	// NeedleName overrides the generated opaque hex needle filename.
	// Leave empty for the default random 32-hex-char name. If set, the
	// caller is responsible for having the user remember it.
	NeedleName string
}

// Created describes a freshly forged drive. Needle is the ONE thing the
// user must remember (together with PIN if PINProtected).
type Created struct {
	Dir          string
	Needle       string
	Config       Config
	OracleHex    string
	PINProtected bool
}

// Drive is the metadata of an existing haystack drive opened by OpenDrive.
type Drive struct {
	Dir          string
	Version      int
	Config       Config
	PINProtected bool
	HasOracle    bool
	OracleHex    string // stored fingerprint when HasOracle; "" otherwise

	salt []byte
}

// manifest is the on-drive JSON header. It deliberately carries no needle
// identity and no secret.
type manifest struct {
	Format         string `json:"format"`
	Version        int    `json:"version"`
	Config         Config `json:"config"`
	Salt           string `json:"salt"`
	PINProtected   bool   `json:"pin_protected"`
	OracleIncluded bool   `json:"oracle_included"`
}

// keyslotAAD binds the sealed keyslot to the exact manifest parameters.
func keyslotAAD(cfg Config, salt []byte, pinProtected, oracleIncluded bool) []byte {
	b := make([]byte, 0, len(keyslotAADDomain)+1+4*6+1+len(salt)+2)
	b = append(b, keyslotAADDomain...)
	b = append(b, 0)
	b = binary.BigEndian.AppendUint32(b, uint32(Version))
	b = binary.BigEndian.AppendUint32(b, uint32(cfg.Needles))
	b = binary.BigEndian.AppendUint32(b, uint32(cfg.Rounds))
	b = binary.BigEndian.AppendUint32(b, cfg.ArgonMemKiB)
	b = binary.BigEndian.AppendUint32(b, cfg.ArgonTime)
	b = append(b, cfg.ArgonThreads)
	b = binary.BigEndian.AppendUint32(b, uint32(cfg.KeyLen))
	b = binary.BigEndian.AppendUint32(b, uint32(len(salt)))
	b = append(b, salt...)
	if pinProtected {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	if oracleIncluded {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	return b
}

// deriveArgonSalt domain-separates the manifest salt for Argon2id.
func deriveArgonSalt(driveSalt []byte) []byte {
	in := append([]byte(chainSaltDomain), driveSalt...)
	sum := sha256.Sum256(in)
	clear(in)
	return sum[:]
}

// bucketFor maps a needle filename to its opaque bucket directory (00..ff).
// Both create and recover use this deterministic function.
func bucketFor(name string) string {
	sum := qhash.Secure([]byte(name))
	return fmt.Sprintf("%02x", sum[0])
}

// OpenDrive reads and validates the manifest, keyslot header and layout of
// dir. It never decrypts the keyslot and never reveals the needle.
func OpenDrive(dir string) (*Drive, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: empty directory", ErrNotDrive)
	}
	b, err := readRegular(filepath.Join(dir, ManifestFile), 64<<10)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s not found", ErrNotDrive, ManifestFile)
		}
		return nil, err
	}
	m, err := decodeManifest(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotDrive, err)
	}
	if m.Format != FormatName || m.Version != Version {
		return nil, fmt.Errorf("%w: format %q version %d", ErrNotDrive, m.Format, m.Version)
	}
	if err := m.Config.Validate(); err != nil {
		return nil, err
	}
	salt, err := hex.DecodeString(m.Salt)
	if err != nil || len(salt) != SaltSize {
		return nil, fmt.Errorf("%w: manifest salt is not %d hex bytes", ErrTampered, SaltSize)
	}
	d := &Drive{
		Dir:          dir,
		Version:      m.Version,
		Config:       m.Config,
		PINProtected: m.PINProtected,
		HasOracle:    m.OracleIncluded,
		salt:         salt,
	}
	oraclePath := filepath.Join(dir, OracleFile)
	if m.OracleIncluded {
		hexOracle, err := Oracle(dir)
		if err != nil {
			return nil, err
		}
		d.OracleHex = hexOracle
	} else {
		if _, err := os.Lstat(oraclePath); err == nil {
			return nil, fmt.Errorf("%w: unexpected %s (manifest says oracle not included)", ErrTampered, OracleFile)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	if _, _, err := readKeyslot(dir); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(filepath.Join(dir, NeedlesDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s missing", ErrNotDrive, NeedlesDir)
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a real directory", ErrTampered, NeedlesDir)
	}
	return d, nil
}

func decodeManifest(b []byte) (manifest, error) {
	var m manifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("manifest: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return m, errors.New("manifest: trailing data")
		}
		return m, fmt.Errorf("manifest: %w", err)
	}
	return m, nil
}

func encodeManifest(m manifest) ([]byte, error) {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// readRegular reads a small regular file, refusing symlinks, devices and
// oversized files (tamper / DoS guards). Missing files return an error
// wrapping os.ErrNotExist.
func readRegular(name string, max int64) ([]byte, error) {
	fi, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	base := filepath.Base(name)
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrTampered, base)
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("%w: %s is too large (%d > %d)", ErrTampered, base, fi.Size(), max)
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%w: %s grew past size limit", ErrTampered, base)
	}
	return b, nil
}

// writeFileAtomic writes data to dir/name via a synced temp file + rename,
// with exact perms (chmod after umask).
func writeFileAtomic(dir, name string, data []byte, perm os.FileMode) error {
	var (
		tmp string
		f   *os.File
		err error
	)
	for i := 0; i < 16; i++ {
		var r [8]byte
		if _, err = rand.Read(r[:]); err != nil {
			return err
		}
		tmp = filepath.Join(dir, ".tmp-"+hex.EncodeToString(r[:]))
		f, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		f = nil
	}
	if f == nil {
		return errors.New("haystack: could not allocate temporary file")
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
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
	if err := os.Chmod(tmp, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	ok = true
	syncDir(dir)
	return nil
}

// syncDir best-effort fsyncs a directory after an atomic rename.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
