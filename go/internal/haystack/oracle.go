package haystack

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// oracleDomain separates haystack oracle hashes from every other SHA-256.
const oracleDomain = "qslims-haystack-oracle-v1\n"

// Oracle reads the oracle fingerprint stored on the drive (oracle.sha256).
// It returns ErrNoOracle when the drive was created without an oracle.
func Oracle(dir string) (string, error) {
	if dir == "" {
		return "", fmt.Errorf("%w: empty directory", ErrNotDrive)
	}
	b, err := readRegular(filepath.Join(dir, OracleFile), 256)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrNoOracle
		}
		return "", err
	}
	s := strings.TrimSpace(string(b))
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != sha256.Size {
		return "", fmt.Errorf("%w: malformed %s", ErrTampered, OracleFile)
	}
	return hex.EncodeToString(raw), nil
}

// ComputeOracle computes the SHA-256 fingerprint of all needle files in
// dir/needles in deterministic order (sorted bucket directories, sorted
// filenames). It is the same function used when creating the oracle and
// can also be used offline on a drive without an oracle.
//
// Hash input: "qslims-haystack-oracle-v1\n" followed, for each regular
// file in sorted relative-path order, by u32be(len(relPath)) ‖ relPath ‖
// u32be(len(content)) ‖ content. Extra, renamed or size-changed files
// therefore change the fingerprint.
func ComputeOracle(dir string) (string, error) {
	if dir == "" {
		return "", fmt.Errorf("%w: empty directory", ErrNotDrive)
	}
	needlesRoot := filepath.Join(dir, NeedlesDir)
	fi, err := os.Lstat(needlesRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: %s missing", ErrNotDrive, NeedlesDir)
		}
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", fmt.Errorf("%w: %s is not a real directory", ErrTampered, NeedlesDir)
	}

	h := sha256.New()
	_, _ = h.Write([]byte(oracleDomain))

	entries, err := os.ReadDir(needlesRoot)
	if err != nil {
		return "", err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		top := e.Name()
		topPath := filepath.Join(needlesRoot, top)
		info, err := os.Lstat(topPath)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: symlink under %s/%s", ErrTampered, NeedlesDir, top)
		}
		if info.IsDir() {
			subs, err := os.ReadDir(topPath)
			if err != nil {
				return "", err
			}
			sort.Slice(subs, func(i, j int) bool { return subs[i].Name() < subs[j].Name() })
			for _, se := range subs {
				rel := top + "/" + se.Name()
				full := filepath.Join(topPath, se.Name())
				content, err := readRegular(full, 64<<10)
				if err != nil {
					return "", err
				}
				hashOracleEntry(h, rel, content)
			}
			continue
		}
		if info.Mode().IsRegular() {
			// Stray top-level needle file: include it so its presence is
			// detected as a fingerprint change.
			content, err := readRegular(topPath, 64<<10)
			if err != nil {
				return "", err
			}
			hashOracleEntry(h, top, content)
			continue
		}
		return "", fmt.Errorf("%w: unsupported entry %s/%s", ErrTampered, NeedlesDir, top)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashOracleEntry(h hash.Hash, rel string, content []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(rel)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(rel))
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(content)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write(content)
}

// VerifyOracle recomputes the haystack fingerprint and compares it with
// the stored oracle.sha256. Returns ErrNoOracle if the drive has none and
// ErrOracleMismatch if anything in needles/ changed (bit rot/tampering).
func VerifyOracle(dir string) error {
	stored, err := Oracle(dir)
	if err != nil {
		return err
	}
	got, err := ComputeOracle(dir)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(stored), []byte(got)) != 1 {
		return ErrOracleMismatch
	}
	return nil
}
