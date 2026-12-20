package haystack

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"qslims/internal/crypto/qhash"
)

// Recover unlocks a haystack drive with the remembered needle filename and
// optional 3-digit PIN. It returns the sealed recovery secret only on
// successful AEAD authentication; a wrong needle or PIN returns ErrAuth.
// When the drive includes an oracle it is verified first so bit rot is
// reported before the expensive Argon2id chain runs.
func Recover(dir, needleName, pin string) ([]byte, error) {
	return RecoverContext(context.Background(), dir, needleName, pin, nil)
}

// RecoverContext is Recover with cancellation and per-round progress.
func RecoverContext(ctx context.Context, dir, needleName, pin string, progress ProgressFunc) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateNeedleName(needleName); err != nil {
		return nil, err
	}
	if err := ValidatePIN(pin); err != nil {
		return nil, err
	}
	d, err := OpenDrive(dir)
	if err != nil {
		return nil, err
	}
	// The manifest's PIN bit is authenticated by the keyslot AAD; failing
	// fast here only saves an inevitably-failing Argon2id chain.
	if d.PINProtected && pin == "" {
		return nil, ErrAuth
	}
	if !d.PINProtected && pin != "" {
		return nil, ErrAuth
	}

	if d.HasOracle {
		notify(progress, Progress{Phase: PhaseOracle, Done: 0, Total: 1})
		got, err := ComputeOracle(dir)
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(d.OracleHex)) != 1 {
			return nil, ErrOracleMismatch
		}
		notify(progress, Progress{Phase: PhaseOracle, Done: 1, Total: 1})
	}

	needlePath := filepath.Join(dir, NeedlesDir, bucketFor(needleName), needleName)
	needle, err := readNeedle(needlePath)
	if err != nil {
		return nil, err
	}
	defer clear(needle)

	nonce, ct, err := readKeyslot(dir)
	if err != nil {
		return nil, err
	}
	argonSalt := deriveArgonSalt(d.salt)
	kFinal, err := deriveChain(ctx, needle, pin, argonSalt, d.Config, progress)
	if err != nil {
		return nil, err
	}
	key := qhash.KDF32(keyslotKeyDomain, kFinal)
	clear(kFinal)

	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		clear(key[:])
		return nil, err
	}
	aad := keyslotAAD(d.Config, d.salt, d.PINProtected, d.HasOracle)
	secret, err := aead.Open(nil, nonce, ct, aad)
	clear(key[:])
	if err != nil {
		return nil, ErrAuth
	}
	if len(secret) < MinSecretLen || len(secret) > MaxSecretLen {
		clear(secret)
		return nil, fmt.Errorf("%w: unexpected secret length %d", ErrTampered, len(secret))
	}
	notify(progress, Progress{Phase: PhaseDone, Done: 1, Total: 1})
	return secret, nil
}

// deriveChain runs the Dal Segno chain:
//
//	k₀ = ∅
//	kᵢ = Argon2id[cfg.ArgonMemKiB, cfg.ArgonTime, cfg.ArgonThreads](
//	        needle ‖ u32be(i) ‖ PIN ‖ kᵢ₋₁, salt = argonSalt, keyLen = 32)
//
// for i = 1..cfg.Rounds. The returned slice is k_Rounds.
func deriveChain(ctx context.Context, needle []byte, pin string, argonSalt []byte, cfg Config, progress ProgressFunc) ([]byte, error) {
	var prev []byte // k₀ = empty
	for i := 1; i <= cfg.Rounds; i++ {
		if err := ctx.Err(); err != nil {
			clear(prev)
			return nil, err
		}
		in := make([]byte, 0, len(needle)+4+len(pin)+len(prev))
		in = append(in, needle...)
		in = binary.BigEndian.AppendUint32(in, uint32(i))
		in = append(in, pin...)
		in = append(in, prev...)

		k := argon2.IDKey(in, argonSalt, cfg.ArgonTime, cfg.ArgonMemKiB, cfg.ArgonThreads, uint32(cfg.KeyLen))
		clear(in)
		clear(prev)
		prev = k
		notify(progress, Progress{
			Phase:  PhaseRound,
			Done:   i,
			Total:  cfg.Rounds,
			Round:  i,
			Rounds: cfg.Rounds,
		})
	}
	return prev, nil
}

// readKeyslot reads and structurally validates keyslot.qhsl without
// decrypting it.
func readKeyslot(dir string) (nonce, ct []byte, err error) {
	maxSize := int64(len(keyslotMagic) + chacha20poly1305.NonceSizeX + MaxSecretLen + chacha20poly1305.Overhead)
	b, err := readRegular(filepath.Join(dir, KeyslotFile), maxSize)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w: %s missing", ErrNotDrive, KeyslotFile)
		}
		return nil, nil, err
	}
	head := len(keyslotMagic) + chacha20poly1305.NonceSizeX
	if len(b) < head+chacha20poly1305.Overhead {
		return nil, nil, fmt.Errorf("%w: %s truncated", ErrTampered, KeyslotFile)
	}
	if string(b[:len(keyslotMagic)]) != keyslotMagic {
		return nil, nil, fmt.Errorf("%w: bad %s magic", ErrTampered, KeyslotFile)
	}
	nonce = append([]byte(nil), b[len(keyslotMagic):head]...)
	ct = append([]byte(nil), b[head:]...)
	if len(ct)-chacha20poly1305.Overhead < MinSecretLen || len(ct)-chacha20poly1305.Overhead > MaxSecretLen {
		return nil, nil, fmt.Errorf("%w: %s payload length out of range", ErrTampered, KeyslotFile)
	}
	return nonce, ct, nil
}

// readNeedle reads the 32-byte needle file at path. Missing, non-regular or
// wrong-sized files fail as ErrAuth (a wrong needle must not leak whether a
// path exists vs. decrypts); symlinks are refused as tampering.
func readNeedle(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrAuth
		}
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: needle is not a regular file", ErrTampered)
	}
	if fi.Size() != NeedleSize {
		return nil, ErrAuth
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrAuth
		}
		return nil, err
	}
	if len(b) != NeedleSize {
		clear(b)
		return nil, ErrAuth
	}
	return b, nil
}
