package haystack

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/chacha20poly1305"

	"qslims/internal/crypto/qhash"
)

// Create forges a haystack drive in dir using production-safe intent
// explicit in opts.Config (use DefaultConfig() for the spec parameters).
// It refuses to overwrite a non-empty directory, writes needles first,
// then the sealed keyslot, optional oracle and finally the manifest last
// (so an interrupted creation is never mistaken for a valid drive).
func Create(dir string, secret []byte, opts CreateOpts) (Created, error) {
	return CreateContext(context.Background(), dir, secret, opts, nil)
}

// CreateContext is Create with cancellation and progress callbacks.
func CreateContext(ctx context.Context, dir string, secret []byte, opts CreateOpts, progress ProgressFunc) (Created, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Created{}, err
	}
	if dir == "" {
		return Created{}, ErrEmptyDir
	}
	cfg := opts.Config
	if err := cfg.Validate(); err != nil {
		return Created{}, err
	}
	if err := ValidatePIN(opts.PIN); err != nil {
		return Created{}, err
	}
	if len(secret) < MinSecretLen || len(secret) > MaxSecretLen {
		return Created{}, fmt.Errorf("%w: got %d bytes, want %d..%d", ErrSecret, len(secret), MinSecretLen, MaxSecretLen)
	}
	if opts.NeedleName != "" {
		if err := ValidateNeedleName(opts.NeedleName); err != nil {
			return Created{}, err
		}
	}
	if err := prepareEmptyDir(dir); err != nil {
		return Created{}, err
	}

	rng := bufio.NewReaderSize(rand.Reader, 64<<10)
	salt, err := randomBytesFrom(rng, SaltSize)
	if err != nil {
		return Created{}, fmt.Errorf("haystack: entropy: %w", err)
	}
	needleName := opts.NeedleName
	if needleName == "" {
		if needleName, err = randomName(rng); err != nil {
			return Created{}, fmt.Errorf("haystack: entropy: %w", err)
		}
	}

	// ── needles/00..ff + needles ──────────────────────────────────────
	needlesRoot := filepath.Join(dir, NeedlesDir)
	if err := os.Mkdir(needlesRoot, 0o700); err != nil {
		return Created{}, err
	}
	for i := 0; i < Buckets; i++ {
		if err := os.Mkdir(filepath.Join(needlesRoot, fmt.Sprintf("%02x", i)), 0o700); err != nil {
			return Created{}, err
		}
	}

	notify(progress, Progress{Phase: PhaseNeedles, Done: 0, Total: cfg.Needles})
	chunk := cfg.Needles / 200
	if chunk < 1 {
		chunk = 1
	}
	var needleContent []byte
	for i := 0; i < cfg.Needles; i++ {
		if err := ctx.Err(); err != nil {
			return Created{}, err
		}
		if i == 0 {
			content, err := randomBytesFrom(rng, NeedleSize)
			if err != nil {
				return Created{}, fmt.Errorf("haystack: entropy: %w", err)
			}
			if err := writeNeedle(needlesRoot, needleName, content); err != nil {
				return Created{}, err
			}
			needleContent = content
		} else {
			for {
				name, err := randomName(rng)
				if err != nil {
					return Created{}, fmt.Errorf("haystack: entropy: %w", err)
				}
				content, err := randomBytesFrom(rng, NeedleSize)
				if err != nil {
					return Created{}, fmt.Errorf("haystack: entropy: %w", err)
				}
				err = writeNeedle(needlesRoot, name, content)
				if err == nil {
					break
				}
				if errors.Is(err, os.ErrExist) {
					continue
				}
				return Created{}, err
			}
		}
		done := i + 1
		if done == cfg.Needles || done%chunk == 0 {
			notify(progress, Progress{Phase: PhaseNeedles, Done: done, Total: cfg.Needles})
		}
	}
	defer clear(needleContent)

	// ── optional oracle.sha256 ────────────────────────────────────────
	var oracleHex string
	if opts.Oracle {
		if err := ctx.Err(); err != nil {
			return Created{}, err
		}
		notify(progress, Progress{Phase: PhaseOracle, Done: 0, Total: 1})
		oracleHex, err = ComputeOracle(dir)
		if err != nil {
			return Created{}, err
		}
		if err := writeFileAtomic(dir, OracleFile, []byte(oracleHex+"\n"), 0o600); err != nil {
			return Created{}, err
		}
		notify(progress, Progress{Phase: PhaseOracle, Done: 1, Total: 1})
	}

	// ── keyslot chain + sealing ───────────────────────────────────────
	if err := ctx.Err(); err != nil {
		return Created{}, err
	}
	argonSalt := deriveArgonSalt(salt)
	kFinal, err := deriveChain(ctx, needleContent, opts.PIN, argonSalt, cfg, progress)
	if err != nil {
		return Created{}, err
	}
	key := qhash.KDF32(keyslotKeyDomain, kFinal)
	clear(kFinal)

	notify(progress, Progress{Phase: PhaseKeyslot, Done: 0, Total: 1})
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		clear(key[:])
		return Created{}, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rng, nonce); err != nil {
		clear(key[:])
		return Created{}, fmt.Errorf("haystack: entropy: %w", err)
	}
	aad := keyslotAAD(cfg, salt, opts.PIN != "", opts.Oracle)
	ct := aead.Seal(nil, nonce, secret, aad)
	clear(key[:])
	ks := make([]byte, 0, len(keyslotMagic)+len(nonce)+len(ct))
	ks = append(ks, keyslotMagic...)
	ks = append(ks, nonce...)
	ks = append(ks, ct...)
	if err := writeFileAtomic(dir, KeyslotFile, ks, 0o600); err != nil {
		return Created{}, err
	}
	clear(ct)
	notify(progress, Progress{Phase: PhaseKeyslot, Done: 1, Total: 1})

	// ── manifest last: the drive only becomes valid now ───────────────
	if err := ctx.Err(); err != nil {
		return Created{}, err
	}
	m := manifest{
		Format:         FormatName,
		Version:        Version,
		Config:         cfg,
		Salt:           hex.EncodeToString(salt),
		PINProtected:   opts.PIN != "",
		OracleIncluded: opts.Oracle,
	}
	mb, err := encodeManifest(m)
	if err != nil {
		return Created{}, err
	}
	if err := writeFileAtomic(dir, ManifestFile, mb, 0o600); err != nil {
		return Created{}, err
	}
	notify(progress, Progress{Phase: PhaseDone, Done: 1, Total: 1})

	return Created{
		Dir:          dir,
		Needle:       needleName,
		Config:       cfg,
		OracleHex:    oracleHex,
		PINProtected: opts.PIN != "",
	}, nil
}

// prepareEmptyDir accepts a non-existent path or an existing empty
// directory and guarantees 0700 permissions on the drive root.
func prepareEmptyDir(dir string) error {
	fi, err := os.Stat(dir)
	switch {
	case err == nil:
		if !fi.IsDir() {
			return fmt.Errorf("%w: %s", ErrNotDir, dir)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		if len(entries) > 0 {
			return fmt.Errorf("%w: %s", ErrNotEmpty, dir)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	case os.IsNotExist(err):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	default:
		return err
	}
	return nil
}

func randomBytesFrom(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

// randomName returns 16 random bytes as 32 lowercase hex characters —
// the opaque default needle filename.
func randomName(r io.Reader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func writeNeedle(needlesRoot, name string, content []byte) error {
	bucket := bucketFor(name)
	path := filepath.Join(needlesRoot, bucket, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
