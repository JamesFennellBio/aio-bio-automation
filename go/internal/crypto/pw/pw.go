// Package pw: password hashing + password-based key derivation.
//
// full build: Argon2id, 1 GiB, t=4, p=4 (spec: 1–2 GiB, HIGH params)
// lite build: scrypt N=2^17 r=8 p=1 (128 MiB, cpu-heavy)   -tags lite
//
// BOTH builds can VERIFY BOTH formats (the algorithm lives in the encoded
// string). the build tag only picks what NEW hashes use. a lite node asked to
// verify a 1 GiB argon2id hash will try, and probably regret it.
//
// encoded format is PHC-style so other tools can read it:
//
//	$argon2id$v=19$m=1048576,t=4,p=4$<salt b64>$<hash b64>
//	$scrypt$ln=17,r=8,p=1$<salt b64>$<hash b64>
package pw

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/scrypt"
)

type Alg string

const (
	Argon2id Alg = "argon2id"
	Scrypt   Alg = "scrypt"
)

type Params struct {
	Alg Alg
	// argon2id
	MemKiB  uint32
	Time    uint32
	Threads uint8
	// scrypt
	LogN uint8
	R, P int
	// both
	SaltLen, KeyLen int
}

var (
	// Full: the spec's "HIGH" parameters. 1 GiB of RAM per hash, on purpose.
	Full = Params{Alg: Argon2id, MemKiB: 1 << 20, Time: 4, Threads: 4, SaltLen: 16, KeyLen: 32}
	// Lite: scrypt for small machines. still 128 MiB, still slow.
	Lite = Params{Alg: Scrypt, LogN: 17, R: 8, P: 1, SaltLen: 16, KeyLen: 32}
)

// ceilings when VERIFYING a hash we didn't create. without these a tampered
// stored hash with m=64GiB is a one-line denial of service.
const (
	maxMemKiB = 4 << 20 // 4 GiB
	maxTime   = 64
	maxLogN   = 22
	maxKeyLen = 64
)

var (
	ErrMismatch  = errors.New("pw: password does not match")
	ErrFormat    = errors.New("pw: malformed hash string")
	ErrTooCostly = errors.New("pw: hash parameters exceed safety ceiling")
)

// Derive runs the KDF with an explicit salt. used for keyslots (vault, haystack),
// where we want key material, not a storable hash string.
func Derive(password, salt []byte, p Params) ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	switch p.Alg {
	case Argon2id:
		return argon2.IDKey(password, salt, p.Time, p.MemKiB, p.Threads, uint32(p.KeyLen)), nil
	case Scrypt:
		return scrypt.Key(password, salt, 1<<p.LogN, p.R, p.P, p.KeyLen)
	}
	return nil, fmt.Errorf("pw: unknown algorithm %q", p.Alg)
}

func (p Params) check() error {
	switch p.Alg {
	case Argon2id:
		if p.MemKiB < 8*uint32(p.Threads) || p.Time < 1 || p.Threads < 1 {
			return ErrFormat
		}
		if p.MemKiB > maxMemKiB || p.Time > maxTime {
			return ErrTooCostly
		}
	case Scrypt:
		if p.LogN < 1 || p.R < 1 || p.P < 1 {
			return ErrFormat
		}
		if p.LogN > maxLogN || p.R*p.P >= 1<<30 {
			return ErrTooCostly
		}
	default:
		return fmt.Errorf("pw: unknown algorithm %q", p.Alg)
	}
	if p.KeyLen < 16 || p.KeyLen > maxKeyLen {
		return ErrFormat
	}
	return nil
}

var b64 = base64.RawStdEncoding

// Hash makes a storable PHC string with a fresh random salt.
func Hash(password []byte, p Params) (string, error) {
	salt := make([]byte, p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := Derive(password, salt, p)
	if err != nil {
		return "", err
	}
	switch p.Alg {
	case Argon2id:
		return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
			argon2.Version, p.MemKiB, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
	default:
		return fmt.Sprintf("$scrypt$ln=%d,r=%d,p=%d$%s$%s",
			p.LogN, p.R, p.P, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
	}
}

// Parse pulls params/salt/key out of an encoded hash.
func Parse(encoded string) (p Params, salt, key []byte, err error) {
	f := strings.Split(encoded, "$")
	// "" alg [v] params salt hash
	switch {
	case len(f) == 6 && f[1] == string(Argon2id):
		var v int
		if _, err = fmt.Sscanf(f[2], "v=%d", &v); err != nil || v != argon2.Version {
			return p, nil, nil, ErrFormat
		}
		p.Alg = Argon2id
		if _, err = fmt.Sscanf(f[3], "m=%d,t=%d,p=%d", &p.MemKiB, &p.Time, &p.Threads); err != nil {
			return p, nil, nil, ErrFormat
		}
		f = f[4:]
	case len(f) == 5 && f[1] == string(Scrypt):
		p.Alg = Scrypt
		if _, err = fmt.Sscanf(f[2], "ln=%d,r=%d,p=%d", &p.LogN, &p.R, &p.P); err != nil {
			return p, nil, nil, ErrFormat
		}
		f = f[3:]
	default:
		return p, nil, nil, ErrFormat
	}
	if salt, err = b64.DecodeString(f[0]); err != nil || len(salt) < 8 {
		return p, nil, nil, ErrFormat
	}
	if key, err = b64.DecodeString(f[1]); err != nil {
		return p, nil, nil, ErrFormat
	}
	p.SaltLen, p.KeyLen = len(salt), len(key)
	return p, salt, key, p.check()
}

// Verify checks a password against an encoded hash in constant time.
func Verify(password []byte, encoded string) error {
	p, salt, want, err := Parse(encoded)
	if err != nil {
		return err
	}
	got, err := Derive(password, salt, p)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrMismatch
	}
	return nil
}

// NeedsRehash: true if the stored hash is weaker than (or different from) p.
// call after a successful Verify and re-Hash if so (e.g. sysadmin raised params).
func NeedsRehash(encoded string, p Params) bool {
	cur, _, _, err := Parse(encoded)
	if err != nil || cur.Alg != p.Alg {
		return true
	}
	if p.Alg == Argon2id {
		return cur.MemKiB < p.MemKiB || cur.Time < p.Time
	}
	return cur.LogN < p.LogN || cur.R < p.R
}
