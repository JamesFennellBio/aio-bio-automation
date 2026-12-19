// Package sss: Shamir secret sharing over GF(2^8), and the Rune format the
// Eon Ceremony hands to each bearer.
//
// byte-wise Shamir: each byte of the secret is the constant term of its own
// random polynomial of degree k-1. share x ∈ [1,255], y = f(x) per byte.
// coefficients are uniform (zero allowed), which is what gives perfect secrecy
// for any k-1 shares.
//
// field = AES field, poly x^8+x^4+x^3+x+1 (0x11b). multiplication is done
// bitwise without lookup tables so there are no secret-dependent memory
// accesses (no cache-timing leak of the eon key on the Altar).
package sss

import (
	"crypto/rand"
	"errors"
	"fmt"
)

type Share struct {
	X byte
	Y []byte
}

var (
	ErrParams    = errors.New("sss: need 2 <= k <= n <= 255")
	ErrShares    = errors.New("sss: not enough shares")
	ErrDuplicate = errors.New("sss: duplicate or zero share index")
	ErrLength    = errors.New("sss: share lengths differ")
)

// gfMul: constant-time GF(2^8) multiply. 8 rounds, no branches on secrets.
func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		p ^= a & -(b & 1) // add a if low bit of b set
		hi := a >> 7
		a = a<<1 ^ 0x1b&-hi // reduce mod 0x11b if we overflowed
		b >>= 1
	}
	return p
}

// gfInv: a^254 = a^-1 (Fermat), constant time. gfInv(0)=0, never called with 0.
func gfInv(a byte) byte {
	// a^254 via square-and-multiply on a fixed exponent: no secret branches
	r := byte(1)
	x := a
	for e := 254; e > 0; e >>= 1 {
		if e&1 == 1 { // e is public
			r = gfMul(r, x)
		}
		x = gfMul(x, x)
	}
	return r
}

// Split secret into n shares, any k of which recover it.
func Split(secret []byte, k, n int) ([]Share, error) {
	if k < 2 || k > n || n > 255 {
		return nil, ErrParams
	}
	if len(secret) == 0 {
		return nil, errors.New("sss: empty secret")
	}
	coef := make([]byte, k-1) // reused per byte, wiped at the end
	defer clear(coef)
	shares := make([]Share, n)
	for i := range shares {
		shares[i] = Share{X: byte(i + 1), Y: make([]byte, len(secret))}
	}
	for bi, s := range secret {
		if _, err := rand.Read(coef); err != nil {
			return nil, err
		}
		for i := range shares {
			x := shares[i].X
			// Horner: ((c_{k-1} x + c_{k-2}) x + … ) x + s
			var y byte
			for j := len(coef) - 1; j >= 0; j-- {
				y = gfMul(y, x) ^ coef[j]
			}
			shares[i].Y[bi] = gfMul(y, x) ^ s
		}
	}
	return shares, nil
}

// Combine: Lagrange interpolation at x=0. give it exactly the shares you
// have (>= k); with fewer than k you get garbage, not an error — Shamir
// can't tell. that's what the Rune commitment is for.
func Combine(shares []Share) ([]byte, error) {
	if len(shares) < 2 {
		return nil, ErrShares
	}
	l := len(shares[0].Y)
	seen := map[byte]bool{}
	for _, s := range shares {
		if s.X == 0 || seen[s.X] {
			return nil, ErrDuplicate
		}
		if len(s.Y) != l {
			return nil, ErrLength
		}
		seen[s.X] = true
	}
	// basis_i(0) = Π_{j≠i} x_j / (x_j - x_i); in GF(2^8) minus is xor
	basis := make([]byte, len(shares))
	for i, si := range shares {
		num, den := byte(1), byte(1)
		for j, sj := range shares {
			if i == j {
				continue
			}
			num = gfMul(num, sj.X)
			den = gfMul(den, sj.X^si.X)
		}
		basis[i] = gfMul(num, gfInv(den))
	}
	out := make([]byte, l)
	for b := 0; b < l; b++ {
		var acc byte
		for i, s := range shares {
			acc ^= gfMul(s.Y[b], basis[i])
		}
		out[b] = acc
	}
	return out, nil
}

func (s Share) String() string { return fmt.Sprintf("share{x=%d, %d bytes}", s.X, len(s.Y)) }
