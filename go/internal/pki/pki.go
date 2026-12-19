// Package pki: the Q-SLIMS server's own little certificate authority.
//
// no public CA is involved: opnodes PIN this CA (its certificate travels in the
// join bundle), so a stolen web-PKI cert is useless against Q-SLIMS. the CA and
// leaf keys are Ed25519, or ML-DSA-65 when pq_signatures is on; Go's TLS 1.3
// then authenticates with ML-DSA and the whole handshake is post-quantum.
//
//	DIR/ca.pem  DIR/ca.key   (CA key: keep offline once nodes are enrolled)
//	DIR/tls.pem DIR/tls.key  (server leaf, signed by the CA, 1 year)
package pki

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

type Algo string

const (
	Ed25519 Algo = "ed25519"
	MLDSA65 Algo = "ml-dsa-65"
)

func newKey(a Algo) (crypto.Signer, error) {
	switch a {
	case Ed25519:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case MLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	}
	return nil, fmt.Errorf("pki: unknown algorithm %q", a)
}

func serial() *big.Int {
	b := make([]byte, 16)
	rand.Read(b)
	b[0] &= 0x7f
	return new(big.Int).SetBytes(b)
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: typ, Bytes: der})
}

func readPEM(path, typ string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != typ {
		return nil, fmt.Errorf("pki: %s: not a %s PEM", path, typ)
	}
	return blk.Bytes, nil
}

// Init creates the CA and a server leaf for the given host names / IPs.
func Init(dir, org string, hosts []string, a Algo) error {
	if _, err := os.Stat(filepath.Join(dir, "ca.pem")); err == nil {
		return errors.New("pki: a CA already exists here")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	caKey, err := newKey(a)
	if err != nil {
		return err
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{Organization: []string{org}, CommonName: org + " Q-SLIMS CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		return err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, err := newKey(a)
	if err != nil {
		return err
	}
	leaf := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{Organization: []string{org}, CommonName: hosts[0]},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			leaf.IPAddresses = append(leaf.IPAddresses, ip)
		} else {
			leaf.DNSNames = append(leaf.DNSNames, h)
		}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, caCert, leafKey.Public(), caKey)
	if err != nil {
		return err
	}
	ck, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return err
	}
	lk, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return err
	}
	for _, w := range []struct {
		f, t string
		b    []byte
		m    os.FileMode
	}{{"ca.pem", "CERTIFICATE", caDER, 0o644}, {"ca.key", "PRIVATE KEY", ck, 0o600},
		{"tls.pem", "CERTIFICATE", leafDER, 0o644}, {"tls.key", "PRIVATE KEY", lk, 0o600}} {
		if err := writePEM(filepath.Join(dir, w.f), w.t, w.b, w.m); err != nil {
			return err
		}
	}
	return nil
}

// ServerCert loads the leaf + key for tls.Config.Certificates.
func ServerCert(dir string) (tls.Certificate, error) {
	c, err := readPEM(filepath.Join(dir, "tls.pem"), "CERTIFICATE")
	if err != nil {
		return tls.Certificate{}, err
	}
	k, err := readPEM(filepath.Join(dir, "tls.key"), "PRIVATE KEY")
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := x509.ParsePKCS8PrivateKey(k)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(c)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{c}, PrivateKey: key, Leaf: leaf}, nil
}

// CAPEM: the CA certificate, for the join bundle.
func CAPEM(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	return string(b), err
}

// Pool parses a pinned CA PEM into the ONLY root a client will trust.
func Pool(caPEM string) (*x509.CertPool, string, error) {
	blk, _ := pem.Decode([]byte(caPEM))
	if blk == nil {
		return nil, "", errors.New("pki: bad CA PEM")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, "", err
	}
	p := x509.NewCertPool()
	p.AddCert(c)
	return p, Fingerprint(blk.Bytes), nil
}

// Fingerprint: SHA-256 of a certificate's DER, hex.
func Fingerprint(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}
