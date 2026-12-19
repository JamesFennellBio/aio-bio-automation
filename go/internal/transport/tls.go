// Package transport: how Q-SLIMS nodes talk.
//
//	TCP  TLS 1.3 ONLY, key exchange X25519MLKEM768 ONLY (classic clients are
//	     refused), server cert from the pinned Q-SLIMS CA (Ed25519, or ML-DSA-65).
//	     inside it, an app handshake (handshake.go) mixes a second, independent
//	     ML-KEM-768+X25519 secret with the TLS exporter through BLAKE3-KDF and has
//	     both sides sign the transcript with their identity keys.
//	UDP  sealed datagrams (udp.go): fixed size, ChaCha20-Poly1305 under keys
//	     derived from the session, replay window, heartbeats and chaff.
package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
)

// ExporterLabel: RFC 5705 label for binding the app handshake to the TLS session.
const ExporterLabel = "EXPORTER-qslims-v1-session"

var Groups = []tls.CurveID{tls.X25519MLKEM768}

// ServerTLS: what the proxy presents.
func ServerTLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: Groups,
		NextProtos:       []string{"qslims/1"},
	}
}

// ClientTLS: trusts exactly one CA (the pinned one), nothing from the system store.
func ClientTLS(ca *x509.CertPool, serverName string) *tls.Config {
	return &tls.Config{
		RootCAs:          ca,
		ServerName:       serverName,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: Groups,
		NextProtos:       []string{"qslims/1"},
	}
}

// TLSInfo: what was actually negotiated, for the UI and the ledger.
type TLSInfo struct {
	Version uint16
	Group   tls.CurveID
	CertAlg string
}

func (i TLSInfo) String() string {
	return fmt.Sprintf("TLS1.3 %v %s", i.Group, i.CertAlg)
}

// Check refuses anything that isn't TLS 1.3 + the hybrid group, even if a
// future config change would have let it through.
func Check(st tls.ConnectionState) (TLSInfo, error) {
	i := TLSInfo{Version: st.Version, Group: st.CurveID}
	if len(st.PeerCertificates) > 0 {
		i.CertAlg = st.PeerCertificates[0].PublicKeyAlgorithm.String()
	}
	if st.Version != tls.VersionTLS13 {
		return i, errors.New("transport: not TLS 1.3")
	}
	if st.CurveID != tls.X25519MLKEM768 {
		return i, fmt.Errorf("transport: key exchange %v is not post-quantum hybrid", st.CurveID)
	}
	return i, nil
}

func Exporter(st tls.ConnectionState) ([]byte, error) {
	return st.ExportKeyingMaterial(ExporterLabel, nil, 32)
}
