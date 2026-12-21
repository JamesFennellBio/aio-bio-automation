package transport

// app handshake, run INSIDE the TLS 1.3 (X25519MLKEM768) connection:
//
//	C → S  ClientHello  v=1 ‖ name ‖ client sig pub ‖ nonce_c
//	S → C  ServerHello  nonce_s ‖ ephemeral hybrid KEM pub ‖ server sig pub ‖ sig_S(th1)
//	C → S  ClientAuth   KEM ct ‖ sig_C(th2)
//	S → C  Welcome      session id ‖ confirm MAC ‖ params ‖ eon# u32 ‖ epoch# u64
//
// handshake frames carry eon=0/epoch=WireEpoch (eon not known yet); Welcome
// fixes the session's real eon# + epoch#, covered by the confirm MAC.
//
//	th1 = KDF("th1", exporter, ClientHello, ServerHello body)
//	th2 = KDF("th2", th1, ct)
//	K   = KDF("session", exporter, kem secret, th2)
//
// why: K depends on BOTH the TLS session (exporter) and a second, independent
// ML-KEM-768+X25519 exchange with a per-connection server key. breaking TLS's
// key exchange, or a stolen TLS leaf key, is not enough to read the session.
// both sides sign the transcript with their long-term Q-SLIMS identity keys
// (Ed25519 [+ML-DSA-65]), which are pinned/enrolled independently of the CA.

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/crypto/qhash"
	"qslims/internal/crypto/sig"
)

const (
	Version  = 1
	ctxTH1   = "qslims v1 hs th1"
	ctxTH2   = "qslims v1 hs th2"
	ctxKey   = "qslims v1 hs session"
	ctxConf  = "qslims v1 hs confirm"
	ctxC2S   = "qslims v1 udp c2s"
	ctxS2C   = "qslims v1 udp s2c"
	purposeS = "qslims v1 hs server"
	purposeC = "qslims v1 hs client"
)

var (
	ErrNotEnrolled = errors.New("transport: node not enrolled")
	ErrServerKey   = errors.New("transport: server identity does not match the pinned key")
	ErrConfirm     = errors.New("transport: key confirmation failed")
)

// Session: what both ends agree on after the handshake.
type Session struct {
	ID      [8]byte
	Peer    string // node name (server side) / "server" (client side)
	PeerKey sig.PublicKey
	TLS     TLSInfo
	PQSig   bool // the peer's transcript signature included ML-DSA
	Params  []byte
	Eon     uint32 // real eon# for post-Welcome packets (0 = dev/none)
	Epoch   uint64 // session epoch# for post-Welcome packets
	c2s     [32]byte
	s2c     [32]byte
}

// UDP returns the datagram channel for this session: client side sends c2s.
func (s *Session) UDP(client bool) (*Channel, error) {
	if client {
		return NewChannel(s.ID, s.c2s, s.s2c)
	}
	return NewChannel(s.ID, s.s2c, s.c2s)
}

func (s *Session) setKeys(k [32]byte) {
	s.c2s = qhash.KDF32(ctxC2S, k[:])
	s.s2c = qhash.KDF32(ctxS2C, k[:])
}

func sendFrame(rw io.Writer, from SenderType, t MsgType, body []byte) error {
	return WritePacket(rw, Packet{Sender: from, Type: t, Body: body, Epoch: WireEpoch, Eon: WireEon})
}

func expect(rw io.Reader, from SenderType, want MsgType) ([]byte, error) {
	p, err := ReadPacket(rw)
	if err != nil {
		return nil, err
	}
	if p.Sender != from {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrSender, p.Sender, from)
	}
	if p.Type == MError {
		return nil, fmt.Errorf("transport: peer refused: %s", p.Body)
	}
	if p.Type != want {
		return nil, fmt.Errorf("%w: got message %d, want %d", ErrFrame, p.Type, want)
	}
	return p.Body, nil
}

func hasPQ(s []byte) bool { return len(s) > 0 && s[0]&flagPQSig != 0 }

const flagPQSig = 0x01 // mirrors sig's flag byte: first byte of a signature

// Client runs the node side. serverKey is the pinned server identity from the
// join bundle; requirePQ refuses a server signature without ML-DSA.
func Client(rw io.ReadWriter, exporter []byte, me *sig.Signer, name string,
	serverKey sig.PublicKey, requirePQ bool) (*Session, error) {
	nc := make([]byte, 32)
	rand.Read(nc)
	var e Enc
	e.U8(Version)
	e.Str(name)
	e.Bytes(me.Public().Bytes())
	e.Bytes(nc)
	ch := e.B
	if err := sendFrame(rw, SenderNode, MClientHello, ch); err != nil {
		return nil, err
	}
	sh, err := expect(rw, SenderServer, MServerHello)
	if err != nil {
		return nil, err
	}
	d := Dec{B: sh}
	ns, kemPub, sPub, sSig := d.Bytes(), d.Bytes(), d.Bytes(), d.Bytes()
	if err := d.Done(); err != nil || len(ns) != 32 {
		return nil, ErrFrame
	}
	if !bytes.Equal(sPub, serverKey.Bytes()) {
		return nil, ErrServerKey
	}
	body := sh[:len(sh)-2-len(sSig)]
	th1 := qhash.KDF32(ctxTH1, exporter, ch, body)
	if err := sig.Verify(serverKey, purposeS, th1[:], sSig, requirePQ); err != nil {
		return nil, fmt.Errorf("transport: server transcript signature: %w", err)
	}
	ek, err := hybrid.ParsePublicKey(kemPub)
	if err != nil {
		return nil, err
	}
	ct, ss, err := ek.Encapsulate()
	if err != nil {
		return nil, err
	}
	defer clear(ss[:])
	th2 := qhash.KDF32(ctxTH2, th1[:], ct)
	cSig, err := me.Sign(purposeC, th2[:])
	if err != nil {
		return nil, err
	}
	e = Enc{}
	e.Bytes(ct)
	e.Bytes(cSig)
	if err := sendFrame(rw, SenderNode, MClientAuth, e.B); err != nil {
		return nil, err
	}
	w, err := expect(rw, SenderServer, MWelcome)
	if err != nil {
		return nil, err
	}
	d = Dec{B: w}
	sid, mac, params := d.Bytes(), d.Bytes(), d.Bytes()
	eon, epoch := d.U32(), d.U64()
	if err := d.Done(); err != nil || len(sid) != 8 {
		return nil, ErrFrame
	}
	k := qhash.KDF32(ctxKey, exporter, ss[:], th2[:])
	defer clear(k[:])
	var meta Enc
	meta.U32(eon)
	meta.U64(epoch)
	want := qhash.KDF32(ctxConf, k[:], sid, params, meta.B)
	if !hmac.Equal(mac, want[:]) {
		return nil, ErrConfirm
	}
	s := &Session{Peer: "server", PeerKey: serverKey, PQSig: hasPQ(sSig), Params: params, Eon: eon, Epoch: epoch}
	copy(s.ID[:], sid)
	s.setKeys(k)
	return s, nil
}

// Lookup: the server's enrollment check. it returns the ENROLLED key for name;
// the key the client presents must equal it byte for byte.
type Lookup func(name string) (sig.PublicKey, error)

// Server runs the server side. params, eon# and epoch# go to the client in
// Welcome (authenticated by the key-confirmation MAC).
func Server(rw io.ReadWriter, exporter []byte, me *sig.Signer, lookup Lookup,
	requirePQ bool, params []byte, eon uint32, epoch uint64) (*Session, error) {
	ch, err := expect(rw, SenderNode, MClientHello)
	if err != nil {
		return nil, err
	}
	d := Dec{B: ch}
	ver, name, cPubB, nc := d.U8(), d.Str(), d.Bytes(), d.Bytes()
	if err := d.Done(); err != nil || len(nc) != 32 {
		return nil, ErrFrame
	}
	if ver != Version {
		sendFrame(rw, SenderServer, MError, []byte("unsupported version"))
		return nil, fmt.Errorf("transport: client version %d", ver)
	}
	enrolled, err := lookup(name)
	if err != nil || !bytes.Equal(cPubB, enrolled.Bytes()) {
		sendFrame(rw, SenderServer, MError, []byte("not enrolled"))
		return nil, fmt.Errorf("%w: %q", ErrNotEnrolled, name)
	}
	eph, err := hybrid.Generate() // per-connection: forward secrecy for the app layer
	if err != nil {
		return nil, err
	}
	ns := make([]byte, 32)
	rand.Read(ns)
	var e Enc
	e.Bytes(ns)
	e.Bytes(eph.Public().Bytes())
	e.Bytes(me.Public().Bytes())
	th1 := qhash.KDF32(ctxTH1, exporter, ch, e.B)
	sSig, err := me.Sign(purposeS, th1[:])
	if err != nil {
		return nil, err
	}
	e.Bytes(sSig)
	if err := sendFrame(rw, SenderServer, MServerHello, e.B); err != nil {
		return nil, err
	}
	ca, err := expect(rw, SenderNode, MClientAuth)
	if err != nil {
		return nil, err
	}
	d = Dec{B: ca}
	ct, cSig := d.Bytes(), d.Bytes()
	if err := d.Done(); err != nil {
		return nil, ErrFrame
	}
	th2 := qhash.KDF32(ctxTH2, th1[:], ct)
	if err := sig.Verify(enrolled, purposeC, th2[:], cSig, requirePQ); err != nil {
		sendFrame(rw, SenderServer, MError, []byte("bad signature"))
		return nil, fmt.Errorf("transport: %q transcript signature: %w", name, err)
	}
	ss, err := eph.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	defer clear(ss[:])
	k := qhash.KDF32(ctxKey, exporter, ss[:], th2[:])
	defer clear(k[:])
	s := &Session{Peer: name, PeerKey: enrolled, PQSig: hasPQ(cSig), Params: params, Eon: eon, Epoch: epoch}
	rand.Read(s.ID[:])
	var meta Enc
	meta.U32(eon)
	meta.U64(epoch)
	mac := qhash.KDF32(ctxConf, k[:], s.ID[:], params, meta.B)
	e = Enc{}
	e.Bytes(s.ID[:])
	e.Bytes(mac[:])
	e.Bytes(params)
	e.U32(eon)
	e.U64(epoch)
	if err := sendFrame(rw, SenderServer, MWelcome, e.B); err != nil {
		return nil, err
	}
	s.setKeys(k)
	return s, nil
}
