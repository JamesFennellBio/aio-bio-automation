package transport

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"qslims/internal/crypto/sig"
	"qslims/internal/pki"
)

func signer(t *testing.T, pq bool) *sig.Signer {
	seed := make([]byte, sig.SeedSize)
	rand.Read(seed)
	s, err := sig.FromSeed(seed, pq)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type rig struct {
	ln       net.Listener
	caPEM    string
	srv      *sig.Signer
	enrolled map[string]sig.PublicKey
	params   []byte
	eon      uint32
	epoch    uint64
	result   chan error
	sess     chan *Session
}

func newRig(t *testing.T, algo pki.Algo) *rig {
	dir := filepath.Join(t.TempDir(), "pki")
	if err := pki.Init(dir, "Test Lab", []string{"localhost", "127.0.0.1"}, algo); err != nil {
		t.Fatal(err)
	}
	cert, err := pki.ServerCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := pki.CAPEM(dir)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", ServerTLS(cert))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	r := &rig{ln: ln, caPEM: caPEM, srv: signer(t, true), enrolled: map[string]sig.PublicKey{},
		params: []byte("udp=9000"), eon: 4, epoch: 9, result: make(chan error, 8), sess: make(chan *Session, 8)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := c.(*tls.Conn)
				tc.SetDeadline(time.Now().Add(5 * time.Second))
				if err := tc.Handshake(); err != nil {
					r.result <- err
					return
				}
				st := tc.ConnectionState()
				if _, err := Check(st); err != nil {
					r.result <- err
					return
				}
				ex, _ := Exporter(st)
				s, err := Server(tc, ex, r.srv, func(n string) (sig.PublicKey, error) {
					k, ok := r.enrolled[n]
					if !ok {
						return sig.PublicKey{}, ErrNotEnrolled
					}
					return k, nil
				}, false, r.params, r.eon, r.epoch)
				r.result <- err
				if s != nil {
					r.sess <- s
				}
			}()
		}
	}()
	return r
}

func (r *rig) dial(t *testing.T, me *sig.Signer, name string, serverKey sig.PublicKey) (*Session, TLSInfo, error) {
	pool, _, err := pki.Pool(r.caPEM)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.Dial("tcp", r.ln.Addr().String(), ClientTLS(pool, "localhost"))
	if err != nil {
		return nil, TLSInfo{}, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	st := c.ConnectionState()
	info, err := Check(st)
	if err != nil {
		return nil, info, err
	}
	ex, _ := Exporter(st)
	s, err := Client(c, ex, me, name, serverKey, false)
	return s, info, err
}

func TestHandshake(t *testing.T) {
	for _, algo := range []pki.Algo{pki.Ed25519, pki.MLDSA65} {
		r := newRig(t, algo)
		node := signer(t, true)
		r.enrolled["opnode-1"] = node.Public()
		cs, info, err := r.dial(t, node, "opnode-1", r.srv.Public())
		if err != nil {
			t.Fatal(algo, err)
		}
		if err := <-r.result; err != nil {
			t.Fatal(algo, "server:", err)
		}
		ss := <-r.sess
		t.Logf("%s: %v · server PQ sig %v · client PQ sig %v", algo, info, cs.PQSig, ss.PQSig)
		if info.Group != tls.X25519MLKEM768 || !cs.PQSig || !ss.PQSig {
			t.Fatal("not post-quantum end to end")
		}
		if want := map[pki.Algo]string{pki.Ed25519: "Ed25519", pki.MLDSA65: "ML-DSA"}[algo]; !strings.HasPrefix(info.CertAlg, want) {
			t.Fatalf("cert alg %q, want %s", info.CertAlg, want)
		}
		if cs.ID != ss.ID || ss.Peer != "opnode-1" || !bytes.Equal(cs.Params, r.params) {
			t.Fatal("sessions disagree")
		}
		if cs.Eon != 4 || cs.Epoch != 9 || ss.Eon != cs.Eon || ss.Epoch != cs.Epoch {
			t.Fatalf("session eon/epoch disagree: client %d/%d server %d/%d", cs.Eon, cs.Epoch, ss.Eon, ss.Epoch)
		}
		// both ends derived the same UDP keys, each in its own direction
		cu, _ := cs.UDP(true)
		su, _ := ss.UDP(false)
		dg, _ := cu.Seal(PHeartbeat, []byte("hb"))
		if typ, p, err := su.Open(dg); err != nil || typ != PHeartbeat || string(p) != "hb" {
			t.Fatal("udp c→s:", err)
		}
		back, _ := su.Seal(PHeartbeatAck, nil)
		if _, _, err := cu.Open(back); err != nil {
			t.Fatal("udp s→c:", err)
		}
		if _, _, err := su.Open(back); err == nil {
			t.Fatal("a server datagram opened with the server's own receive key (reflection)")
		}
	}
}

func TestRefusals(t *testing.T) {
	r := newRig(t, pki.Ed25519)
	node := signer(t, false)
	r.enrolled["opnode-1"] = node.Public()

	// not enrolled
	if _, _, err := r.dial(t, signer(t, false), "intruder", r.srv.Public()); err == nil || !strings.Contains(err.Error(), "not enrolled") {
		t.Fatal("unenrolled node:", err)
	}
	<-r.result
	// right name, wrong key
	if _, _, err := r.dial(t, signer(t, false), "opnode-1", r.srv.Public()); err == nil {
		t.Fatal("stolen name accepted")
	}
	<-r.result
	// server identity not the pinned one (a MITM holding a CA-signed cert)
	if _, _, err := r.dial(t, node, "opnode-1", signer(t, false).Public()); !errors.Is(err, ErrServerKey) {
		t.Fatal("unpinned server key:", err)
	}
	// a classic-only TLS client never gets in
	pool, _, _ := pki.Pool(r.caPEM)
	cfg := ClientTLS(pool, "localhost")
	cfg.CurvePreferences = []tls.CurveID{tls.X25519}
	if c, err := tls.Dial("tcp", r.ln.Addr().String(), cfg); err == nil {
		c.Close()
		t.Fatal("classic key exchange accepted")
	}
	// a client that doesn't pin our CA (system roots) fails verification
	other := filepath.Join(t.TempDir(), "other")
	pki.Init(other, "Evil", []string{"localhost"}, pki.Ed25519)
	op, _ := pki.CAPEM(other)
	pool2, _, _ := pki.Pool(op)
	if c, err := tls.Dial("tcp", r.ln.Addr().String(), ClientTLS(pool2, "localhost")); err == nil {
		c.Close()
		t.Fatal("foreign CA accepted")
	}
}

func TestWirePacket(t *testing.T) {
	var buf bytes.Buffer
	p := Packet{Sender: SenderNode, Type: MRootReport, Body: []byte("hello"), Epoch: 7, Eon: 3}
	if err := WritePacket(&buf, p); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	// sendertype 1 ‖ msgtype 1 ‖ msglen 4 ‖ msg 5 ‖ checksum 32 ‖ epoch 8 ‖ eon 4
	if len(raw) != 1+1+4+len(p.Body)+32+8+4 {
		t.Fatalf("packet length %d", len(raw))
	}
	if raw[0] != byte(SenderNode) || raw[1] != byte(MRootReport) {
		t.Fatal("header fields misplaced")
	}
	if raw[2] != 0 || raw[3] != 0 || raw[4] != 0 || raw[5] != byte(len(p.Body)) {
		t.Fatal("msglen not big-endian u32")
	}
	if string(raw[6:11]) != "hello" {
		t.Fatal("msg not in layout position")
	}
	if raw[len(raw)-12] != 0 || raw[len(raw)-4] != 0 || raw[len(raw)-1] != 3 {
		t.Fatal("epoch/eon trailer misplaced")
	}
	q, err := ReadPacket(bytes.NewReader(raw))
	if err != nil {
		t.Fatal("roundtrip:", err)
	}
	if q.Sender != p.Sender || q.Type != p.Type || !bytes.Equal(q.Body, p.Body) || q.Epoch != p.Epoch || q.Eon != p.Eon {
		t.Fatal("fields lost")
	}
	// any single-byte flip breaks the checksum (or header validation)
	for i := range raw {
		bad := append([]byte(nil), raw...)
		bad[i] ^= 1
		if _, err := ReadPacket(bytes.NewReader(bad)); err == nil {
			t.Fatalf("flip at byte %d accepted", i)
		}
	}
	// truncated packet refused
	for _, n := range []int{0, 3, 6, len(raw) - 1} {
		if _, err := ReadPacket(bytes.NewReader(raw[:n])); err == nil {
			t.Fatalf("truncated to %d accepted", n)
		}
	}
}

type tapConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *tapConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *tapConn) frames(t *testing.T) []Packet {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := bytes.NewReader(c.buf.Bytes())
	var ps []Packet
	for r.Len() > 0 {
		p, err := ReadPacket(r)
		if err != nil {
			t.Fatal("tap frame:", err)
		}
		ps = append(ps, p)
	}
	return ps
}

func TestHandshakeMeta(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	ct, st := &tapConn{Conn: c1}, &tapConn{Conn: c2}
	node, srv := signer(t, true), signer(t, true)
	errs := make(chan error, 1)
	var ss *Session
	go func() {
		s, err := Server(st, []byte("exporter"), srv, func(n string) (sig.PublicKey, error) {
			if n != "opnode-1" {
				return sig.PublicKey{}, ErrNotEnrolled
			}
			return node.Public(), nil
		}, false, []byte("params"), 7, 23)
		ss = s
		errs <- err
	}()
	cs, err := Client(ct, []byte("exporter"), node, "opnode-1", srv.Public(), false)
	if err != nil {
		t.Fatal("client:", err)
	}
	if err := <-errs; err != nil {
		t.Fatal("server:", err)
	}
	if ss == nil || cs.Eon != 7 || cs.Epoch != 23 || ss.Eon != 7 || ss.Epoch != 23 {
		t.Fatalf("session metadata: client %d/%d server %+v", cs.Eon, cs.Epoch, ss)
	}
	// all handshake frames carry eon=0 + WireEpoch; Welcome announces the real pair.
	for _, tc := range []struct {
		name string
		ts   []Packet
		typs []MsgType
	}{
		{"client", ct.frames(t), []MsgType{MClientHello, MClientAuth}},
		{"server", st.frames(t), []MsgType{MServerHello, MWelcome}},
	} {
		if len(tc.ts) != len(tc.typs) {
			t.Fatalf("%s: %d frames, want %d", tc.name, len(tc.ts), len(tc.typs))
		}
		for i, p := range tc.ts {
			if p.Type != tc.typs[i] || p.Eon != 0 || p.Epoch != WireEpoch {
				t.Fatalf("%s frame %d: type %d eon %d epoch %d", tc.name, i, p.Type, p.Eon, p.Epoch)
			}
		}
	}
}

func TestAdminFrames(t *testing.T) {
	node, srv := signer(t, true), signer(t, true)
	sid := [8]byte{1, 2, 3}
	msg := AdminReqMsg(sid, 11, AdminRevoke, "opnode-2")
	sg, err := node.Sign(PurposeAdmin, msg)
	if err != nil {
		t.Fatal(err)
	}
	raw := EncodeAdminReq(sid, 11, AdminRevoke, "opnode-2", sg)
	gsid, nonce, op, arg, gsg, err := DecodeAdminReq(raw)
	if err != nil || gsid != sid || nonce != 11 || op != AdminRevoke || arg != "opnode-2" {
		t.Fatalf("decode: %v %x %d %q %q", err, gsid, nonce, op, arg)
	}
	if err := sig.Verify(node.Public(), PurposeAdmin, AdminReqMsg(gsid, nonce, op, arg), gsg, true); err != nil {
		t.Fatal("request signature:", err)
	}
	// tampered arg no longer verifies with the same signature
	bad := DecodeAdminReqMust(t, EncodeAdminReq(sid, 11, AdminRevoke, "opnode-1", sg))
	if err := sig.Verify(node.Public(), PurposeAdmin, AdminReqMsg(bad.sid, bad.nonce, bad.op, bad.arg), bad.sg, true); err == nil {
		t.Fatal("tampered admin request verified")
	}
	// response is signed too
	rbody := []byte(`{"revoked":"opnode-2"}`)
	rmsg := AdminRespMsg(sid, 11, true, "", rbody)
	rsg, err := srv.Sign(PurposeAdminResp, rmsg)
	if err != nil {
		t.Fatal(err)
	}
	renc := EncodeAdminResp(sid, 11, true, "", rbody, rsg)
	rsid, rnonce, ok, errMsg, body, gsg, err := DecodeAdminResp(renc)
	if err != nil || rsid != sid || rnonce != 11 || !ok || errMsg != "" || !bytes.Equal(body, rbody) {
		t.Fatalf("decode response: %v", err)
	}
	if err := sig.Verify(srv.Public(), PurposeAdminResp, AdminRespMsg(rsid, rnonce, ok, errMsg, body), gsg, true); err != nil {
		t.Fatal("response signature:", err)
	}
	// malformed frames refused
	if _, _, _, _, _, err := DecodeAdminReq([]byte("x")); err == nil {
		t.Fatal("short admin request accepted")
	}
	if _, _, _, _, _, _, err := DecodeAdminResp([]byte("x")); err == nil {
		t.Fatal("short admin response accepted")
	}
}

type decodedReq struct {
	sid     [8]byte
	nonce   uint64
	op, arg string
	sg      []byte
}

func DecodeAdminReqMust(t *testing.T, b []byte) decodedReq {
	t.Helper()
	sid, nonce, op, arg, sg, err := DecodeAdminReq(b)
	if err != nil {
		t.Fatal(err)
	}
	return decodedReq{sid, nonce, op, arg, sg}
}

func TestUDP(t *testing.T) {
	var id [8]byte
	rand.Read(id[:])
	var a, b [32]byte
	rand.Read(a[:])
	rand.Read(b[:])
	tx, _ := NewChannel(id, a, b)
	rx, _ := NewChannel(id, b, a)
	hb, _ := tx.Seal(PHeartbeat, []byte("x"))
	ch, _ := tx.Chaff()
	tel, _ := tx.Seal(PTelemetry, bytes.Repeat([]byte{7}, MaxPayload))
	if len(hb) != DatagramSize || len(ch) != DatagramSize || len(tel) != DatagramSize {
		t.Fatal("datagrams are not all the same size")
	}
	if _, err := tx.Seal(PTelemetry, make([]byte, MaxPayload+1)); err == nil {
		t.Fatal("oversize payload accepted")
	}
	if typ, _, err := rx.Open(ch); err != nil || typ != PChaff {
		t.Fatal("chaff:", err)
	}
	if _, _, err := rx.Open(hb); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rx.Open(hb); !errors.Is(err, ErrReplay) {
		t.Fatal("replay accepted:", err)
	}
	if _, p, err := rx.Open(tel); err != nil || len(p) != MaxPayload {
		t.Fatal(err)
	}
	// every bit flip is caught; a flipped counter must not poison the window
	nx, _ := tx.Seal(PHeartbeat, nil)
	for _, i := range []int{0, 9, 15, 16, 200, DatagramSize - 1} {
		bad := append([]byte(nil), nx...)
		bad[i] ^= 1
		if _, _, err := rx.Open(bad); err == nil {
			t.Fatal("flip at", i, "accepted")
		}
	}
	if _, _, err := rx.Open(nx); err != nil {
		t.Fatal("forged counters moved the replay window:", err)
	}
	// out of order inside the window is fine; far too old is not
	var old [][]byte
	for i := 0; i < windowBits+10; i++ {
		d, _ := tx.Seal(PHeartbeat, nil)
		old = append(old, d)
	}
	if _, _, err := rx.Open(old[len(old)-1]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rx.Open(old[len(old)-5]); err != nil {
		t.Fatal("reordered packet refused:", err)
	}
	if _, _, err := rx.Open(old[0]); !errors.Is(err, ErrReplay) {
		t.Fatal("packet from outside the window accepted:", err)
	}
}
