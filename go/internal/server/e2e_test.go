package server_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"qslims/internal/crypto/sig"
	"qslims/internal/link"
	"qslims/internal/pki"
	"qslims/internal/proxy"
	"qslims/internal/server"
	"qslims/internal/transport"
)

type events struct {
	mu sync.Mutex
	l  []string
}

func (e *events) add(k, t string) { e.mu.Lock(); e.l = append(e.l, k+" "+t); e.mu.Unlock() }
func (e *events) has(s string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, x := range e.l {
		if strings.Contains(x, s) {
			return true
		}
	}
	return false
}

func nodeKey(t *testing.T) *sig.Signer {
	seed := make([]byte, sig.SeedSize)
	rand.Read(seed)
	s, _ := sig.FromSeed(seed, true)
	return s
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatal("timed out waiting for", what)
}

func state(srv *server.Server, name string) transport.NodeStatus {
	for _, s := range srv.Status() {
		if s.Name == name {
			return s
		}
	}
	return transport.NodeStatus{}
}

func TestEndToEnd(t *testing.T) {
	dir := t.TempDir()
	if err := server.Init(dir, "Test Lab", []string{"localhost", "127.0.0.1"}, true); err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ev := &events{}
	srv, err := server.Open(server.Config{Dir: dir, UDPPort: uint16(pc.LocalAddr().(*net.UDPAddr).Port),
		Heartbeat: 25 * time.Millisecond, Timeout: 300 * time.Millisecond, ChaffPct: 30, RequirePQ: true, Event: ev.add})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.ServeUDP(pc)
	go srv.Monitor()

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "upstream saw proto="+r.Header.Get("X-Forwarded-Proto")+" for="+r.Header.Get("X-Forwarded-For"))
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	cert, err := pki.ServerCert(filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	px := proxy.New(proxy.Config{TLS: transport.ServerTLS(cert), Node: srv.HandleNode, Upstream: u})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go px.Serve(ln)
	defer px.Close()

	k1, k2 := nodeKey(t), nodeKey(t)
	for n, k := range map[string]*sig.Signer{"opnode-1": k1, "opnode-2": k2} {
		if err := srv.Enroll(n, k.Public(), false); err != nil {
			t.Fatal(err)
		}
	}
	bundle := func(name string) transport.Bundle {
		b, err := srv.Bundle("Test Lab", name, ln.Addr().String(), "localhost", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l1, err := link.Dial(ctx, bundle("opnode-1"), k1)
	if err != nil {
		t.Fatal("dial 1:", err)
	}
	l2, err := link.Dial(ctx, bundle("opnode-2"), k2)
	if err != nil {
		t.Fatal("dial 2:", err)
	}
	go l1.Run(ctx)
	go l2.Run(ctx)

	// ── both online, PQ all the way ────────────────────────────────────────
	waitFor(t, "heartbeats", func() bool { return l1.Acks.Load() > 40 && l2.Acks.Load() > 40 })
	for _, n := range []string{"opnode-1", "opnode-2"} {
		s := state(srv, n)
		if s.State != "online" || !s.PQSig || !strings.Contains(s.TLS, "X25519MLKEM768") || !strings.Contains(s.TLS, "ML-DSA") {
			t.Fatalf("%s: %+v", n, s)
		}
		if s.Bad != 0 {
			t.Fatalf("%s: %d bad datagrams on a clean link", n, s.Bad)
		}
	}
	if rtt, ok := l1.RTT(); !ok || rtt <= 0 || rtt > time.Second {
		t.Fatal("rtt", rtt, ok)
	}
	t.Logf("link: %v · server ML-DSA %v · params %+v", l1.TLS, l1.PQSig, l1.Params)

	// ── chaff share ≈ 30 % in both directions ──────────────────────────────
	time.Sleep(time.Second)
	var real, chaff uint64
	for _, s := range srv.Status() {
		real += s.Real
		chaff += s.Chaff
	}
	share := float64(chaff) / float64(real+chaff)
	down := float64(l1.ChaffIn.Load()+l2.ChaffIn.Load()) / float64(l1.ChaffIn.Load()+l2.ChaffIn.Load()+l1.Acks.Load()+l2.Acks.Load())
	t.Logf("chaff up %.1f%% of %d · down %.1f%%", share*100, real+chaff, down*100)
	if share < 0.2 || share > 0.4 || down < 0.2 || down > 0.4 {
		t.Fatalf("chaff share up %.2f down %.2f, want ≈0.30", share, down)
	}

	// ── signed roots: agree, then diverge ──────────────────────────────────
	var ra, rb [32]byte
	rand.Read(ra[:])
	rand.Read(rb[:])
	l1.ReportRoot(7, ra)
	l2.ReportRoot(7, ra)
	if !state(srv, "opnode-1").RootAgree || !state(srv, "opnode-2").RootAgree {
		t.Fatal("identical roots not in agreement")
	}
	l2.ReportRoot(7, rb)
	if state(srv, "opnode-1").RootAgree || state(srv, "opnode-2").RootAgree {
		t.Fatal("divergent roots shown as agreeing")
	}
	st, err := l1.Status()
	if err != nil || len(st) != 2 {
		t.Fatal("status over the control channel:", err, st)
	}

	// ── heartbeat silence → FAULT → recovery ───────────────────────────────
	l2.Quiet(true)
	waitFor(t, "FAULT", func() bool { return state(srv, "opnode-2").State == "FAULT" })
	if !ev.has("opnode-2: heartbeat lost") {
		t.Fatal("no fault event")
	}
	l2.Quiet(false)
	waitFor(t, "recovery", func() bool { return state(srv, "opnode-2").State == "online" })
	if !ev.has("opnode-2: heartbeat back") {
		t.Fatal("no recovery event")
	}

	// ── crash vs goodbye ───────────────────────────────────────────────────
	l1.Drop()
	waitFor(t, "link lost", func() bool { return state(srv, "opnode-1").Why == "link lost" })
	l2.Close()
	waitFor(t, "goodbye", func() bool { return state(srv, "opnode-2").State == "offline" })

	// ── refusals ───────────────────────────────────────────────────────────
	if _, err := link.Dial(ctx, bundle("opnode-1"), nodeKey(t)); err == nil {
		t.Fatal("a node with the wrong key got in")
	}
	srv.Revoke("opnode-2")
	b2 := bundle("opnode-1")
	b2.Node = "opnode-2"
	if _, err := link.Dial(ctx, b2, k2); err == nil {
		t.Fatal("revoked node got in")
	}
	if !ev.has("node.refused") {
		t.Fatal("refusals not logged")
	}

	// ── HTTP side of the proxy: PQ TLS, headers rewritten ──────────────────
	pool, _, _ := pki.Pool(b2.CA)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: transport.ClientTLS(pool, "localhost")}}
	hc.Transport.(*http.Transport).TLSClientConfig.NextProtos = []string{"http/1.1"}
	req, _ := http.NewRequest("GET", "https://"+ln.Addr().String()+"/", nil)
	req.Header.Set("X-Forwarded-For", "6.6.6.6")
	req.Header.Set("X-Forwarded-Proto", "gopher")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal("http via proxy:", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "proto=https") || strings.Contains(string(body), "6.6.6.6") || resp.Header.Get("Strict-Transport-Security") == "" {
		t.Fatalf("proxy http: %q %v", body, resp.Header)
	}
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatal("http side not PQ")
	}
	t.Logf("http: %s", body)
}
