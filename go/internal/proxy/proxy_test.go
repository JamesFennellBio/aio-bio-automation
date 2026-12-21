package proxy

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qslims/internal/pki"
	"qslims/internal/transport"
)

func TestPerIPCapAndHandshakeDeadline(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	pki.Init(dir, "T", []string{"localhost"}, pki.Ed25519)
	cert, _ := pki.ServerCert(dir)
	p := New(Config{TLS: transport.ServerTLS(cert), MaxPerIP: 2, HandshakeTimeout: 300 * time.Millisecond})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go p.Serve(ln)
	defer p.Close()
	// two idle conns that never speak TLS hold both slots
	var held []net.Conn
	for range 2 {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	time.Sleep(50 * time.Millisecond)
	c3, _ := net.Dial("tcp", ln.Addr().String())
	c3.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c3.Read(make([]byte, 1)); err == nil {
		t.Fatal("third conn from one IP was served")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("third conn not closed by the cap")
	}
	// the slow-loris pair is cut at the handshake deadline, freeing the slots
	for _, c := range held {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("idle conn got data")
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("idle conn outlived the handshake deadline")
		}
	}
	// the handshake goroutines may still be returning right after the sockets close
	deadline := time.Now().Add(2 * time.Second)
	p.Stats.Lock()
	for p.Stats.NotPQ < 2 && time.Now().Before(deadline) {
		p.Stats.Unlock()
		time.Sleep(10 * time.Millisecond)
		p.Stats.Lock()
	}
	if p.Stats.Refused != 1 || p.Stats.NotPQ != 2 {
		p.Stats.Unlock()
		t.Fatalf("refused %d, handshake-failed %d", p.Stats.Refused, p.Stats.NotPQ)
	}
	p.Stats.Unlock()
}

func TestHTTP2AndHTTP1(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	if err := pki.Init(dir, "T", []string{"localhost"}, pki.Ed25519); err != nil {
		t.Fatal(err)
	}
	cert, err := pki.ServerCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := pki.CAPEM(dir)
	if err != nil {
		t.Fatal(err)
	}
	ca, _, err := pki.Pool(caPEM)
	if err != nil {
		t.Fatal(err)
	}

	type seenReq struct{ path, xff, forwarded, xfp string }
	var mu sync.Mutex
	var seen []seenReq
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, seenReq{r.URL.Path, r.Header.Get("X-Forwarded-For"),
			r.Header.Get("Forwarded"), r.Header.Get("X-Forwarded-Proto")})
		mu.Unlock()
		w.Header().Set("X-Upstream", "yes")
		io.WriteString(w, "hello "+r.URL.Path)
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)

	var nodeHits atomic.Int32
	p := New(Config{
		TLS:      transport.ServerTLS(cert),
		Upstream: u,
		Node: func(c *tls.Conn, info transport.TLSInfo) {
			nodeHits.Add(1)
			if info.Version != tls.VersionTLS13 || info.Group != tls.X25519MLKEM768 {
				t.Errorf("node TLS info: %+v", info)
			}
			c.Write([]byte("node-ok"))
		},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p.Serve(ln)
	defer p.Close()

	clientFor := func(nextProtos []string, forceH2 bool) *http.Client {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs: ca, ServerName: "localhost",
				MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				CurvePreferences: transport.Groups, NextProtos: nextProtos,
			},
			ForceAttemptHTTP2: forceH2,
		}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}

	get := func(c *http.Client, path string) *http.Response {
		req, err := http.NewRequest("GET", "https://"+ln.Addr().String()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("Forwarded", "for=203.0.113.9")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return resp
	}

	// h2 over TLS
	resp := get(clientFor([]string{"h2", "http/1.1"}, true), "/h2?x=1")
	if resp.ProtoMajor != 2 || resp.Proto != "HTTP/2.0" {
		t.Fatalf("h2 response proto = %q", resp.Proto)
	}
	if resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h2" {
		t.Fatalf("h2 negotiated ALPN = %+v", resp.TLS)
	}
	if body, _ := io.ReadAll(resp.Body); string(body) != "hello /h2" {
		t.Fatalf("h2 body = %q", body)
	}
	resp.Body.Close()

	// http/1.1 still works on the same listener
	resp1 := get(clientFor([]string{"http/1.1"}, false), "/h1")
	if resp1.ProtoMajor != 1 || resp1.Proto != "HTTP/1.1" {
		t.Fatalf("h1 response proto = %q", resp1.Proto)
	}
	if resp1.TLS == nil || resp1.TLS.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("h1 negotiated ALPN = %+v", resp1.TLS)
	}
	if body, _ := io.ReadAll(resp1.Body); string(body) != "hello /h1" {
		t.Fatalf("h1 body = %q", body)
	}
	resp1.Body.Close()

	// qslims/1 node ALPN is unchanged
	nc, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(),
		transport.ClientTLS(ca, "localhost"))
	if err != nil {
		t.Fatal(err)
	}
	if proto := nc.ConnectionState().NegotiatedProtocol; proto != "qslims/1" {
		t.Fatalf("node negotiated ALPN = %q", proto)
	}
	nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if b, err := io.ReadAll(nc); err != nil || string(b) != "node-ok" {
		t.Fatalf("node read = %q, %v", b, err)
	}
	nc.Close()
	if nodeHits.Load() != 1 {
		t.Fatalf("node handler hits = %d", nodeHits.Load())
	}

	for _, r := range []*http.Response{resp, resp1} {
		for k, want := range map[string]string{
			"Strict-Transport-Security": "max-age=63072000",
			"X-Content-Type-Options":    "nosniff",
			"X-Frame-Options":           "DENY",
			"Referrer-Policy":           "no-referrer",
			"Content-Security-Policy":   "default-src 'self'; frame-ancestors 'none'",
		} {
			if got := r.Header.Get(k); got != want {
				t.Fatalf("header %s = %q, want %q", k, got, want)
			}
		}
		if r.Header.Get("X-Upstream") != "yes" {
			t.Fatal("upstream response header missing")
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0].path != "/h2" || seen[1].path != "/h1" {
		t.Fatalf("upstream saw %+v", seen)
	}
	for _, s := range seen {
		if s.xfp != "https" {
			t.Fatalf("X-Forwarded-Proto = %q", s.xfp)
		}
		if s.forwarded != "" {
			t.Fatalf("client Forwarded leaked: %q", s.forwarded)
		}
		if s.xff != "127.0.0.1" && !strings.HasPrefix(s.xff, "127.0.0.1, ") {
			t.Fatalf("X-Forwarded-For = %q", s.xff)
		}
		if strings.Contains(s.xff, "203.0.113.9") {
			t.Fatalf("client X-Forwarded-For leaked: %q", s.xff)
		}
	}

	p.Stats.Lock()
	defer p.Stats.Unlock()
	if p.Stats.HTTP != 2 || p.Stats.Node != 1 {
		t.Fatalf("stats http=%d node=%d", p.Stats.HTTP, p.Stats.Node)
	}
}

// TestBroadcastOnlyAndReservedPaths: the HTTP side starts for Broadcast even
// without an upstream, and /qslims/... is always reserved (never proxied).
func TestBroadcastOnlyAndReservedPaths(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	if err := pki.Init(dir, "T", []string{"localhost"}, pki.Ed25519); err != nil {
		t.Fatal(err)
	}
	cert, err := pki.ServerCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := pki.CAPEM(dir)
	if err != nil {
		t.Fatal(err)
	}
	ca, _, err := pki.Pool(caPEM)
	if err != nil {
		t.Fatal(err)
	}

	client := func() *http.Client {
		tr := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: ca, ServerName: "localhost",
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			CurvePreferences: transport.Groups, NextProtos: []string{"http/1.1"},
		}}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 5 * time.Second}
	}
	get := func(addr, path string) (*http.Response, string) {
		t.Helper()
		resp, err := client().Get("https://" + addr + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// Broadcast only (no upstream): /qslims/... is served, anything else is 404.
	bc := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "builtin:"+r.URL.Path)
	})
	p1 := New(Config{TLS: transport.ServerTLS(cert), Broadcast: bc})
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p1.Serve(ln1)
	resp, body := get(ln1.Addr().String(), "/qslims/checkpoint")
	if resp.StatusCode != http.StatusOK || body != "builtin:/qslims/checkpoint" {
		t.Fatalf("broadcast-only: %d %q", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got != "max-age=63072000" {
		t.Fatalf("HSTS = %q", got)
	}
	if resp, _ := get(ln1.Addr().String(), "/not-builtin"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("no-upstream other path = %d", resp.StatusCode)
	}
	p1.Close()

	// Upstream only (Broadcast nil): /qslims/... stays reserved and is 404.
	var mu sync.Mutex
	var hits []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.Path)
		mu.Unlock()
		io.WriteString(w, "upstream:"+r.URL.Path)
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	p2 := New(Config{TLS: transport.ServerTLS(cert), Upstream: u})
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p2.Serve(ln2)
	defer p2.Close()
	if resp, _ := get(ln2.Addr().String(), "/qslims/checkpoint"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("reserved path status = %d", resp.StatusCode)
	}
	resp, body = get(ln2.Addr().String(), "/ok")
	if resp.StatusCode != http.StatusOK || body != "upstream:/ok" {
		t.Fatalf("upstream path: %d %q", resp.StatusCode, body)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 1 || hits[0] != "/ok" {
		t.Fatalf("upstream hits = %v", hits)
	}
}
