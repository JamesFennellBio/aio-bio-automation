package server_test

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/crypto/sig"
	"qslims/internal/feed"
	"qslims/internal/ledger"
	"qslims/internal/pki"
	"qslims/internal/proxy"
	"qslims/internal/server"
	"qslims/internal/transport"
)

func assertSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	for k, want := range map[string]string{
		"Strict-Transport-Security": "max-age=63072000",
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Referrer-Policy":           "no-referrer",
		"Content-Security-Policy":   "default-src 'self'; frame-ancestors 'none'",
	} {
		if got := h.Get(k); got != want {
			t.Fatalf("header %s = %q, want %q", k, got, want)
		}
	}
}

func assertFeedHeaders(t *testing.T, h http.Header) {
	t.Helper()
	for k, want := range map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"Cache-Control":                "no-store",
		"Access-Control-Allow-Origin":  "*",
		"Cross-Origin-Resource-Policy": "cross-origin",
	} {
		if got := h.Get(k); got != want {
			t.Fatalf("feed header %s = %q, want %q", k, got, want)
		}
	}
}

// TestPublicBroadcastHTTP1AndH2: the server's public cipher broadcast is
// reachable over the proxy's HTTP side with both HTTP/1.1 and h2, serves the
// signed canonical checkpoint + exact ledger.Cipher bytes, never plaintext,
// keeps /qslims/... away from the upstream, and leaves qslims/1 untouched.
func TestPublicBroadcastHTTP1AndH2(t *testing.T) {
	dir := t.TempDir()
	if err := server.Init(dir, "Broadcast Lab", []string{"localhost", "127.0.0.1"}, true); err != nil {
		t.Fatal(err)
	}
	seed, err := server.NewScientistSeed()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := hybrid.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	led, err := ledger.Open(filepath.Join(dir, "ledger"), sk.Public())
	if err != nil {
		t.Fatal(err)
	}
	defer led.Close()
	const secret = "BROADCAST-PLAINTEXT-SECRET-NEVER-ON-THE-WIRE"
	for _, body := range []string{secret, secret + "-2"} {
		if _, err := led.Append(ledger.Entry{Origin: "server", Actor: "system", Kind: "test", Body: []byte(body)}); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := server.Open(server.Config{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	var mu sync.Mutex
	var seen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		io.WriteString(w, "upstream:"+r.URL.Path)
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)

	cert, err := pki.ServerCert(filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := pki.CAPEM(filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	ca, _, err := pki.Pool(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	var nodeHits atomic.Int32
	px := proxy.New(proxy.Config{
		TLS:       transport.ServerTLS(cert),
		Upstream:  u,
		Broadcast: feed.New(srv, led),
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
	go px.Serve(ln)
	defer px.Close()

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

	clients := []struct {
		name      string
		client    *http.Client
		wantMajor int
		wantALPN  string
	}{
		{"h2", clientFor([]string{"h2", "http/1.1"}, true), 2, "h2"},
		{"http1.1", clientFor([]string{"http/1.1"}, false), 1, "http/1.1"},
	}
	for _, cl := range clients {
		t.Run(cl.name, func(t *testing.T) {
			req := func(method, path string) (*http.Response, []byte) {
				t.Helper()
				r, err := http.NewRequest(method, "https://"+ln.Addr().String()+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := cl.client.Do(r)
				if err != nil {
					t.Fatalf("%s %s: %v", method, path, err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(body, []byte(secret)) {
					t.Fatalf("%s %s leaked plaintext", method, path)
				}
				if resp.ProtoMajor != cl.wantMajor {
					t.Fatalf("%s %s proto = %s", method, path, resp.Proto)
				}
				if resp.TLS == nil || resp.TLS.NegotiatedProtocol != cl.wantALPN {
					t.Fatalf("%s %s ALPN = %+v", method, path, resp.TLS)
				}
				assertSecurityHeaders(t, resp.Header)
				return resp, body
			}

			// checkpoint: server-signed canonical MMR checkpoint JSON
			resp, body := req(http.MethodGet, "/qslims/checkpoint")
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
				t.Fatalf("checkpoint: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
			}
			assertFeedHeaders(t, resp.Header)
			var cp transport.Checkpoint
			if err := json.Unmarshal(body, &cp); err != nil {
				t.Fatal(err)
			}
			want := srv.Checkpoint()
			if cp.Leaves != want.Leaves || cp.Root != want.Root || cp.ServerSig != want.ServerSig ||
				cp.Quorum != want.Quorum || cp.Agreed != want.Agreed || !cp.At.Equal(want.At) {
				t.Fatalf("checkpoint = %+v, want %+v", cp, want)
			}
			root, err := hex.DecodeString(cp.Root)
			if err != nil {
				t.Fatal(err)
			}
			sg, err := hex.DecodeString(cp.ServerSig)
			if err != nil {
				t.Fatal(err)
			}
			if err := sig.Verify(srv.Public(), transport.PurposeCkptServer,
				transport.CheckpointMsg(cp.Leaves, root), sg, false); err != nil {
				t.Fatalf("checkpoint signature: %v", err)
			}

			// cipher envelopes: exact ledger.Cipher bytes, octet-stream
			for seq := uint64(0); seq < 2; seq++ {
				resp, body := req(http.MethodGet, "/qslims/cipher/"+strconv.FormatUint(seq, 10))
				if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/octet-stream" {
					t.Fatalf("cipher %d: %d %q", seq, resp.StatusCode, resp.Header.Get("Content-Type"))
				}
				assertFeedHeaders(t, resp.Header)
				wantEnv, err := led.Cipher(seq)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(body, wantEnv) {
					t.Fatalf("cipher %d bytes differ from ledger.Cipher", seq)
				}
			}
			// out of range / malformed
			if resp, _ := req(http.MethodGet, "/qslims/cipher/2"); resp.StatusCode != http.StatusNotFound {
				t.Fatalf("cipher out of range = %d", resp.StatusCode)
			}
			if resp, _ := req(http.MethodGet, "/qslims/cipher/999999"); resp.StatusCode != http.StatusNotFound {
				t.Fatalf("cipher far out of range = %d", resp.StatusCode)
			}
			if resp, _ := req(http.MethodGet, "/qslims/cipher/nope"); resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("cipher malformed = %d", resp.StatusCode)
			}

			// index + health
			resp, body = req(http.MethodGet, "/qslims/")
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" {
				t.Fatalf("index: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
			}
			assertFeedHeaders(t, resp.Header)
			var idx struct {
				Service       string            `json:"service"`
				ServerKey     string            `json:"server_key"`
				LedgerEntries uint64            `json:"ledger_entries"`
				CanonLeaves   uint64            `json:"canon_leaves"`
				Endpoints     map[string]string `json:"endpoints"`
			}
			if err := json.Unmarshal(body, &idx); err != nil {
				t.Fatal(err)
			}
			if idx.Service != "qslims-broadcast" || idx.ServerKey != hex.EncodeToString(srv.Public().Bytes()) ||
				idx.LedgerEntries != 2 || idx.CanonLeaves != want.Leaves ||
				idx.Endpoints["checkpoint"] != "/qslims/checkpoint" || idx.Endpoints["cipher"] != "/qslims/cipher/{seq}" {
				t.Fatalf("index = %+v", idx)
			}
			resp, body = req(http.MethodGet, "/qslims/health")
			if resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(`"ok":true`)) {
				t.Fatalf("health: %d %s", resp.StatusCode, body)
			}
			assertFeedHeaders(t, resp.Header)

			// another path still goes to the upstream with the usual header rewrite
			resp, body = req(http.MethodGet, "/lab/status?x=1")
			if resp.StatusCode != http.StatusOK || string(body) != "upstream:/lab/status" {
				t.Fatalf("upstream response: %d %q", resp.StatusCode, body)
			}
		})
	}

	// qslims/1 node ALPN still works while broadcast is enabled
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

	// the upstream only ever saw non-broadcast paths
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != len(clients) {
		t.Fatalf("upstream saw %v, want %d non-broadcast requests", seen, len(clients))
	}
	for _, p := range seen {
		if strings.HasPrefix(p, "/qslims") || p != "/lab/status" {
			t.Fatalf("upstream saw unexpected path %q", p)
		}
	}
}
