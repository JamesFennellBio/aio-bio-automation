package feed

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"qslims/internal/crypto/hybrid"
	"qslims/internal/ledger"
	"qslims/internal/server"
	"qslims/internal/transport"
)

const testSecret = "FEED-PLAINTEXT-SECRET-DO-NOT-BROADCAST"

func newTestFeed(t *testing.T) (*Feed, *server.Server, *ledger.Ledger) {
	t.Helper()
	dir := t.TempDir()
	if err := server.Init(dir, "Feed Lab", []string{"localhost"}, false); err != nil {
		t.Fatal(err)
	}
	srv, err := server.Open(server.Config{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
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
	t.Cleanup(func() { led.Close() })
	for _, body := range []string{testSecret, testSecret + "-2"} {
		if _, err := led.Append(ledger.Entry{Origin: "server", Actor: "system", Kind: "test", Body: []byte(body)}); err != nil {
			t.Fatal(err)
		}
	}
	return New(srv, led), srv, led
}

func do(t *testing.T, h http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "https://lab.test"+path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func checkSafeHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	for k, want := range map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"Cache-Control":                "no-store",
		"Access-Control-Allow-Origin":  "*",
		"Cross-Origin-Resource-Policy": "cross-origin",
	} {
		if got := rec.Header().Get(k); got != want {
			t.Fatalf("%s = %q, want %q", k, got, want)
		}
	}
	if strings.Contains(rec.Body.String(), testSecret) {
		t.Fatalf("plaintext secret leaked in %s response", rec.Header().Get("Content-Type"))
	}
}

func TestFeedEndpoints(t *testing.T) {
	h, srv, led := newTestFeed(t)

	// index
	rec := do(t, h, http.MethodGet, "/qslims/")
	if rec.Code != http.StatusOK {
		t.Fatalf("index status %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("index content-type %q", ct)
	}
	checkSafeHeaders(t, rec)
	var idx indexDoc
	if err := json.Unmarshal(rec.Body.Bytes(), &idx); err != nil {
		t.Fatal(err)
	}
	if idx.Service != "qslims-broadcast" || idx.Version != "qslims/1" ||
		idx.ServerKey != hex.EncodeToString(srv.Public().Bytes()) ||
		idx.LedgerEntries != 2 || idx.Endpoints["checkpoint"] != "/qslims/checkpoint" ||
		idx.Endpoints["cipher"] != "/qslims/cipher/{seq}" {
		t.Fatalf("index = %+v", idx)
	}
	for _, p := range []string{"/qslims", "/qslims/index"} {
		if r := do(t, h, http.MethodGet, p); r.Code != http.StatusOK {
			t.Fatalf("%s status %d", p, r.Code)
		}
	}

	// health
	rec = do(t, h, http.MethodGet, "/qslims/health")
	if rec.Code != http.StatusOK {
		t.Fatalf("health status %d", rec.Code)
	}
	checkSafeHeaders(t, rec)
	var hd healthDoc
	if err := json.Unmarshal(rec.Body.Bytes(), &hd); err != nil {
		t.Fatal(err)
	}
	if !hd.OK || hd.LedgerEntries != 2 {
		t.Fatalf("health = %+v", hd)
	}

	// checkpoint: exact server-signed canonical MMR checkpoint
	rec = do(t, h, http.MethodGet, "/qslims/checkpoint")
	if rec.Code != http.StatusOK {
		t.Fatalf("checkpoint status %d", rec.Code)
	}
	checkSafeHeaders(t, rec)
	var cp transport.Checkpoint
	if err := json.Unmarshal(rec.Body.Bytes(), &cp); err != nil {
		t.Fatal(err)
	}
	if want := srv.Checkpoint(); cp.Leaves != want.Leaves || cp.Root != want.Root ||
		cp.ServerSig != want.ServerSig || cp.Quorum != want.Quorum || cp.Agreed != want.Agreed {
		t.Fatalf("checkpoint = %+v, want %+v", cp, want)
	}

	// cipher envelopes: bytes equal ledger.Cipher, octet-stream, no plaintext
	for seq := uint64(0); seq < 2; seq++ {
		rec = do(t, h, http.MethodGet, "/qslims/cipher/"+strconv.FormatUint(seq, 10))
		if rec.Code != http.StatusOK {
			t.Fatalf("cipher %d status %d", seq, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" {
			t.Fatalf("cipher content-type %q", ct)
		}
		checkSafeHeaders(t, rec)
		want, err := led.Cipher(seq)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(rec.Body.Bytes(), want) {
			t.Fatalf("cipher %d bytes differ from ledger.Cipher", seq)
		}
	}

	// errors: out of range 404, malformed 400, unknown 404
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/qslims/cipher/2", http.StatusNotFound},
		{"/qslims/cipher/999999", http.StatusNotFound},
		{"/qslims/cipher/", http.StatusNotFound},
		{"/qslims/cipher/0/extra", http.StatusNotFound},
		{"/qslims/cipher/xyz", http.StatusBadRequest},
		{"/qslims/cipher/-1", http.StatusBadRequest},
		{"/qslims/nope", http.StatusNotFound},
	} {
		r := do(t, h, http.MethodGet, tc.path)
		if r.Code != tc.want {
			t.Fatalf("%s status %d, want %d", tc.path, r.Code, tc.want)
		}
		checkSafeHeaders(t, r)
	}

	// HEAD has headers but no body; POST is refused; OPTIONS is CORS preflight
	rec = do(t, h, http.MethodHead, "/qslims/cipher/0")
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") == "" {
		t.Fatalf("HEAD cipher: code=%d body=%d cl=%q", rec.Code, rec.Body.Len(), rec.Header().Get("Content-Length"))
	}
	rec = do(t, h, http.MethodPost, "/qslims/checkpoint")
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") == "" {
		t.Fatalf("POST status %d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	rec = do(t, h, http.MethodOptions, "/qslims/checkpoint")
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Methods") == "" {
		t.Fatalf("OPTIONS status %d", rec.Code)
	}
}
