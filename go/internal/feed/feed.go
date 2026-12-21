// Package feed: the public, read-only broadcast side of a Q-SLIMS server.
//
// the spec says logs are hashed in open and cipher versions and the cipher
// version is publicly broadcast. this handler serves exactly that over the
// proxy's HTTP side (http/1.1 and h2):
//
//	GET /qslims/                 index (server key, ledger/canon counts, endpoints)
//	GET /qslims/health           liveness + current canonical MMR size/root
//	GET /qslims/checkpoint       server-signed canonical MMR checkpoint JSON
//	GET /qslims/cipher/<seq>     raw sealed ledger envelope (application/octet-stream)
//
// it never decrypts: only ledger.Cipher (the public sealed bytes) is read, and
// no open/plaintext content, key, or ledger path is ever exposed.
package feed

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"qslims/internal/ledger"
	"qslims/internal/server"
)

// Feed serves the public /qslims/... endpoints. it is safe for concurrent use.
type Feed struct {
	srv *server.Server
	led *ledger.Ledger
}

// New returns a handler for the public broadcast endpoints, backed by the
// server's canonical checkpoint and its ledger's sealed cipher envelopes.
func New(srv *server.Server, led *ledger.Ledger) *Feed {
	return &Feed{srv: srv, led: led}
}

type indexDoc struct {
	Service       string            `json:"service"`
	Version       string            `json:"version"`
	ServerKey     string            `json:"server_key"`
	LedgerEntries uint64            `json:"ledger_entries"`
	CanonLeaves   uint64            `json:"canon_leaves"`
	CanonRoot     string            `json:"canon_root"`
	Endpoints     map[string]string `json:"endpoints"`
}

type healthDoc struct {
	OK            bool   `json:"ok"`
	LedgerEntries uint64 `json:"ledger_entries"`
	CanonLeaves   uint64 `json:"canon_leaves"`
	CanonRoot     string `json:"canon_root"`
	Agreed        bool   `json:"agreed"`
}

func (f *Feed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Cross-Origin-Resource-Policy", "cross-origin")
	if r.Method == http.MethodOptions {
		h.Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
		h.Set("Access-Control-Allow-Headers", "Content-Type")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD, OPTIONS")
		writeJSON(w, r, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	path := r.URL.Path
	switch path {
	case "/qslims", "/qslims/", "/qslims/index":
		cp := f.srv.Checkpoint()
		writeJSON(w, r, http.StatusOK, indexDoc{
			Service:       "qslims-broadcast",
			Version:       "qslims/1",
			ServerKey:     hex.EncodeToString(f.srv.Public().Bytes()),
			LedgerEntries: f.led.Len(),
			CanonLeaves:   cp.Leaves,
			CanonRoot:     cp.Root,
			Endpoints: map[string]string{
				"index":      "/qslims/",
				"health":     "/qslims/health",
				"checkpoint": "/qslims/checkpoint",
				"cipher":     "/qslims/cipher/{seq}",
			},
		})
	case "/qslims/health":
		cp := f.srv.Checkpoint()
		writeJSON(w, r, http.StatusOK, healthDoc{
			OK:            true,
			LedgerEntries: f.led.Len(),
			CanonLeaves:   cp.Leaves,
			CanonRoot:     cp.Root,
			Agreed:        cp.Agreed,
		})
	case "/qslims/checkpoint":
		writeJSON(w, r, http.StatusOK, f.srv.Checkpoint())
	default:
		if strings.HasPrefix(path, "/qslims/cipher/") {
			f.serveCipher(w, r, strings.TrimPrefix(path, "/qslims/cipher/"))
			return
		}
		writeJSON(w, r, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func (f *Feed) serveCipher(w http.ResponseWriter, r *http.Request, raw string) {
	if raw == "" || strings.Contains(raw, "/") {
		writeJSON(w, r, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	seq, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		writeJSON(w, r, http.StatusBadRequest, map[string]string{"error": "bad sequence number"})
		return
	}
	env, err := f.led.Cipher(seq)
	if errors.Is(err, ledger.ErrNoSeq) {
		writeJSON(w, r, http.StatusNotFound, map[string]string{"error": "no such sequence number"})
		return
	}
	if err != nil {
		writeJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "ledger read failed"})
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Length", strconv.Itoa(len(env)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		w.Write(env)
	}
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	b, _ := json.Marshal(v)
	b = append(b, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		w.Write(b)
	}
}
