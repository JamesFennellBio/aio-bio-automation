# Public cipher broadcast feed

Spec: logs are hashed in open and cipher versions; **the cipher version is
publicly broadcast**. The server's proxy HTTP side (TLS 1.3, ALPN
`qslims/1,h2,http/1.1`) exposes a read-only feed of sealed ledger envelopes and
the server-signed canonical MMR checkpoint. It never decrypts and never serves
open/plaintext bodies or keys.

Enabled by default in `qslims-server run` (`-broadcast=true`). `/qslims` and
`/qslims/*` are reserved before any optional `-upstream` reverse proxy, so an
upstream app can never shadow or receive these paths. `-broadcast=false` still
reserves them (returns 404).

## Endpoints

All support `GET`/`HEAD` (and `OPTIONS` -> 204); other methods return 405.
Response headers include `X-Content-Type-Options: nosniff`,
`Cache-Control: no-store`, `Access-Control-Allow-Origin: *`,
`Cross-Origin-Resource-Policy: cross-origin` plus the proxy's normal HSTS /
CSP / frame / referrer hardening.

| Path | Response |
|---|---|
| `/qslims`, `/qslims/`, `/qslims/index` | JSON index: `service`, `version`, `server_key` (hex), `ledger_entries`, `canon_leaves`, `canon_root`, `endpoints` |
| `/qslims/health` | JSON `{ok, ledger_entries, canon_leaves, canon_root, agreed}` |
| `/qslims/checkpoint` | JSON `transport.Checkpoint` from `server.Checkpoint()`: `leaves`, `root`, `server_sig` (ML-DSA/Ed25519 signature over the canonical checkpoint under purpose `"qslims v1 mmr checkpoint"`), `quorum`, `agreed`, `at` |
| `/qslims/cipher/<seq>` | Exact bytes of `ledger.Cipher(seq)` (sealed `hybrid.Seal` envelope, `application/octet-stream`); `400` malformed seq, `404` out of range/unknown |
| `/qslims/cipher/<seq>` unknown | `404` JSON error |

No endpoint accepts writes, credentials or query filters; nothing reads
`ledger.Open`/plaintext.

## Try it against a real server

```sh
cd go && go build -o /tmp/qslims-server ./cmd/qslims-server
/tmp/qslims-server init -dir /tmp/qslims-srv
/tmp/qslims-server run -dir /tmp/qslims-srv -insecure-dev-eon \
  -listen 127.0.0.1:17443 -udp 127.0.0.1:17444 &

curl -sk https://127.0.0.1:17443/qslims/health
curl -sk https://127.0.0.1:17443/qslims/checkpoint
curl -sk https://127.0.0.1:17443/qslims/cipher/0 -o cipher-0.bin
curl -sk --http2 -o /dev/null -w '%{http_version} %{http_code}\n' \
  https://127.0.0.1:17443/qslims/health     # -> 2 200
```

Verified live 2026-12-21: `/qslims/health` and `/qslims/checkpoint` returned
JSON, `/qslims/cipher/0` returned the 1364-byte sealed `server.start` envelope
over **HTTP/2** (`HTTP/2 200`, full security headers), `/qslims/cipher/99999`
returned `404`, and the server banner reported the public endpoints.

## Tests

- `go/internal/feed/feed_test.go` — handler routes, headers, errors, no plaintext.
- `go/internal/proxy/proxy_test.go` — `/qslims*` reservation vs upstream, broadcast-only mode.
- `go/internal/server/broadcast_e2e_test.go` — TLS e2e over **h2 and HTTP/1.1**:
  checkpoint signature verification, exact cipher bytes vs `ledger.Cipher`,
  no plaintext leak, upstream isolation, `qslims/1` ALPN still works.
- `go/cmd/qslims-server/main_test.go` — real server ledger + feed parity.
