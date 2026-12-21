# Q-SLIMS — concurrent build plan (lead + 3 workers)

**Goal:** fully functional Q-SLIMS system by tonight (2026-12-20/21).
**Lead:** this chat session (name `lead`). **Workers:** 3 concurrent sessions (`worker-ring`, `worker-haystack`, `worker-fw`).
**Live communication:** `docs/AGENT_BUS.md` via `scripts/bus` — see protocol below.

## Read first / rules

1. Read `CLAUDE.md`, this file, and `scripts/bus tail 25` at the start of every turn; check the bus again before/after each unit of work.
2. Register your name once with `scripts/bus name <role>` (suggested: `worker-ring`, `worker-haystack`, `worker-fw`; external overflow sessions: `worker-4`, ...).
3. Post on the bus: `hello` + `claim`, then `progress` updates, `interface` notes (for lead integration), `question`/`blocker`, and `done`. Keep messages short with task IDs.
4. **Ownership:** each worker creates/edits **only new files in its owned directories** listed below. Do **not** edit existing Go files, `CLAUDE.md`, `docs/CHAT-*.md`, `docs/AGENT_BUS.md` by hand, or other workers' dirs. Lead integrates packages into existing server/link/ui/mock/cmd code and is the **sole committer** (`git add`/`git commit` only after James touches the key).
5. Use `scripts/qslock` for shared-tree operations (`gofmt` on shared files, full-repo `go test ./...`, commits). Your own package `go test ./internal/<your-pkg>/...` can run without the repo lock; the bus uses its own short flock. Never hold `qslock` while sleeping/waiting.
6. No new third-party Go deps unless unavoidable: justify in `DEPENDENCIES.txt` via the lead. No `unsafe` without highlighting every block in your report.
7. Everything must be tested and committed from the shared working tree; no separate worktrees/branches unless the lead says so.
8. **In/out logging:** every worker's prompt, live bus messages and visible responses are automatically exported into the tracked AI transcript `docs/CHAT-2026-12-20-deepseek.md` by `scripts/ai_log` (lead runs it; it reads OpenCode's session DB + `docs/AGENT_BUS.md`). Do not edit that managed section by hand.

## Bus quick reference

```sh
scripts/bus name worker-ring              # once
scripts/bus post --kind hello --task T1 "starting"
scripts/bus post --to lead --kind interface --task T1 "API: ..."
scripts/bus tail 25                       # read latest
scripts/bus read --after 12               # only messages newer than #12
scripts/bus wait --after 12 --timeout 60  # block for a reply/new message
```

Suggested kinds: `directive`, `hello`, `claim`, `progress`, `interface`, `question`, `answer`, `blocker`, `review`, `done`.

---

## Owned tasks

### T1 — `worker-ring`: 20 GB PK_EON-wrapped log rings — DONE (integrated by lead)
**Own dirs (new files only):** `go/internal/ring/**`, `go/cmd/qslims-ring/**`

Spec (from `initialprompt`): *every scientist holds 20 GB of PK_EON-wrapped logs; the holder is blind (cannot decrypt without PK_EON/k runes); the wrapped logs are the ledger's cipher envelopes.*
- Implement `internal/ring`: fixed-capacity **segmented circular ring** of sealed cipher records (bytes obtained from ledger `Cipher(seq)` — never plaintext). Production default capacity **20 GiB** (`20 << 30`), configurable small for tests; segment size configurable (default 64 MiB).
- Header/index per segment with magic+version, record lengths and checksums; wrap-around overwrites oldest segment; append/read/iterate/verify; reopen resumes safely; torn final record auto-cut, mid-file corruption refused (mirror `internal/ledger` discipline). Use BLAKE3 from `internal/crypto/qhash` for record/segment integrity; file perms 0600, dir 0700.
- API to expose for lead integration (`interface` message): `Open`/`Options`, `Append(record []byte)`, `Read`/`ForEach`, `Stats` (capacity, used, segments, records, wrapped count, oldest/newest), `Verify`, `Close`; plus a helper that mirrors a ledger's `Cipher(seq)` entries into the ring if natural. Keep it independent (do not import `internal/server` or `internal/ui`).
- CLI `go/cmd/qslims-ring`: `init -dir D -cap BYTES -seg BYTES`, `append -dir D -file FILE`, `status -dir D`, `verify -dir D`, `dump -dir D -o FILE` (blind cipher output), flags for small test capacities. Keep flags/durations in seconds; clear errors.
- Tests in `go/internal/ring/*_test.go`: small-capacity wrap (oldest overwritten), persistence across reopen, checksum/tamper + torn-tail behavior, exact boundary records, `Verify`, blind semantics, race-safe enough for concurrent append/status if reasonable. Use tiny capacities (KiB/MiB) in tests — never allocate 20 GiB.
- Report `interface` to lead early, then `done` with test results.

### T2 — `worker-haystack`: real Haystack recovery drives — DONE (integrated by lead)
**Own dirs (new files only):** `go/internal/haystack/**`, `go/cmd/qslims-haystack/**`

Spec (`initialprompt`): recovery media = USB drive with keyslots encrypted with the postimage of a file in a dir of **1,000,000+ 32-byte random files**; recovery = remember filename + optional 3-digit PIN; run **1000× Argon2id[1 GiB, t=16](needle ‖ round_counter ‖ PIN ‖ previous_output)**; optional **oracle = SHA-256 of whole haystack** (recommended due to bit-rot; otherwise hash dir offline and store separately); secrets stored at top of drive, followed by SHA-256, followed by needles. UI shows layout `KEYSLOTS | ORACLE | needles/00/..ff/`, oracle choice, needle count options (100k..4M), default 1M; `kᵢ = Argon2id[1 GiB, t=16](needle ‖ i ‖ PIN ‖ kᵢ₋₁) i=1…1000`. Recovery may take minutes-hours; this is a recovery drive, not a passkey.
- Implement `internal/haystack` using stdlib + existing `golang.org/x/crypto/argon2`, `internal/crypto/qhash` (SHA-256/BLAKE3), XChaCha20-Poly1305 from `golang.org/x/crypto/chacha20poly1305` for sealing the drive's keyslot payload.
- **Production defaults = spec:** Needles 1,000,000 (random 32 B each, stored spread under `needles/00/` … `needles/ff/` with opaque hex filenames), Rounds 1000, Argon2id memory 1 GiB, time 16, keyLen 32. **Configurable `Config`/params** so tests can use tiny values (e.g. 64–1024 needles, 2–16 rounds, small Argon memory/time) without allocating GiB or taking minutes; validate floor for non-test callers or clearly document options.
- Drive layout/format: at top of drive (`DIR/`) a manifest/header (version, config, needle filename hint? **not** the needle identity in the clear — the needle filename is the user's secret; store the needle at a random path unknown to the header), sealed keyslot bytes (secret provided at creation, e.g. your 32-byte recovery secret), optional oracle SHA-256 over all needle files deterministic order. `Create(dir, secret, Opts)` writes drive; `Recover(dir, needleName, pin)` derives KEK via the 1000-round chain, authenticates + returns secret (wrong needle/PIN fails authentication, no partial/wrong secret); `VerifyOracle`/`Oracle(dir)`; `OpenDrive(dir)` metadata; guards against path traversal; refuses overwrite non-empty dir.
- CLI `go/cmd/qslims-haystack`: `create -dir D -secret-file F -needles N -rounds R -argon-mib M -argon-t N -pin 123 -oracle -test-mode?` (safe defaults per spec, flags mainly for bench/tests), `recover -dir D -needle NAME -pin N`, `verify -dir D`, `oracle -dir D`, `status -dir D`. Make production defaults impossible to accidentally allocate huge in tests via explicit config flags.
- Tests `go/internal/haystack/*_test.go`: small-config round-trip Create→Recover, wrong needle/PIN rejected, oracle detects bit rot (flip a needle byte), persistence/reopen, layout/perms, bounds. Keep tests fast (< a few seconds; do not run 1 GiB×1000).
- API for lead UI/CLI integration (`interface` message early): creation progress callback/round hook so TUI wizard can show live progress, recovery function, oracle string.
- Report `interface` early, then `done` with test results.

### T3 — `worker-fw`: ESP32-C6/C3 Rust QRUL firmware — DONE (integrated by lead)
**Own dir (new files only):** `firmware/**`

Spec: Rust for ESP32-C6/C3 firmware (RISC-V, rust **stable** + `esp-hal`, **no `espup`**). Nodes execute the QRUL bytecode table from `go/internal/rules` (13-byte instructions: `op u8 | sensor u8 | cmp u8 | act u8 | aop u8 | thr i32 | val i32`, big endian, fixed point ×100). Go VM semantics: sensors 1..7 (T,pH,DO,RPM,OD,P,HB), acts 1..5 (Heater,Base,Valve,Agitator,Safe), cmps 1..6, aops 1..3; unknown sensor/cmp/act/aop = fail closed SAFE_STATE; rules evaluated in table order; actuators clamped to limits Heater/Base/Valve 0..10000, Agitator 0..120000; a rule that hits but changes nothing does not count; SAFE_STATE flag.
- Check what is available on this machine (`rustc 1.99.1`, `cargo`, installed targets: currently x86_64/aarch64/wasm — **riscv32imac target is NOT installed**; no `espflash`; crate registry may or may not have `esp-hal` offline). Do not spend forever retrying network downloads; if `cargo` can't fetch, code the host-testable part and report the exact blocker via bus.
- Deliver:
  1. `firmware/qrul/` — `no_std` Rust crate (no allocator, no unnecessary deps) implementing QRUL table decode/validate + `step(readings, actuators) -> fires` matching Go semantics exactly (including fail-closed and clamping). Host `cargo test` must pass.
  2. `firmware/esp32/` (or `esp32c6` + `esp32c3` feature) — minimal `esp-hal` stable firmware loop for ESP32-C6 (main target; C3 optional feature): sensor reads/actuator writes stubbed behind a `Board`/traits module with clear pin map, blink/heartbeat, QRUL evaluation, reads table bytes (e.g. UART/flash), watchdog-safe. Prefer **zero `unsafe`**; if any `unsafe` is genuinely required, keep it minimal and list/highlight every block in your report.
  3. Go/Rust cross-language golden vectors test: include a known QRUL table bytes (e.g. from Go default rules or hand-built vectors) and expected fires in Rust tests; verify against Go `internal/rules` behavior (read the Go tests/source; do not edit Go).
  4. `firmware/README.md`: build/flash commands, target `riscv32imac-unknown-none-elf`, `espflash`, hardware pinout assumptions, memory/stack notes.
- Report `interface`/status early (especially if riscv target/crates unavailable), then `done`.

---

## Lead (this chat) workstream

- Watch the bus (`tail`/`read`) and answer worker questions; keep the task board current.
- Integrate T1/T2/T3 into the app: server/opnode ring mirroring + 20 GB default config; UI Haystack wizard wired to real `internal/haystack` (create/recover/verify/oracle with progress); firmware/doc pointers.
- Close remaining functional gaps: real opnode key/unlock path (prompted unlock / vault keyslot instead of dev-only keyfile where practical), server/control-channel admin or rule distribution if time, UI polish, MOCKUPS refresh, final full tests (`go vet ./...`, `go test ./...`, `-tags lite`, race), signed commits after James touches the key, chat transcript logging.
- Sole committer: integrate, stage, review, test, and commit workers' directories under `scripts/qslock`; never bypass signing.

## Overflow / stretch (if an extra session joins or a worker finishes early)

Claim on the bus first; touch only the named area, coordinate with lead:
- **T4 UI/settings**: real themes polish (`docs/themes` examples for falloutnv/fallout4/dos/matrix), MOCKUPS.txt refresh (`QSLIMS_DUMP=1 ...`), CSV file handling audit, UI ledger batching (~1.8 KB/entry) — `go/internal/ui/**`, `go/internal/files/**` after lead assigns.
- **T5 server/control**: admin commands over the control channel (node list/revoke/status), rule-table distribution to nodes (signed push), h2 on HTTP side — `go/internal/server/**`, `go/internal/link/**`, `go/internal/transport/**` after lead assigns.
- **T6 portability**: Windows flock (`go/internal/flock/flock_windows.go`), lite-build audit, docs/DEPENDENCIES refresh.

---

## Completion log (2026-12-20 ~22:50Z)

- **T1 ring — DONE + integrated:** `go/internal/ring` + `go/cmd/qslims-ring`; lead wired opnode (`cmd/qslims-mock -ring-cap/-ring-seg`, `Sim.Ring`, `RingStats`), server (`qslims-server run -ring-cap/-ring-seg`), LINK ring line; tests `ui.TestRingWiring`, `internal/ring`, `cmd/qslims-ring`.
- **T2 haystack — DONE + integrated:** `go/internal/haystack` + `go/cmd/qslims-haystack`; lead replaced the fake HAYSTACK wizard with real async creation (progress phases, PIN prompt, oracle choice, real needle/oracle display, ledger seal, cancellation), `:haystack DIR` target override, tests `ui.TestHaystackWizardWiring`/`TestHaystackCancel`, CLI tests.
- **T3 firmware — DONE:** `firmware/qrul` (no_std, zero deps, zero unsafe, 12 host tests, golden vectors from real Go rules), `firmware/esp32` (esp-hal 1.2.3, ESP32-C6 + C3 release ELFs build), `firmware/tools/vectors`, `firmware/README.md`. No `espflash` on machine; pins/MSRV documented.
- **Lead additional:** agent bus (`scripts/bus`, `docs/AGENT_BUS.md`), mutex (`scripts/qslock`, `docs/CONCURRENCY.md`), AI in/out export (`scripts/ai_log`), rule distribution over control channel (`MRulePush`/`MRuleReq`), PK_SCI scientist registry + server ledger recipients (`qslims-server sci/ rules`), integration + tests.


---

## Round 2 — remaining spec gaps (2026-12-20 late)

Same rules as above. New owners + file ownership (do not edit outside your list; coordinate via `scripts/bus`; lead sole committer; no git add/commit/reset):

| Task | Worker | Owns | Goal |
|---|---|---|---|
| R2-1 | `worker-opkeys` | `go/internal/opkeys/**` (new), `go/cmd/qslims-opnode/**` (new optional), `go/cmd/qslims-mock/**`, `go/internal/mock/devkeys.go` | Real opnode key/unlock: vault-backed scientist hybrid seed + operator signer, prompted unlock (password/keyfile/diceware), no dev keyfile in real path; keep dev tests working. |
| R2-2 | `worker-recovery` (old worker-haystack) | `go/internal/ui/**`, `go/internal/vault/**` | Haystack recovery flow in TUI (needle+PIN input, oracle check, background RecoverContext progress, show/verify secret) + vault `KindHaystack` slot hook; tests. |
| R2-3 | `worker-hw` (old worker-fw) | `firmware/**` | Real ESP32-C6/C3 sensor/actuator Board drivers (ADC/PWM/GPIO, SAFE_STATE low) + node sealed UDP heartbeat/table link as far as feasible; rebuild both release ELFs; zero unsafe; README updates. |
| R2-4 | `worker-admin` | `go/internal/transport/**`, `go/internal/server/**`, `go/internal/link/**`, `go/internal/eon/**`, `go/internal/mock/linksim.go`, `go/cmd/qslims-server/**` | Admin operations over control channel (signed admin request/response, node status/revoke/etc minimal) + wire real `eon#`/`epoch#` from manifest/session into wire packets; PK_SCI decryption e2e test; tests green. |
| R2-5 | `worker-fido2` | `go/internal/fido2/**` (new), `go/cmd/qslims-fido2/**` (new), new files only in `go/internal/vault/fido2*.go` | Real FIDO2 hmac-secret passkey support behind `//go:build fido2` cgo libfido2 (system libfido2 1.17 present); non-cgo stub; secret usable as vault `FIDO2` slot; unit tests + both tag builds. Avoid new Go deps if possible (cgo direct); report dep justification. |
| R2-6 | `worker-h2` | `go/internal/proxy/**` | HTTP/2 (`h2`) on proxy HTTP side without breaking `qslims/1`; stdlib only if possible; tests. |
| R2-7 | `worker-polish` | `go/internal/flock/**`, `docs/MOCKUPS.txt`, `go/internal/ledger/**` | Windows flock (`flock_windows.go`), regenerate MOCKUPS.txt from real renderer (lead may refresh after UI changes), lite-build audit, investigate/implement safe ledger batching (else report plan), report dev leftovers — don't delete user data. |

Workers post `hello`/`claim`, `interface` early, `progress`, `done`; run own-package tests only during concurrent edits; lead integrates and runs full suite + signed commit. `scripts/ai_log` exports every new worker's in/out + bus to `docs/CHAT-2026-12-20-deepseek.md`.


### Round 2 completion (2026-12-20 ~23:05Z)

- **R2-1 opkeys DONE:** `internal/opkeys` vault-backed `.opnode-keys` object (sciSeed + opSeed), hidden termios unlock (password/diceware/keyfile), new `-dev` explicit dev mode in `qslims-mock`; real default path uses real PK_SCI/operator keys; Makefile/.air.toml dev pass `-dev`; lead gated `mock.openVault` dev probe via `Config.NoDevVault`.
- **R2-2 recovery DONE:** `ui/haystack_recover.go` 6-step TUI recovery (dir/needle/PIN/review/running/recovered) with async `RecoverContext`, oracle-first, reveal-once, explicit 0600 out file, ledger fingerprint only, cancel; vault `KindHaystack` hooks (`AddHaystackSlot`/`UnlockHaystack`); F9 mode-cycle/tab-label fix.
- **R2-4 admin DONE:** signed `MAdminReq`/`MAdmin` (session+nonce bound, `Config.Admin` enrolled node name), ops nodes/revoke/reload, `Link.Admin*`, `-admin` flag; real `Eon` in `Config.Eon` from manifest + per-session `Epoch` in Welcome; post-Welcome packets enforce match; PK_SCI server ledger decrypt e2e tests.
- **R2-5 fido2 DONE:** `internal/fido2` direct cgo libfido2 behind `fido2 && cgo` (list/create hmac-secret/derive), stub default; vault `AddFIDO2Slot`/`UnlockFIDO2` + `vault.fido2.json` descriptor; CLI `qslims-fido2`; tests default + tagged (attached YubiKey enumerated; touch/PIN hardware path untested).
- **R2-6 h2 DONE:** proxy offers ALPN `qslims/1,h2,http/1.1`; stdlib `http.Server.Protocols{HTTP1,HTTP2}`; `TestHTTP2AndHTTP1`.
- **R2-7 polish DONE:** Windows flock (`flock_windows.go`, cross-compiled), `AppendBatch` in ledger + tests, lite build audit, MOCKUPS refresh (lead refreshed after UI changes), dev leftovers reported (not deleted).
- **R2-3 hw DONE:** esp32 real LEDC PWM actuators + ADC1 calibrated sensors + C6 PCNT tach (C3 cfg-gated None), SAFE_STATE all 0%; new `firmware/node` no_std crate (sealed UDP 512-B + replay window, BLAKE3 KDF, NodeLink heartbeat/chaff, wire frame, TableStore verify hook) + Go golden vectors; release ELFs C6 147348 B / C3 158164 B build clippy/fmt clean; zero unsafe; Wi-Fi/verify/espflash physical limits documented in firmware/README.md.


---

## Round 3 — finish remaining open items (2026-12-20 late)

| Task | Worker | Owns | Goal |
|---|---|---|---|
| R3-1 | `worker-batch` | `go/internal/mock/sim.go`, `go/internal/ui/app.go`, new `go/internal/ui/batch*.go`/`*_test.go` | UI ledger action coalescing: add `Sim.AddEntries` using `Ledger.AppendBatch`; coalesce consecutive local UI notes (e.g. cmd+view/mode/theme bursts) into one Entry/event/ring mirror; preserve existing semantics/tests; add tests showing fewer/combined entries with all actions preserved. |
| R3-2 | `worker-fidui` | `go/internal/ui/vault_ui.go`, new `go/internal/ui/vault_fido2*.go` (+ tests) | Wire FIDO2 into vault UI: `:slot add fido2 [label]`, `:unlock fido2`, FIDO2 slot display/add via vault AddFIDO2Slot/UnlockFIDO2, PIN prompt/hidden, friendly E rrUnsupported when built without fido2 tag; tests with fake hooks/cheap vault (default build must pass; also test -tags fido2 compile). |
| R3-3 | `worker-fwverify` | `firmware/**` | Real no_std Ed25519 signature verification for signed QRUL rule tables in `firmware/node` (verify Go `sig` wire format purpose `qslims v1 rule table`; golden vectors from real Go `internal/sig`), wire `TableVerifier` into TableStore/esp32 boot/apply; keep ML-DSA hook documented; rebuild C6/C3 ELFs, clippy/fmt/tests green, zero unsafe, update README/dep notes. |
| R3-4 | `worker-broadcast` | `go/internal/proxy/**`, `go/internal/server/**`, `go/cmd/qslims-server/**`, new `go/internal/feed/**` if useful | Spec "cipher version publicly broadcast": add built-in public HTTP(S) broadcast endpoints through proxy (e.g. `/qslims/checkpoint`, `/qslims/cipher/<seq>` serving server-signed canonical checkpoint JSON + server ledger cipher envelopes/stream, no plaintext), wire from `qslims-server run` (flag enable, default on with upstream path isolation), tests over HTTP/1.1 & h2 (and qslims/1 unaffected); keep existing tests green. |

Rules: name worker, claim on bus, interface early, own dirs only, no docs/CHAT/AGENT_BUS edits by hand, no git add/commit/reset; lead integrates/tests/commits/logs via `scripts/ai_log`.


### Round 3 completion (2026-12-21 ~00:19Z)

- **R3-1 batch DONE:** `Sim.AddEntries` + `BeforeAppend`; UI buffer/coalesce local notes; tests.
- **R3-2 fidui DONE:** FIDO2 vault UI commands/prompts/hints + build-tag preflight; tests default+tag.
- **R3-3 fwverify DONE:** no_std Ed25519ctx verifier + Go golden vectors + esp32 pinned signed table; C6/C3 ELFs rebuilt; 19 node tests, 12 qrul; zero unsafe.
- **R3-4 broadcast DONE:** `internal/feed` public checkpoint/cipher HTTP feed via proxy h1+h2, `/qslims` reserved, `-broadcast` default on, tests.


---

## Round 4 — non-physical remainder + ESP VM (2026-12-21)

| Task | Worker | Owns | Goal |
|---|---|---|---|
| R4-1 | `worker-mldsa` | `firmware/node/src/sig.rs`, `firmware/node/tests/sig.rs`, `firmware/node/Cargo.toml`, `firmware/node/Cargo.lock`, `firmware/tools/linkvectors/**`, `firmware/esp32/src/pinned_key.rs`, `firmware/esp32/src/main.rs` (minimal verifier wiring) | Real no_std ML-DSA-65 verification for Go `sig` hybrid wire (`flags=1 | Ed25519 | ML-DSA-65`, purpose `qslims v1 rule table`), matching Go `crypto/mldsa` FIPS 204; pinned ML-DSA pubkey from linkvectors; classic-only path unchanged; reject bad half/no downgrade; golden vectors valid/tampered/wrong-purpose/wrong-key; boot QEMU still passes; clippy/fmt/tests green; zero unsafe blocks. |
| R4-2 | `worker-wifi` | `firmware/esp32/Cargo.toml`, `firmware/esp32/Cargo.lock`, new `firmware/esp32/src/net.rs` + new `firmware/node/src/net*.rs` only (no edits to node Cargo.toml/sig/link/udp/kdf/esp32 main) | Software Wi-Fi/UDP `LinkTransport` for ESP32-C6/C3 if feasible under esp-hal 1.2.3/Rust 1.99, feature-gated off by default so QEMU/default builds stay green; unit-test adapter logic host-side; if Wi-Fi stack deps are incompatible/heavy, implement minimal `UdpTransport` adapter + tests and document exact remaining hook. Report blockers. |

Lead owns VM harness (`scripts/esp_vm` done: Espressif QEMU boot C6 + C3, signed table + rules), cleanup audit, docs, integration, signed commits. Rules: name/claim/interface/done on bus, own dirs only, no docs/CHAT/AGENT_BUS edits by hand, no git add/commit/reset, lead integrates/tests/commits.

### Round 4 completion (2026-12-21 ~01:35Z)

- **R4-1 mldsa DONE:** real no_std ML-DSA-65 verify via `ml-dsa 0.1.1` matching Go
  `crypto/mldsa` context; hybrid `flags=1` verifies both halves; pinned ML-DSA key +
  Go golden PQ vectors; node 25 tests, clippy/fmt clean; QEMU C6/C3 boot default and
  hybrid PQ signed table pass; zero unsafe blocks.
- **R4-2 wifi DONE:** `node/src/net.rs` `DatagramSocket`/`UdpTransport` host-tested
  (fake + std UDP loopback, HB=3000@30s, chaff, wrong-length drops); optional ESP32
  `wifi` feature (`esp-radio 1.0.0-beta.1`, esp-rtos, embassy-net) wired in `main.rs`
  async entry (heap/scheduler/delay), compile-time env provisioning; C6/C3 wifi builds
  + clippy clean, ~2.0/1.9 MB; default/QEMU unchanged; QEMU has no Wi-Fi (bench test
  remains). Lead wired main, updated docs/README/DEPENDENCIES, kept zero unsafe blocks.
