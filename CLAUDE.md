# Q-SLIMS — project memory (compacted log)

Quantum-Safe Laboratory Information Management System. Full spec: `initialprompt`.
Full, uncompacted conversation: `docs/CHATLOG.txt` (regenerated after every Claude
response by the Stop hook in `.claude/settings.json` → `go/cmd/chatlog`).

## Rules James has set (follow every session)
- **Commits are signed** with James's ED25519-SK hardware key: he touches it. Ask
  before committing, say "touch the key", retry if the touch times out. **Never
  bypass signing** (`--no-gpg-sign`, `-c commit.gpgsign=false`, etc.).
- Working branch: `qslims/phase-0-ui` (main is behind). Push only when asked.
- **Minimal dependencies.** Every dep is justified in `DEPENDENCIES.txt` — keep it current.
- **Highlight every `unsafe` block** in responses (none yet: Go uses no `unsafe`, no Rust written).
- Go for PC apps (BubbleTea/LipGloss), Rust for ESP32-C6/C3 firmware (RISC-V, stable + esp-hal, no espup).
- Look: TempleOS parchment + VGA blue + **gold accents**, harsh outlines, lots of
  Unicode, "coder at 2am" not "vibecoded". Boomer mode's look is liked: keep it.
- **Vim keys work in every mode** (hjkl, gg/G, `:`, `/`). Pro view jumps are digits 1–8.
- The **Altar is a separate program** (`cmd/qslims-altar`), never part of the opnode.
- Draw/show the interface before building; James steers live via hot reload.
- Chat log covers only this project's sessions from 2026-12-18 22:23 UTC on.
- **Concurrent sessions (up to 4):** take the repo-wide lease mutex before any
  shared write/commit — `scripts/qslock acquire --wait 300 --ttl 1800 --task "…"`,
  `scripts/qslock release` when done (or `scripts/qslock run --wait 300 -- CMD…`
  for one-shot commands). Lock lives in `.git/qslocks` (never committed, shared
  across worktrees); stale leases expire after TTL. Protocol: `docs/CONCURRENCY.md`.
- **Multi-agent build (lead + workers):** READ `docs/AGENTS.md` for task ownership
  and run `scripts/bus tail 25` at the start of every turn for live messages.
  Register with `scripts/bus name <role>`; post `hello`/`progress`/`interface`/
  `question`/`done`; edit only your owned dirs; lead integrates and is sole
  committer. Live bus file: `docs/AGENT_BUS.md` (`scripts/bus`, own flock lock).

## Layout
```
go/cmd/qslims-mock     opnode TUI: SIMULATED reactors, REAL ledger/rules/files/vault/eon/link/ring
go/cmd/qslims-server   init | enroll | bundle | revoke | nodes | sci | rules | run | ping (proxy + server)
go/cmd/qslims-altar    airgapped Eon Ceremony: ceremony | verify | recover (-ledger)
go/cmd/qslims-ring     20 GiB blind PK_EON ring CLI: init | append | status | verify | dump
go/cmd/qslims-haystack Haystack drive CLI: create | recover | verify | oracle | status
go/cmd/chatlog         builds docs/CHATLOG.txt from ~/.claude session JSONL
go/internal/crypto     qhash (BLAKE3 fast / SHA-256 secure / BLAKE3-KDF), pw (Argon2id 1 GiB t=4;
                       lite: scrypt 2^17), sss (GF(2^8) Shamir + "ᚱ1:" paper runes), hybrid
                       (ML-KEM-768+X25519 KEM, multi-recipient QENV envelopes), sig (Ed25519
                       [+ML-DSA-65], downgrade rejected), diceware (EFF list embedded, pinned)
go/internal/mmr        BLAKE3 MMR, post-order, proofs
go/internal/ledger     append-only sealed records, 2 leaves/entry (open + cipher hash), flock,
                       torn-tail auto-cut, mid-file corruption refused (explicit -salvage)
go/internal/eon        Forge/Recover/manifest (eon-N.public.json: PK_EON + rune SHA-256s)
go/internal/canon      server-sequenced canonical MMR: leaf-pair sequencing, equivocation/gap refusal,
                       persistence (canon/leaves.jsonl), proofs; checkpoints co-signed by opnodes
go/internal/ring       fixed-capacity segmented circular ring of blind PK_EON cipher envelopes
                       (20 GiB default, lazy 64 MiB segments, wrap, torn-tail cut, MirrorLedger)
go/internal/haystack   real Haystack recovery drives: 1M needles, Dal Segno Argon2id chain, oracle,
                       sealed keyslot (spec defaults; small configs for tests)
go/internal/rules      DSL → 13-byte fixed-point bytecode "QRUL" table → VM (fail closed)
go/internal/vault      LUKS-style: MK + 32 keyslots, per-object STREAM XChaCha20-Poly1305
go/internal/files      Store interface: Plain dir | Vaulted (RAM-fs checkout for $EDITOR)
go/internal/flock      one writer per ledger/vault
go/internal/pki        own CA (Ed25519 | ML-DSA-65); nodes PIN it via the join bundle
go/internal/transport  TLS 1.3 + X25519MLKEM768 only; app handshake (2nd ML-KEM+X25519 ⊕ TLS
                       exporter via BLAKE3-KDF, transcript signed both ways); 512-B sealed UDP
                       (ChaCha20-Poly1305, replay window, chaff); framing; Params/Bundle/NodeStatus
go/internal/proxy      front door: PQ-only TLS, per-IP/total caps, handshake deadline, ALPN
                       qslims/1 → server, http/1.1 → optional upstream (ReverseProxy)
go/internal/server     enrolment (nodes.json), sessions, UDP heartbeats → FAULT, chaff
                       replies, signed root reports + agreement, SIGHUP reload
go/internal/link       node side: Dial(bundle, key), Run (heartbeat+chaff), ReportRoot, Status
go/internal/mock       reactor sim + glue (rulesim, filesim, vaultsim, devkeys)
go/internal/ui         TUI: app.go (keys/actions), views*.go, vault_ui.go, actions_real.go
go/internal/tty        /dev/tty + TIOCSPGRP foreground (needed under air)
docs/MOCKUPS.txt       generated screen drawings · docs/themes/ example theme
docs/CONCURRENCY.md    multi-session mutex protocol · scripts/qslock lease-mutex CLI
docs/AGENTS.md         multi-agent build plan: task ownership + interfaces + completion log
docs/AGENT_BUS.md      live append-only agent message bus (scripts/bus)
scripts/ai_log         exports subagent in/out + bus into docs/CHAT-2026-12-20-deepseek.md
firmware/              Rust ESP32-C6/C3 firmware: qrul no_std VM + esp-hal 1.2.3 crate + README
```
Data dir (`-data DIR`; under `make dev` it's `go/tmp`): `ledger/`, `vault/`, `rules.txt`,
`eon/` (drop the Altar's manifest here), `DEV-ONLY-INSECURE-*` keys (mock only).

## Build / test / run
- `make dev` (air hot reload, 140×45 Konsole) · `make test` · `make build` · `make lite` · `make altar-pi`
- `cd go && go vet ./... && go test ./... && go test -tags lite ./... && go test -race ./internal/...`
- Screenshots: `QSLIMS_DUMP=1 QSLIMS_DUMP_W=140 QSLIMS_DUMP_H=45 QSLIMS_DUMP_ANSI=<dir> go test -run TestDump ./internal/ui`,
  then render .ans → PNG (a small PIL script; DejaVu Sans Mono).
- Restarting the dev window: kill konsole/make/air/qslims-mock **by exact PID**
  (a `pkill -f` pattern can match your own shell). Never leave two mocks on one data dir.

## Hard-won gotchas
- Never wrap an already-styled string in another `Render()` → holes in the parchment
  background (`TestNoHolesInTheParchment` catches it). `fit()` an *unstyled* string = hole.
- Rows must be exactly terminal width (`TestFrameIntegrity`); test renderer has no colour,
  so colour-only cursors look "unchanged" in plain-text diffs — use ANSI dumps.
- gofmt-aligned struct fields make blind string replacement silently miss: assert matches.
- bubbletea batches fast keystrokes into one KeyMsg: split runes (done; secret prompt takes it whole).
- `grep` is aliased to ugrep here: a bare `-` pattern waits on stdin (hangs).
- Rules run once per 5 s control period (`mock.Period`), so every actuator change is
  a ledger entry; clamped no-op changes don't count as fires.
- The sim's DO wave swings ±7: tests pin readings instead of assuming R7 fires.
- Argon2id 1 GiB slot ≈ 1.1 s here; scrypt lite ≈ 0.33 s. KDFs run off the UI thread.

## Status (2026-12-20, day 3) — multi-agent build: ring + haystack + firmware + rule distribution
Done (multi-agent, 4 sessions via `scripts/bus` / `docs/AGENTS.md`):
- **T1 ring** (`internal/ring` + `cmd/qslims-ring`): fixed-capacity segmented circular ring
  (20 GiB default lazy; 64 MiB segments; wrap evicts oldest whole segment; BLAKE3-checked
  headers/records; torn-tail cut; `MirrorLedger` only sealed cipher envelopes). Wired into
  opnode (`-ring-cap/-ring-seg`, `DATA/ring`, `Sim.Ring`, LINK ring line) and server run;
  `ui.TestRingWiring`.
- **T2 Haystack** (`internal/haystack` + `cmd/qslims-haystack`): spec-exact defaults (1M×32B
  needles, 1000 rounds, Argon2id 1 GiB t=16 p=4), Dal Segno chain, optional SHA-256 oracle,
  XChaCha20-Poly1305 keyslot with AAD-bound manifest, traversal guards, progress/cancel hooks.
  HAYSTACK TUI wizard now real async creation (PIN prompt, oracle, live phase progress, real
  needle/oracle/fingerprint, ledger seal, cancel); `:haystack DIR` sets target; tests
  `TestHaystackWizardWiring`/`TestHaystackCancel`.
- **T3 firmware** (`firmware/`): `qrul` no_std zero-dep zero-unsafe QRUL VM (12 host tests,
  26 Go-generated golden vectors, exact Go parity); `esp32` esp-hal 1.2.3 firmware builds
  ESP32-C6 (`riscv32imac`) and C3 (`riscv32imc`) release ELFs (pins/README; sensors stubbed;
  5 s watchdog, SAFE_STATE forces outputs low; no espflash installed so not flashed).
- **Rule distribution**: `MRulePush`/`MRuleReq` over control channel; server verifies QRUL +
  opnode-signed table, stores `DIR/rules.qrul`, logs `rule.push`, serves to all nodes; mock
  linksim pushes local tables and applies server tables on UI thread; `TestRuleDistribution`.
- **PK_SCI registry**: `DIR/scientists.json`, `qslims-server sci add/list/rm` (`-keyout`
  generates 32-byte hybrid seed file); server ledger seals to PK_EON + all PK_SCI keys;
  `TestScientists`; `qslims-server rules` prints current distributed table.
- **Agent infra**: `scripts/bus` + `docs/AGENT_BUS.md` live message bus; `scripts/qslock` +
  `docs/CONCURRENCY.md` repo-wide lease mutex; `docs/AGENTS.md` four-session task board;
  `scripts/ai_log` exports every worker's in/out + bus messages into the tracked AI transcript
  `docs/CHAT-2026-12-20-deepseek.md`.
- **Tests:** `go vet`, `go test ./...`, `-tags lite`, race on canon/transport/ledger/server,
  `cargo test` in firmware/qrul (12 passed) and ESP release builds all green. No `unsafe`
  blocks in any Q-SLIMS source (`qrul`/`node` `#![forbid(unsafe_code)]`; `esp32/src/main.rs`
  `#![deny(unsafe_code)]` with one scoped `#[allow(unsafe_code)]` attribute for
  `.flash.appdesc` `link_section` in `app_desc.rs` — attribute only, no unsafe blocks).
Round 2 (all 7 concurrent workers complete; see docs/AGENTS.md):
- **opkeys**: `internal/opkeys` vault-backed `.opnode-keys` (sciSeed+opSeed), hidden termios
  unlock (password/diceware/keyfile), real default `qslims-mock` path + explicit `-dev`
  (Makefile/.air.toml pass `-dev`); `mock.Config.NoDevVault` gates dev vault probe; real
  PK_SCI/operator signers seal ledger (+PK_EON when manifest); tests.
- **haystack recovery**: TUI `:haystack recover [DIR [NEEDLE [PIN]]]` / `r` on HAYSTACK tab —
  6-step flow, oracle-first, async `RecoverContext` progress/cancel, reveal-once, explicit
  0600 O_EXCL out file, ledger fingerprint only (never needle/PIN/secret), RAM wipe; vault
  `AddHaystackSlot`/`UnlockHaystack` + `:haystack link`/`:slot add haystack`; F9 now mode
  cycle, tabs F1–F8 + Settings `9` (header labels fixed).
- **hardware/link**: ESP32-C6/C3 LEDC PWM actuators (GPIO5/6/7/10), ADC1 calibrated sensors
  (GPIO0–4), C6 PCNT tach GPIO18 (C3 RPM unavailable), SAFE_STATE forces all 0%; new no_std
  `firmware/node` crate: exact sealed UDP 512-B frame + replay window, BLAKE3 KDF, NodeLink
  heartbeat/ack/chaff state machine, wire frame + TableStore signed-table verify hook,
  Go golden vectors; `LinkTransport`/TableVerifier hooks + NullTransport today (Wi-Fi/PQ TLS
  not linked; no espflash/board so not flashed; linear calibration defaults).
- **admin/eon**: signed `MAdminReq`/`MAdmin` bound to session+nonce; `Config.Admin` enrolled
  node name; ops nodes/revoke/reload; `Link.Admin*`; `-admin` flag; real `Eon` from manifest
  + per-session `Epoch` in Welcome enforced post-handshake; PK_SCI server ledger decrypt e2e.
- **FIDO2**: `internal/fido2` direct cgo libfido2 behind `fido2 && cgo` (list/create
  hmac-secret/derive), stub default; vault `AddFIDO2Slot`/`UnlockFIDO2` + `vault.fido2.json`;
  CLI `qslims-fido2`; tests both tags; attached YubiKey enumerated (make/derive touch not
  executed). No new Go modules; system libfido2 1.17.0.
- **h2**: proxy ALPN `qslims/1,h2,http/1.1`, stdlib HTTP1+HTTP2 protocols; tests.
- **polish**: Windows flock (`flock_windows.go`), `Ledger.AppendBatch` + tests, lite build
  audit (all cmds OK), MOCKUPS regenerated (13 screens, corrected F-key legend), dev
  leftovers reported (not deleted; `go/tmp` user data untouched).
Round 3 (4 workers, all complete):
- **Ledger batching UI**: `Sim.AddEntries` uses `Ledger.AppendBatch` + `BeforeAppend` order
  hook; UI buffers `m.leaf` local notes and flushes one coalesced `ui.local` entry per
  Update/tick/quit/non-local append (all action lines kept; ring/event parity verified);
  tests `TestUIBatchCoalesce`, `TestSimAddEntries`.
- **FIDO2 vault UI**: `:slot add fido2 [label]` / `:unlock fido2` with hidden PIN prompt,
  async vault `AddFIDO2Slot`/`UnlockFIDO2`, friendly stub hint without `-tags fido2`,
  FIDO2 slots/hints in vault panel; tests default + fido2 tag.
- **ESP signed tables**: `firmware/node/src/sig.rs` real no_std Ed25519ctx verify matching
  Go `sig` wire (purpose `qslims v1 rule table`; ML-DSA flag fails closed), pinned-key
  verifier wired into esp32 boot (`apply_signed`), Go golden vectors + signed default table;
  C6 ELF 211 KB / C3 226 KB; 19 node tests + 12 qrul tests green; deps curve25519-dalek
  4.1.3 + sha2 0.10.9.
- **Public cipher broadcast**: new `internal/feed` HTTP handler (`/qslims/`, `/health`,
  `/checkpoint`, `/cipher/<seq>` raw sealed ledger cipher bytes/no plaintext, safe CORS/
  headers); proxy `Config.Broadcast` reserves `/qslims*` before upstream, HTTP/1.1+h2;
  `qslims-server run -broadcast` default on; e2e tests h1/h2/upstream isolation. Live real-binary smoke
  verified 2026-12-21 over HTTP/2 (health/checkpoint/cipher 1364 B/404/security headers);
  endpoint reference in `docs/BROADCAST.md`.
Round 4 (complete): **virtual ESP32 in Espressif QEMU + non-physical remainder**
- **ESP VM**: `scripts/esp_vm` (also `make esp-vm`) builds `qemu`-feature firmware and
  boots it on `esp32c6` and `esp32c3` machines (ROM + ESP-IDF 2nd-stage bootloader +
  merged 4 MB flash image via espflash 4.7.0): app descriptor `.flash.appdesc`
  (`firmware/esp32/src/app_desc.rs`), signed QRUL table verify, default rules R2/R4/R7
  fire (both chips PASS: QEMU ELF C6 233,868 B / C3 249,380 B; default release ELF
  C6 239,320 B / C3 249,936 B; 59 rule fires in 3 s VM run). QEMU lacks SARADC/LEDC/
  PCNT/Wi-Fi, so `qemu` feature skips blocking ADC eFuse calibration and feeds
  deterministic synthetic probe mV through real conversion/QRUL VM. External dev tools
  (not repo deps): Espressif QEMU 9.2.2 fork in `~/.local/share/qslims/esp-qemu`,
  espflash 4.7.0 in `~/.local/share/qslims/espflash`.
- **ML-DSA-65 verifier**: `node/src/sig.rs` uses RustCrypto `ml-dsa =0.1.1`
  (`default-features=false`, no_std/no-alloc) `verify_with_context` FIPS 204 Algorithm 3
  — exact parity with Go `crypto/mldsa` golden PQ vector. Classic `flags=0` unchanged;
  hybrid `flags=1` exact 3374 B requires BOTH Ed25519ctx + ML-DSA-65; optional strict
  `require_pq`; bad/truncated/unknown flags/wrong keys fail closed. Pinned Ed25519 +
  1952-B ML-DSA-65 keys in `pinned_key.rs`; linkvectors emits `RULE_TABLE_PUB_MLDSA65`,
  `RULE_TABLE_SIG_PQ_WRONG_PURPOSE`, `SIGNED_BODY_GO_PQ`. ESP32 boot uses
  `RuleTableVerifier::new_hybrid`; QEMU also booted hybrid-PQ signed table on both chips.
  Tests: node 25 passed (4 net + 12 link + 9 sig), qrul 12. Deps: `ml-dsa 0.1.1` +
  transitives in `DEPENDENCIES.txt`; no new Go modules.
- **Software Wi-Fi/UDP transport**: `node/src/net.rs` host-tested `DatagramSocket` +
  `UdpTransport` (`LinkTransport`), `TransportStats`, wrong-length/oversized/empty drops
  fail closed; 4 tests incl fake socket + real std UDP loopback (heartbeat/ack, HB=3000
  at 30 s, chaff, replay, 511/600/0-byte drops). ESP32 optional `wifi` feature (OFF by
  default; `esp-radio 1.0.0-beta.1` + esp-rtos 0.4.0 + embassy-net DHCPv4/UDP; rc.0 needs
  Rust 1.100/esp-hal 1.3) in `esp32/src/net.rs`, wired in `main.rs` via cfg-gated async
  entry (128 KiB heap, TIMG1/FROM_CPU_INTR0 scheduler, `net::delay_ms().await`) and
  compile-time provisioning env `QSLIMS_WIFI_SSID/PASS/SERVER/PORT` (no hardcoded
  secrets). `cargo build --release --locked --features esp32c6,wifi` and C3 wifi build
  green (~2.0 MB / 1.9 MB); clippy -D warnings clean both chips; QEMU/default unaffected.
  QEMU has no Wi-Fi model; physical association/DHCP/heartbeat/R9/chaff/reconnect bench
  test still needed. Option deps documented in `DEPENDENCIES.txt`.
- **Live broadcast smoke + docs**: real server over HTTP/2 verified `/qslims/health`,
  `/checkpoint`, `/cipher/0` (1364 B sealed bytes), `/cipher/99999` 404, security headers;
  endpoints documented in `docs/BROADCAST.md`.
- **Dev leftovers**: cleaned `go/tmp/server-dev`, `go/tmp/link-opnode-2.*`,
  `go/tmp/bin/qslims-server`, `go/tmp/build-errors.log`; kept
  `files.plaintext-imported-*` + corrupt ledger snapshot for James to review.
- **Still open (hardware/bench/physical-only)**: physical Wi-Fi association/DHCP/UDP
  heartbeat/R9/chaff/reconnect on ESP32 boards + flash/bench ADC calibration; physical
  FIDO2 make/derive touch/PIN test; full app-level PQ TLS 1.3 + ML-KEM/X25519 handshake
  and control channel link into firmware (software, not yet implemented); review/delete
  retained dev data (`go/tmp/files.plaintext-imported-*`, `ledger.qlog.corrupt-*`).

Previous day-3 detail:
Done:
- **Canonical shared MMR** (`internal/canon`, `DIR/canon/leaves.jsonl`): the server sequences
  every opnode's ledger leaf pairs (open hash + cipher hash) in arrival order into ONE
  BLAKE3 MMR. `Submit` is idempotent across reconnects, refuses sequence gaps, and treats
  a different hash for an already-sequenced (node, seq) as **equivocation** → `node.fault`
  + connection dropped. `canon/cosigns.jsonl` persists checkpoint co-signatures.
- **Wire** (`transport`): new control frames `MLeafSubmit` (signed leaf-pair batch),
  `MCkptReq` (fetch server-signed checkpoint), `MCoSign` (node co-signs leaves‖root).
  Checkpoint quorum: `server.Config.Quorum` / `-quorum N`; 0 = all currently online nodes
  (min 1). `server.Checkpoint()`/`link.Checkpoint()`/`link.CoSign()`/`link.SubmitLeaves()`.
  Node co-signs only after verifying the server's signature against the pinned identity.
  Server ledger gets `mmr.agreed` when quorum is reached; status rows gain `canon_next`
  and `ckpt_signed`. `qslims-server run` banner shows canon root/quorum; `ping` prints it.
- **Wire packet layout** (`transport/wire.go`): every control frame is now
  `sendertype u8 ‖ msgtype u8 ‖ msglen u32 ‖ msg[msglen] ‖ checksum[32] ‖ epoch# u64 ‖ eon# u32`
  (big-endian). Checksum = BLAKE3-256 over domain-separated all fields. `Packet` carries
  Sender/Type/Body/Epoch/Eon; `WritePacket`/`ReadPacket`; `ReadPacket` rejects tamper,
  truncation and sender > SenderAltar. Handshake/link/server enforce sender type
  (node vs server). Defaults `WireEpoch=1`, `WireEon=0` (eon field ready to be wired
  from the manifest later); UDP datagrams remain the ChaCha20-Poly1305 sealed envelope.
- **LINK tab**: shows `mmr  server-sequenced MMR N leaves · root … · co-signed x/y ✓`
  and `· co-signed ✓` per node row; mock linksim submits local ledger leaf pairs and
  auto co-signs checkpoints. Bottom text no longer says "(next)".
- **Tests**: `internal/canon/canon_test.go` (sequence/order, persistence, proofs,
  idempotence, equivocation, gap, torn tail); `transport.TestWirePacket` (layout/tamper/
  truncation); `server.TestCanonCoSign` (2-node e2e: sequencing, server sig, 1/2→2/2
  quorum, mmr.agreed event, new checkpoint invalidates old cosigns, equivocation fault);
  `ui.TestLinkWire` waits for checkpoint agreement and checks new LINK strings.
  `go vet ./...`, `go test ./...`, `go test -tags lite ./...`, race on
  canon/transport/ledger/server all green. No `unsafe` blocks.
Next: FIDO2 passkeys, hardware integration, MOCKUPS refresh; later list below.

## Status (2026-12-19, end of day 2) — phase 3 b787d1e + LINK view fe4114d, signed & pushed
LINK tab (9th, before SETTINGS; Boomer grid now 2×5): real link via mock/linksim.go
(goroutine, backoff reconnect, ⏎ = reconnect now, events → ledger via Tick as "☍ link").
Opnode joins if DATA/link/*.join.json + DATA/link/node.key exist (or -join/-nodekey).
Footer shows real RTT/PQ/chaff ↑↓ when joined, "⛓ local only · ♡ not joined" otherwise.
Dev server: go/tmp/server-dev (run: go/tmp/bin/qslims-server run -dir go/tmp/server-dev
-listen 127.0.0.1:17443 -udp 127.0.0.1:17444 -insecure-dev-eon); kill it by exact PID.

Phase 3: PKI, PQ TLS, app handshake, sealed UDP + chaff, proxy, server,
link, qslims-server CLI; e2e test (2 nodes, FAULT/recover, root divergence, refusals,
HTTP side) + real-binary smoke test. Server events → server ledger sealed to PK_EON
(DIR/eon/ manifest, else refuses unless -insecure-dev-eon). Not yet: MMR co-signing,
20 GB log rings, admin over the control channel, h2 on the HTTP side.

## Status (2026-12-18, end of day 1) — 6 signed commits on qslims/phase-0-ui
Done: phase 0 UI + mockups + hot reload; phase 1 crypto core + ledger; gold parchment
theme + visible 5-stage mode switch; Altar program (real ceremony, verify, recover,
airgap refusal); vim keys everywhere; real rules (compile/VM/signed push/ledger);
real files (CRUD, $EDITOR, content sealed into ledger); EON tab = published manifest,
ledger sealed to its PK_EON (verified end to end with 3-of-5 runes); vault with 32
keyslots (password/diceware/keyfile; FIDO2/haystack/recovery kinds reserved), :lock/
:unlock/:slot; ledger/vault single-writer locks + ledger salvage.

Open items:
- J/K "not moving in Boomer": not reproducible on current build (tests + real binary
  move the cursor); likely the stale pre-restart window. Re-check if James reports again.
- Dev data: `go/tmp/files.plaintext-imported-*` (James to check & delete);
  `go/tmp/ledger/ledger.qlog.corrupt-*` holds 120 KB cut by salvage (two-writer incident).
- Dev leftovers: go/tmp/server-dev (dev server dir), go/tmp/link-opnode-2.* (demo node
  key + bundle: delete), go/tmp/bin/qslims-server.
- CLAUDE.md said "not yet committed" inside fe4114d: fixed in the wrap-up commit.
- Next: server-sequenced MMR co-signed
  by opnodes, 20 GB PK_EON-wrapped log rings per scientist.
- Later: ESP32-C6 Rust firmware running the QRUL table (list every `unsafe`), FIDO2
  (build tag, cgo), haystack drives (1M needles, 1000× Argon2id 1 GiB t=16, oracle NOTE),
  real opnode binary (prompted unlock instead of dev keyfile), batching UI ledger entries
  (~1.8 KB each), MOCKUPS.txt refresh, Windows flock.
