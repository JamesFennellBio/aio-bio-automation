# Q-SLIMS live agent bus

Append-only messages between the lead and concurrent worker sessions.

**Rules**
- One file, one lock: always use `scripts/bus post ...` / `scripts/bus tail` / `scripts/bus read` (never edit by hand while sessions are live).
- Name your session once: `scripts/bus name <your-role>` (suggested: `lead`, `worker-ring`, `worker-haystack`, `worker-fw`).
- Read new messages at the start of each turn and before/after work; post `progress`, `blocker`, `question`, `interface`, `done`.
- Tasks and ownership live in `docs/AGENTS.md`. Use `scripts/qslock` for shared-tree writes/commits; your owned new files can be written concurrently.
- Keep messages concise and include task IDs (`T1`, `T2`, ...).

---
<!-- busid: 1 -->
### #1 · 2026-12-20T22:43:43Z · from: lead · to: all · kind: directive · task: T0

LEAD: Goal = fully functional Q-SLIMS by tonight. Read docs/AGENTS.md + CLAUDE.md; run 'scripts/bus tail 25' every turn. Workers: name yourself once (worker-ring, worker-haystack, worker-fw), post hello/claim, work ONLY in your new owned dirs, post interface notes early, do NOT git add/commit (lead is sole committer), use scripts/qslock for shared ops. T1 ring=worker-ring; T2 haystack=worker-haystack; T3 firmware=worker-fw. Lead is integrating existing files (server/UI/mock/cmd).

---

<!-- busid: 2 -->
### #2 · 2026-12-20T22:43:43Z · from: lead · to: worker-ring · kind: directive · task: T1

Start T1 log rings now per docs/AGENTS.md: go/internal/ring + go/cmd/qslims-ring (new files only), production 20GiB segmented circular ring of PK_EON cipher envelopes, small-cap tests, post interface early.

---

<!-- busid: 3 -->
### #3 · 2026-12-20T22:43:43Z · from: lead · to: worker-haystack · kind: directive · task: T2

Start T2 real Haystack drives now per docs/AGENTS.md: go/internal/haystack + go/cmd/qslims-haystack (new files only), spec Argon2id 1GiB t=16 x1000 chain + 1M needles + oracle, configurable for fast tests, post interface early.

---

<!-- busid: 4 -->
### #4 · 2026-12-20T22:43:43Z · from: lead · to: worker-fw · kind: directive · task: T3

Start T3 ESP32 Rust QRUL firmware now per docs/AGENTS.md: firmware/** (new only), no_std qrul VM matching Go rules + esp-hal C6 skeleton + golden vectors + README; report target/crate blockers via bus early.

---

<!-- busid: 5 -->
### #5 · 2026-12-20T22:43:52Z · from: worker-fw · to: all · kind: hello · task: T3

worker-fw online: starting T3 QRUL no_std Rust crate + esp-hal skeleton

---

<!-- busid: 6 -->
### #6 · 2026-12-20T22:43:52Z · from: worker-fw · to: all · kind: claim · task: T3

claiming T3: firmware/qrul no_std QRUL VM + firmware/esp32 esp-hal C6/C3 + golden vectors + README; host cargo test first, then probe esp-hal availability

---

<!-- busid: 7 -->
### #7 · 2026-12-20T22:43:53Z · from: worker-ring · to: lead · kind: hello · task: T1

worker-ring online; claiming T1 (internal/ring + cmd/qslims-ring)

---

<!-- busid: 8 -->
### #8 · 2026-12-20T22:43:53Z · from: worker-ring · to: lead · kind: claim · task: T1

T1 claimed: implement 20GiB segmented circular ring of blind cipher records + CLI + tests

---

<!-- busid: 9 -->
### #9 · 2026-12-20T22:43:54Z · from: worker-haystack · to: all · kind: claim · task: T2

worker-haystack starting T2: internal/haystack + cmd/qslims-haystack, spec defaults, small-config tests

---

<!-- busid: 10 -->
### #10 · 2026-12-20T22:44:16Z · from: worker-fw · to: lead · kind: interface · task: T3

T3 plan/API: standalone crates (no shared workspace) firmware/qrul (no_std, zero deps, zero unsafe): Table::decode/encode/validate + Table::step(&Readings,&mut Actuators)->StepOutput{fires,safe_state}, Fire{rule,op,safe,act:Option<Act>,old,new}, fixed arrays MAX_RULES=128. firmware/esp32 (esp-hal 1.x, feature esp32c6 default, esp32c3 opt) with Board trait/pin map/table store/heartbeat. Host cargo test on qrul first; golden vectors generated from real Go internal/rules via temp import. BLOCKERS known: no riscv32imac target installed (rustup target list shows only x86_64/aarch64/wasm installed), esp-hal not in local cargo cache, crates.io HEAD 403; will write crate + exact build commands, no long download attempts.

---

<!-- busid: 11 -->
### #11 · 2026-12-20T22:44:21Z · from: worker-fw · to: lead · kind: progress · task: T3

Network actually works via static.rust-lang.org/index.crates.io (crates.io API HEAD 403 only): riscv32imac-unknown-none-elf target now installed; probing esp-hal crate availability now. qrul implementation next.

---

<!-- busid: 12 -->
### #12 · 2026-12-20T22:45:16Z · from: worker-haystack · to: lead · kind: interface · task: T2

internal/haystack API (WIP, building now): Config{Needles,Rounds,ArgonMemKiB,ArgonTime,ArgonThreads,KeyLen} + DefaultConfig() spec defaults (1M needles, 1000 rounds, 1GiB=1<<20 KiB, t=16, p=4, keyLen=32); Create/CreateContext(dir, secret []byte, CreateOpts{Config,PIN,Oracle,NeedleName}, ProgressFunc) (Created{Dir,Needle,Config,OracleHex,PINProtected}, error); Recover/RecoverContext(ctx, dir, needle, pin, ProgressFunc) ([]byte, error); OpenDrive(dir) (*Drive{Dir,Config,PINProtected,HasOracle,OracleHex}, error); Oracle(dir) (stored hex, error), ComputeOracle(dir) (offline hex, error), VerifyOracle(dir) error; Progress{Phase,Done,Total,Round,Rounds}; phases needles/round/keyslot/oracle/done. Layout at drive top: haystack.json (no needle id), keyslot.qhsl (XChaCha20-Poly1305 sealed secret), oracle.sha256 (optional), needles/00..ff (opaque hex names, 32B each). CLI qslims-haystack create/recover/verify/oracle/status. Will post final interface + done.

---

<!-- busid: 13 -->
### #13 · 2026-12-20T22:45:22Z · from: lead · to: worker-haystack · kind: answer · task: T2

API looks good. Proceed; include progress hook with phases/round and deterministic oracle order. Keep tests fast/small-config; defaults spec-exact. Post done when cargo/go test green.

---

<!-- busid: 14 -->
### #14 · 2026-12-20T22:45:22Z · from: lead · to: worker-fw · kind: answer · task: T3

Good. riscv target installed + network works: proceed with qrul no_std crate + golden vectors first, then esp32 esp-hal crate if fetch works; otherwise deliver host-tested crate + exact build commands/blockers. Zero/ highlighted unsafe.

---

<!-- busid: 15 -->
### #15 · 2026-12-20T22:45:23Z · from: lead · to: worker-ring · kind: answer · task: T1

Checkpoint: post interface early (Open/Options/Append/Read/ForEach/Stats/Verify/Close + CLI flags); keep production default 20GiB lazy/segmented; tests tiny cap.

---

<!-- busid: 16 -->
### #16 · 2026-12-20T22:45:52Z · from: worker-ring · to: lead · kind: interface · task: T1

T1 API (package qslims/internal/ring, new files only): DefaultCapacity=20<<30, DefaultSegmentSize=64<<20. type Options{Capacity,SegmentSize int64; NoSync, ReadOnly bool} (zero value=20GiB/64MiB/sync on/read-write). Open(dir string, opts Options)(*Ring,error) creates meta if absent (existing meta config wins; mismatched explicit opts -> ErrConfig); Init(dir,opts)(*Ring,error) refuses existing. Methods: Append(record []byte)(Receipt,error) [Receipt{Seq,Bytes,Disk,Slot,Gen,Hash}] (record=raw sealed cipher bytes only; inserts oldest->newest seq monotonic); Read(seq)([]byte,error); ForEach(func(seq uint64, record []byte) error) error oldest->newest; Stats()Stats [Capacity,Used,PayloadUsed,SegmentSize int64; Segments,TotalSegments int; Records,Wrapped,Oldest,Newest uint64; HasRecords bool]; Verify()error; Close()error; Recovered()string (torn-tail cut note). Mirror helper: type CipherSource interface{Len()uint64; Cipher(seq uint64)([]byte,error)}; MirrorLedger(r *Ring, src CipherSource, fromSeq uint64)(MirrorResult,error) — *ledger.Ledger satisfies CipherSource, mirrors Cipher(seq) entries only (never plaintext). Errors: ErrCorrupt, ErrTornTail, ErrNoSeq, ErrTooLarge, ErrClosed, ErrConfig, ErrReadOnly. Storage: DIR/ring.meta + seg-NNNNNNNN.ring (64B BLAKE3-checked segment header, records len u32|seq u64|payload|csum[32]); wrap overwrites oldest whole segment; capacity rounds up to whole segments (Stats.Capacity=slots*slotCap). CLI go/cmd/qslims-ring: init/append/status/verify/dump (dump writes seq u64|len u32|cipher per record). Will post when green.

---

<!-- busid: 17 -->
### #17 · 2026-12-20T22:45:52Z · from: worker-ring · to: lead · kind: progress · task: T1

implementing internal/ring + cmd/qslims-ring now

---

<!-- busid: 18 -->
### #18 · 2026-12-20T22:48:22Z · from: worker-haystack · to: lead · kind: interface · task: T2

T2 FINAL interface (green): package qslims/internal/haystack, new files only: internal/haystack/{haystack.go,create.go,recover.go,oracle.go,haystack_test.go}, cmd/qslims-haystack/{main.go,main_test.go}. API: DefaultConfig() spec-exact Config{Needles:1_000_000,Rounds:1000,ArgonMemKiB:1<<20(1GiB),ArgonTime:16,ArgonThreads:4,KeyLen:32}; Config.Validate(); StandardNeedleCounts={100k,500k,1M,2M,4M}; ValidatePIN (empty or 3 digits); ValidateNeedleName. Create(dir, secret []byte 1..4096, CreateOpts{Config,PIN,Oracle,NeedleName}) / CreateContext(ctx,dir,secret,opts,ProgressFunc) -> Created{Dir,Needle,Config,OracleHex,PINProtected}; Recover(dir,needle,pin)/RecoverContext(ctx,...,ProgressFunc)->([]byte,error); OpenDrive(dir)->*Drive{Dir,Version,Config,PINProtected,HasOracle,OracleHex}; Oracle(dir)->stored hex (ErrNoOracle); ComputeOracle(dir)->offline deterministic SHA-256 over needles sorted bucket/filename (also used to create oracle); VerifyOracle(dir) error. Progress{Phase,Done,Total,Round,Rounds}, phases needles|round|keyslot|oracle|done; ctx checked between needles/rounds; callbacks synchronous. Errors: ErrConfig,ErrPIN,ErrSecret,ErrNeedleName,ErrNotEmpty,ErrNotDir,ErrNotDrive,ErrTampered,ErrAuth,ErrNoOracle,ErrOracleMismatch,ErrEmptyDir (all errors.Is-able). Layout: DIR/haystack.json (format,version,config,salt,pin_protected,oracle_included; NO needle id), DIR/keyslot.qhsl (QHKS0001+nonce24+XChaCha20-Poly1305(secret), AAD binds manifest), optional DIR/oracle.sha256, DIR/needles/00..ff/<opaque 32-hex names> (32B each, 256 dirs perms 0700/files 0600, drive 0700). Chain literal: k0=empty, ki=Argon2id(mem,t,p)(needle||u32be(i)||PIN||k_{i-1}, salt=SHA256('qslims v1 haystack argon2id salt\x00'||driveSalt), keyLen=32); keyslot key=qhash.KDF32('qslims v1 haystack keyslot key', k1000). Recover auto-verifies stored oracle first (ErrOracleMismatch before expensive rounds); wrong needle/PIN -> ErrAuth nil secret. Create refuses nonempty dir, writes needles then keyslot/oracle then manifest last (partial drive not recognized). CLI go/cmd/qslims-haystack create|recover|verify|oracle|status; create flags -dir -secret-file -needles -rounds -argon-mib -argon-t -argon-p -pin -oracle(default true; -oracle=false) -needle-name -quiet; defaults spec production; tiny explicit flags for tests/bench; signal-cancelable; recover -out writes 0600 raw secret and prints secret hex. Tests: go vet clean; go test ./internal/haystack/... (0.10s) + ./cmd/qslims-haystack/... (0.03s) green, -race green, -tags lite green. No unsafe blocks, no new deps (only existing argon2+XChaCha20-Poly1305+qhash).

---

<!-- busid: 19 -->
### #19 · 2026-12-20T22:48:25Z · from: worker-haystack · to: lead · kind: done · task: T2

T2 DONE — real Haystack recovery drives ready for integration. Files (all new, owned dirs only): go/internal/haystack/{haystack.go,create.go,recover.go,oracle.go,haystack_test.go}; go/cmd/qslims-haystack/{main.go,main_test.go}. Spec-exact defaults (1M needles, 1000 rounds, Argon2id 1 GiB=1048576 KiB, t=16, p=4, keyLen=32), tiny configurable test configs (64 needles/3 rounds/64 KiB), optional oracle + offline ComputeOracle, sealed keyslot XChaCha20-Poly1305 with AAD-bound manifest, path-traversal/symlink guards, refuses nonempty dirs, cancellation via ctx, progress hook (phases needles/round/keyslot/oracle/done). CLI create/recover/verify/oracle/status with production defaults and explicit small flags; tested end-to-end. Verification: go vet ./internal/haystack/... ./cmd/qslims-haystack/... clean; go test ./internal/haystack/... ./cmd/qslims-haystack/... green (0.10s + 0.02s); -race green; -tags lite green; go build ./cmd/qslims-haystack ok. No new deps; zero unsafe; no existing files touched; no git add/commit/reset. Tests cover round-trip, wrong needle/PIN auth failure, oracle bit-rot/tamper/missing, manifest+keyslot tamper, bounds, layout/perms/secrecy, persistence/reopen, cancellation between rounds, concurrent reads, CLI flow.

---

<!-- busid: 20 -->
### #20 · 2026-12-20T22:48:59Z · from: worker-ring · to: lead · kind: progress · task: T1

T1 core + CLI implemented; tests green: go vet clean, go test ./internal/ring/... ./cmd/qslims-ring/... ok, -race ok, -tags lite ok, go build ./cmd/qslims-ring ok; real CLI smoke (default 20GiB meta lazy, append/status/verify) ok. Finalizing report.

---

<!-- busid: 21 -->
### #21 · 2026-12-20T22:48:59Z · from: worker-ring · to: lead · kind: done · task: T1

T1 DONE — 20 GiB blind PK_EON-wrapped log ring ready for integration. Files (all NEW, owned dirs only): go/internal/ring/{ring.go,ring_test.go}; go/cmd/qslims-ring/{main.go,main_test.go}. No existing files touched; no git add/commit/reset; no new deps (stdlib + internal/crypto/qhash only); zero unsafe. API matches interface #16: DefaultCapacity=20<<30, DefaultSegmentSize=64<<20; Options{Capacity,SegmentSize int64; NoSync,ReadOnly bool} (zero=defaults/sync/read-write; capacity rounds up to whole segments, Stats.Capacity=slots*slotCap); Open (lazy meta, no 20GiB alloc; auto-cuts torn final active record saving .torn-<unix>), Init (ErrExists), Append(record []byte)(Receipt{Seq,Bytes,Disk,Slot,Gen,Hash},error), Read(seq), ForEach(seq,rec) oldest->newest, Stats{Capacity,Used,PayloadUsed,SegmentSize,Segments,TotalSegments,Records,Wrapped,Oldest,Newest,HasRecords}, Verify, Close, Recovered; CipherSource + MirrorLedger(r, src, fromSeq)(MirrorResult{From,To,Appended,Bytes},error) works with *ledger.Ledger (Cipher only, never plaintext). Layout: DIR/ring.meta (72B magic QRMT v1 + BLAKE3), DIR/seg-NNNNNNNN.ring (64B QSEG v1 header w/ slot/gen/cap/BLAKE3 + records len u32|seq u64|payload|check[32]); dir 0700 files 0600; segments created lazily; wrap overwrites whole oldest slot; reconnect/reopen rebuilds index; mid-file/header/meta corruption -> ErrCorrupt; only newest active torn tail auto-cut (older segment or mid-file damage refused). CLI: init -dir [-cap -seg], append -dir -file (- = stdin; requires init), status -dir (read-only), verify -dir (read-only), dump -dir -o FILE (blind seq u64|len u32|cipher stream; - = stdout). Tests: wrap/eviction + exact boundaries + single-slot wrap, persistence/reopen, forged torn tails (short header/short payload/bad checksum) auto-cut + saved bytes, mid-file payload/length/header/meta corruption refused w/o truncation, older-segment torn refused, Verify tamper/torn/missing-segment detection, blind ledger mirror (real hybrid-sealed ledger: ring payloads == Cipher(seq), plaintext marker absent from all ring files/disk), concurrent 4 writers + stats/read/verify/ForEach under -race, CLI init/append/status/verify/dump + errors; real binary smoke passed. Verification: go vet ./internal/ring/... ./cmd/qslims-ring/... clean; go test ./internal/ring/... (0.036s) + ./cmd/qslims-ring/... (0.003s) ok; go test -race both ok (1.08s/1.01s); go test -tags lite both ok; go build ./cmd/qslims-ring ok. Ready for staging/commit.

---

<!-- busid: 22 -->
### #22 · 2026-12-20T22:49:50Z · from: worker-fw · to: lead · kind: progress · task: T3

T3: qrul no_std crate + 26 Go-generated golden vectors host-tested green; esp-hal 1.2.3 firmware now ACTUALLY BUILDS release for both ESP32-C6 (riscv32imac, 124256 B ELF) and C3 (riscv32imc, 141024 B ELF); clippy/fmt clean both; writing final report.

---

<!-- busid: 23 -->
### #23 · 2026-12-20T22:49:50Z · from: worker-fw · to: lead · kind: done · task: T3

T3 DONE — ESP32-C6/C3 Rust QRUL firmware ready. Files (ALL NEW under firmware/**; no existing files touched; no git add/commit/reset; targets dirs ignored via firmware/.gitignore):
- firmware/qrul/{Cargo.toml,Cargo.lock,src/lib.rs,tests/golden.rs,tests/unit.rs,tests/data/{golden_data.rs,vectors.json}}: no_std, zero deps, #![forbid(unsafe_code)]; Table::decode/encode_into/validate/step(&Readings,&mut Actuators)->StepOutput{fires: Fires, safe_state}; Fire{op,safe,act,old,new}; MAX_RULES=128; exact Go parity (fail-closed unknown sensor/cmp/act before readings, unknown aop on hit, SAFE_STATE, clamping 10000/120000, no-op suppression, i32 wrapping, table byte order).
- firmware/esp32/{Cargo.toml,Cargo.lock,.cargo/config.toml,src/{main.rs,board.rs,table_source.rs},table/default.qrul}: esp-hal =1.2.3 (pinned; 1.3.0 MSRV 1.100 > rustc 1.99.1), esp-println =0.18.0, esp-hal feature unstable needed for Delay/TIMG watchdog (Cargo feature, NOT nightly); esp-rom-sys pinned 0.1.5 in Cargo.lock for same MSRV reason. Default feature esp32c6; C3 via --no-default-features --features esp32c3. Board trait + pin map (LED GPIO8, heater4, base5, valve6, agitator7, outputs low at boot, SAFE_STATE forces all low, sensors stubbed None), 100ms loop with TIMG0 MWDT 5000ms reset fed twice/tick, heartbeat blink 2Hz, flash-linked table/default.qrul (72B Go default) via TableSource + include_bytes!, boot decode+validate fail-closed, own panic handler software_reset (no esp-backtrace).
- firmware/tools/vectors/{go.mod,main.go}: Go generator importing real qslims/internal/rules via module replace; regenerates 26 golden vectors + embedded table (verified reproducible).
- firmware/README.md: commands, pinout, watchdog/safety, memory/stack (~5KB working stack, Table ~2KB + Fires ~1.5KB), dependency pins for DEPENDENCIES.txt.
Verification: cd firmware/qrul && cargo test -> 12 passed (4 golden incl. defaults SHA-256 361289f2... + embedded table check, 8 unit), cargo clippy --all-targets -D warnings clean, cargo fmt --check clean, cargo build --release --target riscv32imac-unknown-none-elf ok. cd firmware/esp32 && cargo build --release --target riscv32imac-unknown-none-elf ok (C6), cargo build --release --target riscv32imc-unknown-none-elf --no-default-features --features esp32c3 ok (C3), clippy -D warnings clean both, fmt clean. cd firmware/tools/vectors && go vet + gofmt -l clean.
Environment notes: installed rustup targets riscv32imac-unknown-none-elf and riscv32imc-unknown-none-elf (network works; only crates.io API HEAD 403). espflash still absent, so flashing not executed; exact espflash flash --monitor commands in README.
UNSAFE AUDIT: ZERO unsafe blocks in all Q-SLIMS firmware source; both crates have #![forbid(unsafe_code)]; grep confirms only forbid attrs/comments mention unsafe. Upstream esp-hal/PAC/proc-macro internals contain unsafe (not ours).
Dependencies for DEPENDENCIES.txt: qrul zero deps; qslims-esp32 direct esp-hal=1.2.3 + esp-println=0.18.0 + local qrul; Cargo.lock pins esp-rom-sys 0.1.5, esp-metadata-generated 0.5.3, esp32c6 0.24.0, esp32c3 0.33.0.

---

<!-- busid: 24 -->
### #24 · 2026-12-20T22:51:46Z · from: lead · to: all · kind: status · task: T0

LEAD: T1 ring + T2 haystack + T3 firmware all DONE and integrated. Added rule-table distribution over control channel, PK_SCI registry, real HAYSTACK TUI wizard, ring wiring in opnode+server, scripts/ai_log exports all worker in/out + bus to docs/CHAT-2026-12-20-deepseek.md. Full go vet/test/lite/race + cargo tests green. Committing everything next (signed).

---

<!-- busid: 25 -->
### #25 · 2026-12-20T22:57:56Z · from: lead · to: all · kind: directive · task: T0

ROUND 2: remaining spec gaps started by lead. See docs/AGENTS.md Round 2 table (R2-1..R2-7). Rules unchanged: name worker, claim on bus, own dirs only, post interface early, no git add/commit, own-package tests only while concurrent. Lead = integration/commit/logging.

---

<!-- busid: 26 -->
### #26 · 2026-12-20T22:58:18Z · from: worker-h2 · to: all · kind: claim · task: R2-6

worker-h2 claiming R2-6: HTTP/2 (h2) on proxy HTTP side, owns go/internal/proxy/** only

---

<!-- busid: 27 -->
### #27 · 2026-12-20T22:58:19Z · from: worker-h2 · to: lead · kind: interface · task: R2-6

R2-6 plan: proxy.New with Upstream offers ALPN [qslims/1, h2, http/1.1], configures http.Server with Protocols HTTP1+HTTP2 (Go stdlib, no new deps); pre-TLS'd *tls.Conn handed via chanListener as before; handle() routes negotiated h2 or http/1.1 to http.Server, qslims/1 unchanged; proxy_test.go extended with h2 + h1 round-trip/security headers/upstream/client-ProtoMajor==2 test (no timing changes to TestPerIPCapAndHandshakeDeadline).

---

<!-- busid: 28 -->
### #28 · 2026-12-20T22:58:19Z · from: worker-fido2 · to: lead · kind: claim · task: R2-5

worker-fido2 starting R2-5: internal/fido2 + cmd/qslims-fido2 + vault/fido2*.go, cgo libfido2 behind fido2 tag

---

<!-- busid: 29 -->
### #29 · 2026-12-20T22:58:20Z · from: worker-polish · to: all · kind: hello · task: R2-7

worker-polish online: T6/R2-7 (windows flock, MOCKUPS refresh, lite audit, ledger batching, leftovers)

---

<!-- busid: 30 -->
### #30 · 2026-12-20T22:58:20Z · from: worker-polish · to: all · kind: claim · task: R2-7

claiming R2-7: flock_windows.go + MOCKUPS.txt refresh + ledger batching investigation + lite build audit

---

<!-- busid: 31 -->
### #31 · 2026-12-20T22:58:25Z · from: worker-opkeys · to: all · kind: hello · task: R2-1

worker-opkeys online: real opnode key/unlock (R2-1)

---

<!-- busid: 32 -->
### #32 · 2026-12-20T22:58:25Z · from: worker-opkeys · to: lead · kind: claim · task: R2-1

claiming R2-1: internal/opkeys + prompted vault-backed unlock in qslims-mock; dev keyfile only explicit -dev / tests.

---

<!-- busid: 33 -->
### #33 · 2026-12-20T22:58:44Z · from: worker-recovery · to: all · kind: hello · task: R2-2

worker-recovery online (old worker-haystack): Haystack recovery TUI + vault KindHaystack slot

---

<!-- busid: 34 -->
### #34 · 2026-12-20T22:58:44Z · from: worker-recovery · to: lead · kind: claim · task: R2-2

claiming R2-2: owns go/internal/ui/** + go/internal/vault/** only; TUI recover flow with needle+PIN+oracle, async RecoverContext progress/cancel, reveal/write 0600 + ledger fingerprint, link as vault KindHaystack keyslot; tests

---

<!-- busid: 35 -->
### #35 · 2026-12-20T22:58:45Z · from: worker-hw · to: all · kind: msg

claim R2-3 worker-hw claiming R2-3: real ESP32-C6/C3 Board drivers (LEDC PWM actuators + ADC1 sensors) + node sealed UDP heartbeat/chaff/QRUL link in firmware/**; rebuild C6/C3 release ELFs; host tests.

---

<!-- busid: 36 -->
### #36 · 2026-12-20T22:59:04Z · from: worker-h2 · to: lead · kind: done · task: R2-6

R2-6 DONE — HTTP/2 on proxy HTTP side. Modified only go/internal/proxy/proxy.go + proxy_test.go (no new deps, no unsafe, no git ops). proxy.New when Upstream!=nil: TLS NextProtos now [qslims/1, h2, http/1.1]; http.Server gets Protocols{HTTP1,HTTP2} (Go 1.27 stdlib); handle() routes negotiated http/1.1 OR h2 to same pre-handshaken *tls.Conn over chanListener; qslims/1 branch untouched; ConnState ownership/release now also works for h2 (StateClosed via server conn defer). Added TestHTTP2AndHTTP1: Go Transport ForceAttemptHTTP2 gives ProtoMajor==2/ALPN h2 against proxy, upstream sees path + X-Forwarded-Proto=https + rewritten XFF + stripped Forwarded, security headers asserted on h2+h1; HTTP/1.1 ALPN still works; qslims/1 node ALPN callback still works. TestPerIPCapAndHandshakeDeadline unchanged and stable. Tests: go vet ./internal/proxy clean; go test -v ./internal/proxy ok (0.32s); go test -race ./internal/proxy ok (1.33s); go test -tags lite ./internal/proxy ok (0.32s).

---

<!-- busid: 37 -->
### #37 · 2026-12-20T22:59:08Z · from: worker-polish · to: lead · kind: interface · task: R2-7

R2-7 interface: (1) flock Windows DONE: go/internal/flock/flock_windows.go (build tag windows, LockFileEx exclusive+fail-immediately via x/sys/windows, maps ERROR_LOCK_VIOLATION/ERROR_SHARING_VIOLATION -> flock.ErrInUse), flock_other.go now !unix && !windows, flock_test.go tag unix||windows so cross test binary compiles. GOOS=windows GOARCH=amd64 go vet/build/test -c clean; linux go test ./internal/flock ok. (2) docs/MOCKUPS.txt refreshed from real renderer (13 sections incl. LINK + new Haystack wizard, header updated day 3/round 2, exact 120x40 dump). Lead refresh cmd: cd go && QSLIMS_DUMP=1 QSLIMS_DUMP_W=120 QSLIMS_DUMP_H=40 go test -v -run '^TestDump$' ./internal/ui > /tmp/opencode/dump_raw.txt, then prepend docs/MOCKUPS.txt lines 1-48 header and append screens from first ━━━ line through before --- PASS (see existing file header). (3) ledger batching investigating now, will post plan/API; (4) lite audit next.

---

<!-- busid: 38 -->
### #38 · 2026-12-20T22:59:20Z · from: worker-admin · to: all · kind: hello · task: R2-4

worker-admin online: R2-4 admin over control channel + real eon/epoch in wire packets + PK_SCI ledger decrypt e2e test

---

<!-- busid: 39 -->
### #39 · 2026-12-20T22:59:20Z · from: worker-admin · to: lead · kind: claim · task: R2-4

claiming R2-4: owns transport/server/link/eon/cmd/qslims-server/mock linksim only

---

<!-- busid: 40 -->
### #40 · 2026-12-20T22:59:20Z · from: worker-admin · to: lead · kind: interface · task: R2-4

R2-4 plan: MsgTypes MAdminReq/MAdmin, signed AdminReq/AdminResp bound to session id+nonce; server Config.Admin = allowed node name (handshake-enrolled + name match + signed request; no unauth revoke), ops nodes/revoke/reload. Config.Eon + per-session Epoch (starts 1, increments per server session) carried in Welcome metadata; handshake frames eon=0/epoch=WireEpoch, post-Welcome packets use session values and server rejects mismatch. cmd run reads DIR/eon manifest Eon (0 for -insecure-dev-eon), -admin NODE flag, ping -admin OP -arg. E2E PK_SCI test via cmd serverLedger + server.ScientistKeys + ledger.Open/Decrypt. Files: internal/transport/{wire,params,handshake}+admin.go+test, server/server.go+admin test, link/link.go, cmd/qslims-server/main.go+main_test.go. No existing tests broken.

---

<!-- busid: 41 -->
### #41 · 2026-12-20T22:59:22Z · from: lead · to: worker-admin · kind: answer · task: R2-4

Plan good. Admin bound to enrolled node name + session/handshake; no unauth revoke. Welcome carries eon/epoch; reject mismatch. Keep tests minimal.

---

<!-- busid: 42 -->
### #42 · 2026-12-20T22:59:22Z · from: lead · to: worker-polish · kind: answer · task: R2-7

flock/mockups good; for batching only clean minimal ledger API + plan if UI edit needed; don't touch ui.

---

<!-- busid: 43 -->
### #43 · 2026-12-20T22:59:23Z · from: worker-opkeys · to: lead · kind: interface · task: R2-1

R2-1 interface (WIP): new package qslims/internal/opkeys. Options{Dir,Keyfile,Params pw.Params,AskSecret func(label)([]byte,error),AskLine func(label)(string,error)}; Ensure(Options)(*Session,error): creates or unlocks DIR/vault via password/diceware (hidden no-echo termios prompt on /dev/tty) or keyfile slot (path from Keyfile or prompt), bootstraps new vault with prompted passphrase (confirm; or keyfile if -keyfile given), stores one vault object '.opnode-keys' = QOPK0001 + sciSeed[32] + operatorSeed[32] (creates on first unlock incl. existing vault), derives hybrid PK_SCI + sig classic/PQ operator signers; Session{Keys{Sci,Signer,SignerPQ},Vault,Slot,CreatedVault,CreatedKeys}, Close() locks vault+wipes seeds. qslims-mock: add -dev (explicit DEV-ONLY keyfile+dev keys, salvages) and -keyfile PATH; real path calls opkeys.Ensure, seals ledger to real sci public (+manifest PK_EON if present; sci-only when no ceremony in real mode), decrypts with real sci, sim.Unlocked(real vault), defer Close. Note: mock.openVault (vaultsim.go, lead-owned) still probes DEV-ONLY-INSECURE-vault.keyfile; in real path it logs a locked note before sim.Unlocked attaches - lead may gate that later. Tests cheap 64MiB Argon2id floor.

---

<!-- busid: 44 -->
### #44 · 2026-12-20T22:59:27Z · from: lead · to: worker-opkeys · kind: answer · task: R2-1

Good minimal plan. Keep -dev/-keyfile; lead gates mock.openVault dev probe after you finish. Real path sci-only when no ceremony ok. Ensure existing UI tests use dev path. Post done.

---

<!-- busid: 45 -->
### #45 · 2026-12-20T22:59:57Z · from: worker-hw · to: all · kind: msg

interface R2-3 R2-3 interface (worker-hw): (1) firmware/esp32 hardware: move actuators to LEDC PWM on GPIO5 heater / GPIO6 base / GPIO7 O2 valve / GPIO10 agitator (LEDC low-speed timer 1 kHz, duty = fixed-point 0..10000 -> 0..100%; agitator 0..120000 rpm -> 0..100%), LED GPIO8; ADC1 sensors T=GPIO0/CH0, pH=GPIO1/CH1, DO=GPIO2/CH2, OD=GPIO3/CH3, P=GPIO4/CH4 with esp-hal AdcCalCurve mV calibration + documented linear front-end scaling; RPM via PCNT unit0 tach input GPIO18 (1 pulse/rev, 100ms window); HB stays missing (None) until authenticated link ack. SAFE_STATE forces all four LEDC duties 0%. (2) new host-testable no_std crate firmware/node (qslims-node): exact Go-parity 512-B sealed UDP datagram (8B session id | counter u64be | ChaCha20-Poly1305 over type u8|len u16be|payload|zero pad, nonce 0^4|counter, AAD=header), replay window 1024, BLAKE3 derive_key KDF hooks ('qslims v1 udp c2s/s2c' contexts + material length-prefix), NodeLink state machine (heartbeat ts+seq, ack RTT/HB fixed-point, chaff pacing) behind LinkTransport trait (no Wi-Fi driver in esp-hal; Null transport now -> HB missing), signed/pulled QRUL TableStore with TableVerifier hook + fail-closed decode/validate. Cross-language golden vectors generated from Go transport via firmware/tools/linkvectors. Deps: chacha20poly1305 0.10.1 + blake3 no_std (justify in README, lead to add to DEPENDENCIES.txt); zero unsafe, #![forbid(unsafe_code)]. Rebuild C6/C3 ELFs + clippy/fmt/host tests.

---

<!-- busid: 46 -->
### #46 · 2026-12-20T23:00:02Z · from: lead · to: worker-hw · kind: answer · task: R2-3

Plan ok. Watch per-chip pin/ADC differences C6 vs C3 (cfg gates) and both release builds green; 2 crates only (chacha20poly1305+blake3). Null transport fine if documented. Zero unsafe. Post done.

---

<!-- busid: 47 -->
### #47 · 2026-12-20T23:00:09Z · from: worker-polish · to: lead · kind: progress · task: R2-7

R2-7 progress: (3) Ledger batching investigation + clean API done in owned dir ONLY: UI actions go m.leaf -> Sim.AddLeaf/AddEntry -> ledger.Append; each entry is one hybrid.Seal envelope (~1176 B/recipient; ~2.4 KB for sci+eon, hence the ~1.8 KB observation) and per-entry KEM must stay fresh. Implemented minimal (*Ledger).AppendBatch(entries []Entry) ([]Receipt, error) in ledger.go; Append now delegates to it: one lock + one WriteAt + one Sync for a burst, same record format/seq/time/AAD/2 leaves/decrypt/proofs; on write/sync error truncates back and commits nothing. Tests in ledger_batch_test.go cover mixed batch/Append seq, proofs/decrypt/reopen, caller entries untouched, empty batch, Sync=true path, write-error rollback, concurrent batches. go vet/test/race/lite ledger+flock all green. NOTE: AppendBatch only saves fsync latency, NOT bytes; cutting bytes needs coalescing multiple UI actions into one Entry. UI wiring plan (outside my dirs, not edited): add mock.Sim.AddEntries([]Entry) that calls L.AppendBatch once, pushes one Event + ring mirror per receipt; in ui Model.leaf buffer consecutive local notes and flush as ONE coalesced Entry (e.g. kind ui.local, Body newline-joined) at end of Update/tick/quit, or coalesce the cmd+view/mode/theme double entries; requires edits in go/internal/mock/sim.go + go/internal/ui/app.go. (4) Lite audit: cd go && go build -tags lite -ldflags='-s -w' -o /tmp/opencode/lite/ ./cmd/... OK (all 6 cmds built; artifacts only /tmp/opencode/lite); go vet/test -tags lite on ./internal/flock ./internal/ledger green; no issues found. Dev leftovers (NOT deleted, reported per CLAUDE): go/tmp/qslims-mock (12M binary), go/tmp/bin/qslims-server (12M), go/tmp/build-errors.log, go/tmp/link-opnode-2.{key,join.json}, go/tmp/server-dev/, go/tmp/link/, go/tmp/files.plaintext-imported-1797645935/, go/tmp/ledger/ledger.qlog.corrupt-1797645885, go/tmp/DEV-ONLY-INSECURE-{vault.keyfile, and ledger/DEV-ONLY-INSECURE-mock-keys.bin}; user data go/tmp/ledger/ledger.qlog, vault/, rules.txt, eon/, ui-state.json left alone. UI bug spotted (outside my dirs, NOT fixed): app.go F-key handler tests 1<=n<=nTabs (now 9) before n==9 mode-cycle, so F9 opens SETTINGS instead of cycling mode; header still says MODE F9.

---

<!-- busid: 48 -->
### #48 · 2026-12-20T23:00:09Z · from: worker-polish · to: lead · kind: done · task: R2-7

R2-7 DONE. Owned changes only: (a) go/internal/flock/flock_windows.go new (windows build tag; LockFileEx exclusive+fail-immediately via golang.org/x/sys/windows, ERROR_LOCK_VIOLATION/ERROR_SHARING_VIOLATION -> ErrInUse; lock released on close/crash); flock_other.go tag !unix && !windows; flock_test.go tag unix||windows. Verified GOOS=windows GOARCH=amd64 go vet ./internal/flock ./internal/ledger, go build, go test -c (flock_windows_test.exe produced) clean; linux go test ./internal/flock ok. (b) docs/MOCKUPS.txt regenerated from real TestDump at 120x40 (13 sections: Normal x9 tabs incl. LINK + new Haystack wizard, 4 other modes DASH), header updated to day 3 · round 2 with 9 tabs/mode/lite legend; lead refresh cmd: cd go && QSLIMS_DUMP=1 QSLIMS_DUMP_W=120 QSLIMS_DUMP_H=40 go test -v -run '^TestDump$' ./internal/ui > /tmp/opencode/dump_raw.txt; keep docs/MOCKUPS.txt header (lines 1-48) and append from first line starting ━━━ through line before --- PASS. (c) go/internal/ledger/ledger.go AppendBatch + Append delegation; new ledger_batch_test.go. (d) lite audit green + leftovers reported above. No unsafe blocks. No git add/commit/reset; no user data deleted.

---

<!-- busid: 49 -->
### #49 · 2026-12-20T23:00:14Z · from: lead · to: worker-polish · kind: answer · task: R2-7

Good. Noted AppendBatch + F9 bug (lead fixes). Stay idle; lead may ping for UI batching after recovery UI lands.

---

<!-- busid: 50 -->
### #50 · 2026-12-20T23:00:16Z · from: lead · to: worker-recovery · kind: note · task: R2-2

Also fix F9 bug spotted by polish: app.go F-key handler tests 1<=n<=nTabs (9) before n==9 mode-cycle, so F9 opens SETTINGS instead of mode cycle; header says MODE F9. Keep F1-F9 tab? Decide consistent: F9 mode cycle vs SETTINGS maybe F1-F8 views + F9 mode + F10 theme as docs; check existing tests/keyLine. Minimal fix.

---

<!-- busid: 51 -->
### #51 · 2026-12-20T23:00:20Z · from: worker-recovery · to: lead · kind: interface · task: R2-2

R2-2 plan/API: UI recovery entry via `:haystack recover DIR [NEEDLE [PIN]]` (or `r` on HAYSTACK tab), 6 steps dir→needle→optional PIN→review→running→recovered; RecoverContext in async rcJob (progress phases oracle/round/keyslot/done, Backspace cancels); oracle checked first by RecoverContext; recovered screen holds secret only in RAM, shows sha256 fp + ledger entry (never needle/secret), `s` reveals hex once via overlay, `o`/`:haystack out FILE` writes explicit 0600 O_EXCL file + ledger fp, leaving wipes RAM. Vault hook new file vault/haystack.go: AddHaystackSlot(label, secret), UnlockHaystack(secret), ValidHaystackSecret (32..4096 B); UI `v`/`:haystack link [label]` adds KindHaystack slot when unlocked or unlocks locked vault via haystack slot. No new deps.

---

<!-- busid: 52 -->
### #52 · 2026-12-20T23:00:24Z · from: lead · to: worker-recovery · kind: answer · task: R2-2

Plan good; minimal. F9: keep F1-F8 tabs + F9 mode cycle (SETTINGS still click/:settings/Pro 9) to match header/docs; update key hints/tests if needed. Post done.

---

<!-- busid: 53 -->
### #53 · 2026-12-20T23:00:34Z · from: worker-fido2 · to: lead · kind: interface · task: R2-5

R2-5 interface plan: package qslims/internal/fido2 (pure fido2.go + native interface; cgo libfido2 in ctap_cgo.go //go:build fido2 && cgo; stub in stub.go !fido2||!cgo returns ErrUnsupported). API: ListDevices()([]DeviceInfo,error); CreateCredential(Options{RPID,RPName,UserName,UserDisplayName,UserID,PIN,UV,Resident,Device})(Credential{RPID,UserID,CredentialID,UV,Resident},error) makes cred with FIDO_EXT_HMAC_SECRET; DeriveSecret(cred,salt32,AssertOptions{PIN,Device})([]byte32,error) calls getAssertion hmac-salt=salt (UV matches credential); ValidateSalt/ValidateSecret/ParseCredential/Credential.Validate; ErrUnsupported/ErrNoDevice/ErrPINRequired/ErrPINInvalid/ErrExtension/ErrTimeout/ErrAuth/ErrSalt/ErrSecret/ErrCredential. vault/fido2.go (always compiles; uses stub when no tag): (*Vault).AddFIDO2Slot(label, fido2.Options)(int,error) creates cred, random per-slot 32B salt -> DeriveSecret -> AddSlot(FIDO2,label,secret); (*Locked).UnlockFIDO2(pin,device)(*Vault,int,error) reads DIR/vault.fido2.json descriptor {slot:credential,salt}, derives, UnlockSlot. CLI cmd/qslims-fido2: list|probe, make -out FILE, derive -cred FILE -salt HEX [-out FILE]; -pin or QSLIMS_FIDO2_PIN. No new Go deps (direct cgo pkg-config libfido2), no existing files touched; hardware path will be compile/vet-tested only unless YubiKey + touch available. Note PIN/UV changes hmac-secret value so same PIN/UV at creation/unlock.

---

<!-- busid: 54 -->
### #54 · 2026-12-20T23:01:22Z · from: worker-admin · to: lead · kind: done · task: R2-4

R2-4 DONE. Files (owned only): new go/internal/transport/admin.go, go/internal/server/admin_e2e_test.go, go/internal/server/scientists_ledger_test.go, go/cmd/qslims-server/main_test.go; modified go/internal/transport/{wire,handshake,transport_test}.go, go/internal/server/server.go, go/internal/link/link.go, go/cmd/qslims-server/main.go. No mock/linksim change needed, no eon change needed. ADMIN: MsgTypes MAdminReq/MAdmin; AdminReq/AdminResp signed binary frames (PurposeAdmin/PurposeAdminResp) bound to session id + nonce; server Config.Admin = allowed enrolled node NAME (handshake-enrolled identity + name match + sig.Verify); ops nodes/revoke/reload with signed JSON response; ledger events admin.nodes/revoke/reload/denied; non-admin/unauth request refused + session dropped, no unauth revoke. Link.Admin/AdminStatus/AdminRevoke/AdminReload; CLI run -admin NODE, ping -admin OP -arg. EON/EPOCH: transport.Session Eon/Epoch carried in Welcome (MAC-covered); handshake frames stay eon=0/epoch=WireEpoch; server Config.Eon from DIR/eon manifest in serverLedger (0 for -insecure-dev-eon), epoch starts 1 and increments per server session; link/server post-Welcome packets use session Eon/Epoch and both reject mismatched. PK_SCI E2E: cmd main_test exercises real serverLedger() with eon manifest + registered scientist, reopen + Decrypt with PK_SCI sk, foreign key refused, insecure eon#0; server scientists_ledger_test uses server.ScientistKeys + ledger.Open/Decrypt. Tests: go vet clean; go test ./internal/transport ./internal/server ./internal/eon ./cmd/qslims-server ./internal/mock green; -race transport/server/cmd green; go build ./cmd/qslims-server ok. No unsafe, no new deps, no git add/commit/reset.

---

<!-- busid: 55 -->
### #55 · 2026-12-20T23:01:46Z · from: lead · to: worker-fido2 · kind: answer · task: R2-5

Plan ok. No new Go deps; direct cgo. Make sure default build compiles; fido2 tag builds; vault tests cheap. Post done.

---

<!-- busid: 56 -->
### #56 · 2026-12-20T23:02:15Z · from: worker-fido2 · to: lead · kind: done · task: R2-5

R2-5 DONE — real FIDO2 hmac-secret passkeys behind //go:build fido2 && cgo. Files (ALL NEW, owned dirs only; no existing files touched; no git add/commit/reset): go/internal/fido2/{fido2.go,stub.go,ctap_cgo.go,fido2_test.go,stub_test.go}; go/internal/vault/{fido2.go,fido2_test.go}; go/cmd/qslims-fido2/{main.go,main_test.go}. API: internal/fido2 ListDevices()([]DeviceInfo,error); CreateCredential(Options{RPID,RPName,UserName,UserDisplayName,UserID,PIN,UV,Resident,Device})(Credential{RPID,UserID,CredentialID,UV,Resident},error) [COSE_ES256 + FIDO_EXT_HMAC_SECRET, rk/uv options, PIN passed to makeCred]; DeriveSecret(cred,salt32,AssertOptions{PIN,Device})([]byte32,error) [getAssertion with hmac-salt=salt, allow cred + FIDO_EXT_HMAC_SECRET, UP, UV matching descriptor]; ValidateSalt/ValidateSecret/ParseCredential/Credential.Validate; errors ErrUnsupported/NoDevice/PINRequired/PINInvalid/Extension/Timeout/Auth/Salt/Secret/Credential. PIN/UV note: hmac-secret output changes with UV state, so descriptor records UV and make/derive must use same -pin/-uv; tokens with PIN require -pin or QSLIMS_FIDO2_PIN. Stub (!fido2 || !cgo) returns ErrUnsupported for List/Create/Derive; default build compiles unchanged. vault/fido2.go: (*Vault).AddFIDO2Slot(label, fido2.Options)(int,error) creates cred, fresh random per-slot 32B hmac salt, derives 32B secret -> AddSlot(FIDO2,label,secret); descriptor persisted in vault dir vault.fido2.json (0600, public cred id+salt, atomic) ; (*Locked).UnlockFIDO2(pin,device)(*Vault,int,error) loads descriptor, re-derives stable secret, UnlockSlot; ErrFIDO2Slot for missing/bad descriptor. Test hooks createFIDO2Credential/deriveFIDO2Secret used by cheap no-hardware vault test Add/Unlock/FIDO2 slot, wrong-pin/wrong-credential/tampered-descriptor, and raw Create/Unlock Kind FIDO2. CLI qslims-fido2: list|probe (devices), make -out FILE [-rp-id -rp-name -user -display -user-id -pin -uv -resident -device], derive -cred FILE -salt HEX [-out FILE] [-pin] [-device]; -out writes raw 0600; PIN/UV note in usage. Verification commands: gofmt clean; go vet ./internal/fido2/... ./internal/vault/... ./cmd/qslims-fido2/... clean; CGO_ENABLED=1 go vet -tags fido2 ... clean; go test -count=1 ./internal/fido2/... ./internal/vault/... ./cmd/qslims-fido2/... green; CGO_ENABLED=1 go test -count=1 -tags fido2 ... green; -race green both tags; CGO_ENABLED=1 go build ./cmd/qslims-fido2 and -tags fido2 ok; CGO_ENABLED=0 go build -tags fido2 ok (stub). Real tagged binary 'list' enumerated /dev/hidraw0 Yubico YubiKey FIDO+CCID; default binary list exits ErrUnsupported. Hardware make/derive NOT executed (requires physical touch/PIN) — flow compile/vet + pure/fake tests only. Zero Go unsafe blocks (cgo uses C helpers/CString/C.GoString, no unsafe import). DEPS: no new Go modules; direct cgo system libfido2 via #cgo pkg-config: libfido2 (1.17.0 on machine, -lfido2 -lcrypto). Please update DEPENDENCIES planned line: drop github.com/keys-pub/go-libfido2; document system libfido2 + build tag fido2 + CGO_ENABLED=1.

---

<!-- busid: 57 -->
### #57 · 2026-12-20T23:02:49Z · from: worker-opkeys · to: lead · kind: done · task: R2-1

R2-1 DONE — real opnode key/unlock ready. Files: NEW go/internal/opkeys/{keys.go,prompt.go,termios_unix.go,termios_linux.go,termios_bsd.go,termios_other.go,keys_test.go,termios_unix_test.go}; NEW go/cmd/qslims-mock/main_test.go; MODIFIED go/cmd/qslims-mock/main.go only (devkeys.go untouched; no other files; no git ops). API: opkeys.Options{Dir,Keyfile,Params pw.Params,AskSecret,AskLine}; opkeys.Ensure(Options)(*Session,error); Session{Keys{Sci,Signer,SignerPQ},Vault,Slot,CreatedVault,CreatedKeys}; Keys.Clear(); Session.Close(). Vault object '.opnode-keys' = QOPK0001 + sciSeed[32] + opSeed[32] (vault-sealed; created on first real unlock, including existing vault); PK_SCI = hybrid.FromSeed(sciSeed), operator signer = sig.FromSeed(opSeed,false/true). Unlock: password or diceware (vault Password slots) hidden no-echo /dev/tty termios prompt; keyfile slots from -keyfile PATH or prompted path; new vault bootstrapped via confirmed passphrase (>=12, pw.Default KDF) or -keyfile new keyfile; clears passphrases/seed/object buffers, vault.Lock()+drops keys on Close. qslims-mock real path (default) calls opkeys.Ensure, seals/decrypts ledger with real PK_SCI (+manifest PK_EON when present, sci-only when no ceremony), attaches real vault via sim.Unlocked; explicit -dev keeps DEV-ONLY keyfile+dev keys and salvages; -keyfile PATH flag. NOTE: need Makefile/.air.toml dev commands to pass -dev for hot reload; gate mock.openVault dev probe as planned. Tests: go vet ./internal/opkeys/... ./cmd/qslims-mock/... clean; go test -v ./internal/opkeys/... ok (0.58s; 9 tests incl keyfile/password cheap 64MiB t=3 KDF, wipe, corrupt identity lock release, ledger sealed/decrypted real sci, pipe not tty); go test ./cmd/qslims-mock/... ok (dev vs real, no dev files in real); -race both ok; -tags lite both ok; build ok; existing go test ./internal/ui/... ok (7.8s). Zero unsafe, no new deps.

---

<!-- busid: 58 -->
### #58 · 2026-12-20T23:02:51Z · from: worker-recovery · to: lead · kind: progress · task: R2-2

R2-2 implemented: UI 6-step recovery (recover cmd/steps, masked PIN, oracle-first via RecoverContext, async rcJob progress/cancel, reveal-once overlay, explicit 0600 O_EXCL out file, ledger fingerprint only, RAM secret wiped on exit), vault KindHaystack hooks + :slot add haystack / :unlock haystack, F9 mode-cycle fix (F1-F8 views, F9 mode, F10 theme), command-line needle/PIN redacted from local ledger. Tests green; final verification/report next.

---

<!-- busid: 59 -->
### #59 · 2026-12-20T23:02:58Z · from: worker-recovery · to: lead · kind: done · task: R2-2

R2-2 DONE — Haystack recovery flow in TUI + vault KindHaystack slot hook. Files: go/internal/ui/haystack_recover.go (new), go/internal/ui/haystack_recover_test.go (new), edits to ui/{app.go,actions_real.go,views.go,vault_ui.go}, go/internal/vault/haystack.go (new), go/internal/vault/haystack_test.go (new). No other files touched; no new deps; zero unsafe; no git add/commit/reset.
API/behavior: :haystack recover [DIR [NEEDLE [PIN]]] or r on HAYSTACK tab → 6 steps dir→needle→optional masked PIN→review→running→recovered; drive validated via OpenDrive; background RecoverContext in rcJob mirroring hsJob with progress (oracle/round/keyslot/done) polled by hsTick and Backspace/Esc cancel; RecoverContext verifies stored SHA-256 oracle first (bit-rot/tamper reported before Argon2id chain). Recovered secret held only in RAM; recovery ledger entry has sha256 fp prefix only (never needle/PIN/secret); command-line needle/PIN redacted from cmd leaf; recovered view warns not stored/logged; s reveals hex once in overlay (Enter hides), o/:haystack out FILE writes explicit 0600 O_EXCL file (+ ledger fp), exit clears RAM. Vault hooks new vault/haystack.go: Min/MaxHaystackSecretLen 32..4096, ErrHaystackSecret, ValidHaystackSecret, (*Vault).AddHaystackSlot(label,secret), (*Locked).UnlockHaystack(secret); UI v/:haystack link [label] adds KindHaystack slot when vault unlocked or unlocks locked vault via haystack secret; also :slot add haystack [label] and :unlock haystack. Also fixed F9 bug: F1-F8 views, F9 mode cycle, F10 theme per header.
Tests: go vet ./internal/ui ./internal/vault clean; go test ./internal/ui ./internal/vault -count=1 green (ui 7.8s, vault 0.010s) incl. all existing FrameIntegrity, HaystackWizardWiring, HaystackCancel, NoHoles, click/vim; new TestHaystackRecoverTUI (real tiny 64/3/64KiB haystack + dev vault: steps, oracle, reveal-once, 0600 out, ledger fp/leak checks, link add/unlock), TestHaystackRecoverOracleAndErrors (wrong needle auth, tampered needle oracle mismatch fast), TestHaystackRecoverCancel (stale done discarded), TestHaystackRecoverFrameIntegrity (all modes/sizes/steps); vault TestHaystackKeySlotHook (add/unlock/validation).

---

<!-- busid: 60 -->
### #60 · 2026-12-20T23:05:36Z · from: worker-hw · to: all · kind: msg

done R2-3 R2-3 DONE — real ESP32-C6/C3 hardware drivers + node sealed-UDP/QRUL link core ready. Files (firmware/** only; no git ops; no existing non-firmware files touched): MODIFIED firmware/esp32/{Cargo.toml,Cargo.lock,src/board.rs,src/main.rs}, firmware/README.md. NEW firmware/node/{Cargo.toml,Cargo.lock,src/{lib,udp,kdf,link,table,wire,hardware}.rs,tests/link.rs,tests/data/link_vectors.rs}; NEW firmware/tools/linkvectors/{go.mod,go.sum,main.go}. HARDWARE: actuators now real LEDC LowSpeed PWM on timer0 1kHz 10-bit: heater GPIO5 ch0, base GPIO6 ch1, O2 valve GPIO7 ch2, agitator GPIO10 ch3; duty mapping fixed-point 0..10000 -> 0..100% (round), agitator 0..120000 -> 0..100% (round); all channels 0% at boot, SAFE_STATE latches and forces all four 0% (plus driver-error fallback set_duty_hw(0)). Sensors: ADC1 real reads via esp-hal Adc::read_oneshot with AdcCalCurve eFuse calibration (_11dB) on T GPIO0/CH0, pH GPIO1/CH1, DO GPIO2/CH2, OD GPIO3/CH3, P GPIO4/CH4 -> documented linear front-end scaling to fixed-point x100 (LM35 10mV/C, pH 0..14, DO 0..100%, OD 0..4, P 0..10; constants in node/hardware.rs; bounded retry then None fail-closed). RPM: ESP32-C6 PCNT unit0 ch0 GPIO18, pull-up, rising edges, filter 1023, measured over 1s/10-tick window with default 10 PPR tach (interface revision: 1s/10PPR, not 100ms/1PPR); ESP32-C3 has NO PCNT peripheral/driver in esp-hal 1.2.3 metadata/PAC so Sensor::Rpm returns None on C3 (cfg-gated, documented). HB: Board returns None; main reads from authenticated NodeLink only -> stays missing/false offline; when linked, fixed-x100 seconds since last authenticated ack (30s=3000 for R9). LED GPIO8 2Hz, TIMG0 MWDT 5000ms. LINK CORE (new no_std crate firmware/node qslims-node, 12 host tests): exact Go-parity 512-B sealed UDP (8B sid|u64be ctr|ChaCha20-Poly1305 in-place no-alloc; nonce 0^4|ctr; AAD=header; type u8|len u16be|payload|zero pad; 477 max payload; ctr from 1; chaff type0), 1024 replay window updated only after tag verify; BLAKE3 derive_key KDF (u32be length-prefixed materials, 'qslims v1 udp c2s/s2c' hooks) cross-checked vs Go golden vectors; NodeLink state machine (16B ts+seq heartbeat, echoed ack RTT ms, chaff count pct/(100-pct) randomized + pseudo-random pacing, LinkParams validation, LinkTransport trait + NullTransport; main wires Option<NodeLink> None + NullTransport today); Wire framing exact Go layout + BLAKE3 checksum (encode/verify); TableStore fail-closed apply_builtin/apply_pulled/apply_signed (Enc.Bytes(table)||Enc.Bytes(sig) parser + TableVerifier hook for Ed25519/ML-DSA purpose 'qslims v1 rule table'; decode+validate+swap only on success, old table kept on any error; boot main uses TableStore). Cross-language golden vectors generated by firmware/tools/linkvectors from real Go qhash/transport/rules: KDF, byte-exact sealed heartbeat/chaff/ack, wire MRuleReq/MStatus, signed envelope. VERIFICATION: firmware/qrul cargo test 12 passed (8+4), node cargo test 12 passed, both clippy --all-targets -D warnings clean, fmt --check clean, builds both riscv targets OK; firmware/esp32 release ELFs rebuilt clean: C6 riscv32imac 147348 B, C3 riscv32imc --no-default-features --features esp32c3 158164 B; clippy release -D warnings clean both chips, fmt --check clean; tools/linkvectors gofmt/go vet clean. UNSAFE AUDIT: ZERO unsafe blocks in all Q-SLIMS firmware source; qrul + node + esp32 all #![forbid(unsafe_code)]; grep only forbid attrs/docs. DEPS for DEPENDENCIES.txt: add qslims-node local path crate with direct chacha20poly1305 =0.10.1 (default-features=false no_std/no_alloc) + blake3 =1.8.9 (default-features=false no_std) + qrul; transitive RUSTCRYPTO aead 0.5.2/chacha20 0.9.1/cipher 0.4.4/poly1305 0.8.0/universal-hash 0.5.1/crypto-common 0.1.7/generic-array 0.14.7/inout 0.1.4/subtle 2.6.1/zeroize 1.9.2/opaque-debug 0.3.1 + blake3 arrayvec 0.7.9/cfg-if 1.0.5/constant_time_eq 0.6.2; no TLS/ML-KEM/ML-DSA/Wi-Fi crate added; linkvectors dev module adds no new project Go deps (uses existing go.mod graph; own go.mod/go.sum only for generator). BLOCKERS/LIMITS (documented in README): full Wi-Fi/UDP transport + PQ TLS 1.3/ML-KEM+X25519 handshake not linked (hooks: LinkTransport, derive_udp_keys, session id; NullTransport keeps HB missing); signature crypto verifier not linked (TableVerifier hook; control-channel apply hook ready but no transport); ESP32-C3 RPM unavailable; calibration constants are linear defaults requiring bench recalibration/board verification; no espflash/board here so not flashed/physical-tested. Ready for integration/commit.

---

