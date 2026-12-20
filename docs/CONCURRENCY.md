# Concurrent sessions — repo-wide lease mutex (`scripts/qslock`)

Q-SLIMS is worked on by up to 4 concurrent OpenCode agent sessions on the same
machine. They share the working tree, the git index (`.git`), `CLAUDE.md`,
`docs/`, and the signed-commit path. To stop two sessions from editing,
formatting, staging, or committing over each other, take one **repo-wide lease
mutex** before touching shared state.

## Where the lock lives

`<git-common-dir>/qslocks/repo.lock` — normally
`/home/james/aio-bio-automation/.git/qslocks/repo.lock`. Because it uses
`git rev-parse --git-common-dir`, every worktree of this repo shares the same
mutex, and lock state is **never** in the committed tree.

The lock is a directory created with atomic `mkdir`. Its `owner` file records:
`owner`, `task`, `host`, `pid`, `acquired`, `ttl`, `expires` (Unix seconds).
`owner` defaults to `$OPENCODE_SESSION_ID` (`QSLOCK_OWNER` overrides), so
`release`/`refresh` only affect your own session's lock unless you pass
`--owner ID` or `--force`.

## Commands

```sh
scripts/qslock status                       # HELD/STALE/FREE + owner + task + expiry
scripts/qslock acquire --wait 300 --ttl 1800 --task "fix LINK tab"
scripts/qslock refresh --ttl 1800           # extend your own lease
scripts/qslock release                      # give it back when done
scripts/qslock run --wait 300 --task "test" -- go test ./...
```

- `acquire` exits `1` if held and `--wait` (default `0` seconds) expires.
  `--wait 300` polls up to 5 minutes and prints who is holding it.
- `--ttl` is the lease in seconds (default `1800` = 30 min). An expired lease
  (`state: STALE`) is taken over automatically by the next `acquire`.
- `refresh` pushes your own expiry forward; use it if a task will run long.
- `release` removes the lock only if you own it (`--force` overrides).
- `run` acquires, executes the command, and always releases on exit
  (success, failure, or signal).

## Session protocol

1. **Before any write** (editing files, `gofmt -w`, staging, committing, or
   appending to shared docs/chat logs): `scripts/qslock acquire --wait 300
   --ttl 1800 --task "short description"`. If it times out, read `status`,
   wait, or do read-only work until the holder releases.
2. **Read-only exploration** (`cat`, `rg`, `git log`, `go test` that writes
   nothing) can run freely without the lock.
3. **One-shot commands** that touch shared state: prefer
   `scripts/qslock run --wait 300 --task "..." -- COMMAND...`.
4. **Release promptly**: after committing, or before ending a turn where you
   are just waiting on James / the hardware key, `scripts/qslock release`.
   Never sleep while holding the lock.
5. **Do not bypass**: no `rm -rf .git/qslocks`, no `--force` unless `status`
   shows the holder is your own dead attempt or a clearly stale lease.
6. **Signed commits**: still ask James first ("touch the key") per `CLAUDE.md`;
   hold the mutex around the `git commit` itself so two sessions never race
   the index or each other's commit signing.
7. **Chat logs**: each session keeps its own transcript file (this session:
   `docs/CHAT-2026-12-20-deepseek.md`); append under the same mutex so
   concurrent writers don't clobber each other.

## AI log export

`scripts/ai_log` reads the OpenCode session database (read-only) and the bus file
to mirror every lead-subagent prompt, bus message, visible response and final
answer into `docs/CHAT-2026-12-20-deepseek.md` between managed markers. The lead
runs it before commits; do not hand-edit inside the markers.
