# Development rules and workflow

How work lands in this repository. These rules bind people and agents alike. Procedures live in
the repository's skills under [`.agents/skills/`](../.agents/skills); `AGENTS.md` tells agents
which one to load. Facts that can go stale carry the date they were recorded.

## Ground rules

- **Stack:** Rust binary crate `husk` (edition 2024). No third-party crates yet; adding one needs
  a real call site and a reason `std` is insufficient. Product code never depends on Bun.
- **One gate.** `bash scripts/check_gate.sh` runs `cargo fmt --check`, `cargo clippy --all-targets
  -- -D warnings`, `cargo test`, then `bun test scripts/memory scripts/live`, in the order that
  fails fastest. It is the only definition of green; a change may not add to its failures.
- **Loop first.** Before reading, `bun run memread "<task>"`; plan freely, then before editing
  `bun run claim "<globs>" "<task>"` (waits up to five minutes for an overlapping claim, then
  exits 1 with `OVERLAP (same paths)`); on hand-back, `bun run release "<what landed>"`. Memory
  holds durable facts and their reasons, not work logs or secrets.
- **Ponytail.** Smallest complete change: reuse before adding; no unrequested dependency,
  abstraction or option; split by responsibility, not line count; mark shortcuts
  `shortcut: <limit>, <when to upgrade>`; review with `ponytail-review`; ledger deferred
  shortcuts with `ponytail-debt`.

## Toolchain

- **Rust:** `cargo build`, `cargo test`, `cargo fmt`, `cargo clippy --all-targets -- -D warnings`
  (rustc/cargo on PATH). Edition 2024 requires a current stable toolchain. Run
  `rustup target add i686-pc-windows-msvc` to build and gate the 32-bit shim.
- **Bun:** 1.4+ for the loop scripts only; `bun run <script>` from `package.json`.
- **Windows:** bun does not resolve MSYS `/c/...` paths — pass `C:/...`/`E:/...` or `cd` first.
- **Tests:** unit tests live beside the code in `#[cfg(test)]` modules and stay deterministic and
  offline.

- **Agent memory** (`scripts/memory/mem.ts`): `bun run memwrite`, `memread`, `memedit`,
  `memdelete`. Configuration is `MEMORY_EMBED_*` in `.env`; without `MEMORY_EMBED_MODEL` every
  command refuses rather than pretending the store is empty. Vectors live beside the text in
  `memory/<stamp>-<sha6>.json`, so a clone searches offline.
- **Parallel sessions** (`scripts/live/live.ts`): `claim`, `live`, `release` and `release --id
  <session>`; state lives in the untracked `.agents/live/`. Claims stick until released, a claim
  whose owning harness process on this host is gone is pruned automatically, and an overlapping
  `claim` waits `LIVE_WAIT_SEC` (300s) before exiting 1. `LIVE_TTL_MIN > 0` restores an idle expiry.

## Workflow

1. **Small change:** edit, run the gate, commit, update skill/docs/memory if the change made one stale.
2. **Feature over three files or one session:** `specs` skill — write
   `specs/<slug>/{requirements,design,tasks}.md` until
   `python .agents/skills/specs/references/spec-check.py specs/<slug>` prints `ok`, then hand the
   tasks to the `worktree` skill, which runs one subagent per lane in its own worktree, reviews
   every `Verify:`, merges in the printed order and runs the gate on the merged tree.
3. **After every merge:** tick `tasks.md`, append the execution log with SHAs and real numbers,
   fix stale docs in the same commit, and write a memory only for a fact no file states.

Migrations and schema changes: none yet; when durable state lands, record the numbering rule and
data-retention ownership here.

Versioning: `Cargo.toml` `package.version` follows semver — breaking CLI/behavior changes bump
major, features bump minor, fixes bump patch; docs/scripts-only changes do not bump.

## Verification

- Run `bash scripts/check_gate.sh` after the last edit; never yield a code change unverified.
- A change that keeps behaviour needs the project's static check. A behaviour change needs the
  tests of the changed code and its callers. Every edge case the request names must be run.
- UI changes: verify the actual surface in a browser or terminal, in both themes/locales where the
  product has them.
- New tests only on request or for edge cases; keep them deterministic and isolated.
- Delete throwaway scripts after the smoke proof. Docs/changelog only when user-visible behaviour
  changed, in the repository's own wording.
