# Virtual filesystem browser and embedded text editor — tasks

> Base: commit `169cc22` on `master`. Every lane starts from that commit and runs
> `bash scripts/check_gate.sh` before reporting; per-task `Verify:` is the smallest check for the
> task. Do not commit under `specs/`, bump versions, or push from a lane.

## Lane A — storage contract and service IPC
> Files: `src/sandbox.rs`, `src/service.rs`

### T1.1 — Sandbox text read/write with confinement
- Requirement: R4, R5, R6, R7
- Files: `src/sandbox.rs`
- Depends on: none
- Verify: `cargo test --lib vfs_text` → passes and covers UTF-8 read/write, size-limit/NUL/invalid-UTF-8 rejection, traversal/root/outside rejection, directory rejection, and original file retained after a failed save
- Notes: add `pub const VFS_EDIT_MAX_BYTES: usize = 128 * 1024;`, `pub fn vfs_read_text(root: &Path, requested: &str) -> Result<String, SandboxError>`, and `pub fn vfs_write_text(root: &Path, requested: &str, content: &str) -> Result<(), SandboxError>`. Reuse `confine_sandbox_path`; reject empty paths and directory targets; require the parent directory to exist; save via a temporary sibling plus rename and clean up the temp on failure. Do not write directly to the destination. Keep the worst-case JSON-escaped request/response below the 1 MiB IPC frame cap.

### T1.2 — Service VFS read/write IPC with admin grant
- Requirement: R2, R4, R5, R6, R7, R10, R11
- Files: `src/service.rs`
- Depends on: T1.1
- Verify: `cargo test --lib vfs_service` → new test passes: unauthenticated `vfs_list`, `vfs_read`, `vfs_write` return `AuthRequired`; after authentication, fake-metadata `ExistingUser` and `DedicatedUser` profiles can list/read/write inside their `package_root`; saved edits are audited without file contents; failed saves leave the original file intact
- Notes: add routing and handlers `handle_vfs_read` / `handle_vfs_write` with exact JSON from `design.md`; check `self.grants.check` before profile lookup or filesystem access; audit successful saves as `ProfileChange` with profile ID, relative path, and result only (never content). Change the missing-metadata message to `"sandbox storage is not initialized; launch the application once first"`. Keep existing `vfs_list`/`vfs_import`/`vfs_delete` behavior and gates.

## Lane B — virtual filesystem browser and embedded editor
> Files: `src/ui/main_window.rs`

### T2.1 — Browseable VFS with embedded text editor
- Requirement: R1, R2, R3, R5, R6, R7, R8, R9
- Files: `src/ui/main_window.rs`
- Depends on: T1.2
- Verify: `cargo test --lib vfs_path` → new path-helper tests pass, then `cargo test --lib` → all lib tests pass on Windows
- Notes: pass the selected `Profile` into `run_vfs_dialog`; show `Identity: <profile_identity_badge>`; add `Up` and `Edit` buttons plus double-click handling (`LBS_NOTIFY`/`LBN_DBLCLK`) to enter directories and open files; call the new `vfs_read` / `vfs_write` methods from `design.md`; implement the embedded `Edit file` dialog with a multiline edit, dirty tracking (`EN_CHANGE`), `Discard unsaved changes?` confirmation, inline error on read/save failure, and keeping the dialog open on save failure. Reuse existing native dialog helpers and DPI scaling; no external process. Add a small unit test for relative path join/parent helpers (`vfs_join_path`, `vfs_parent_path`).

## Execution log — 2026-12-29

| Lane | Tasks | Commits |
|---|---|---|
| A | T1.1 → T1.2 | `31426d6`, `1954b23` |
| B | T2.1 | `5f5951a` |

- Base `3e38c15`; merged `3e38c15..advisor/vfs-a` then `3e38c15..advisor/vfs-b`, no conflicts.
- Dispatcher review lowered `VFS_EDIT_MAX_BYTES` from 1 MiB to 128 KiB and added a worst-case
  JSON-frame test: 1 MiB of control characters would exceed the protocol's 1 MiB frame cap.
- Dispatcher updated parent design/docs and bumped the feature version to `0.2.0`.
- Interactive GUI smoke was skipped because the installed service was purged and this run has no
  live service/desktop; unit and protocol coverage passed.

