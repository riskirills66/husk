# Virtual filesystem browser and embedded text editor — design

## Placement

- **Where:** extend the existing virtual filesystem feature in `src/sandbox.rs`,
  `src/service.rs`, and `src/ui/main_window.rs`. No new module, binary, schema, or dependency.
- **Existing surface:** extend the existing `Virtual filesystem` dialog and the existing
  `vfs_list` / `vfs_import` / `vfs_delete` IPC family; the window already opens it from
  **Sandbox > Virtual filesystem...** after `ensure_admin_grant`.
- **Patterns:** mirror existing `vfs_list` / `vfs_import` / `vfs_delete` helpers and handlers,
  and the native Win32 dialog helpers (`create_dialog`, `label`, `edit`, `button`,
  `show_dialog_error`, `win::modal_loop`) in `src/ui/main_window.rs`.

## Requirements mapping

| Requirement | Where this design answers it |
|---|---|
| R1 | Mode-aware dialog shows `Identity: Dedicated user` or `Identity: Shared identity`; both resolve through existing `package_root` metadata. |
| R2 | Every VFS request checks the connection-bound admin grant; UI opens the dialog through `ensure_admin_grant`. |
| R3 | Browser path field, directory double-click, and `Up` update the relative path within the sandbox root. |
| R4 | Both read and write helpers reuse `confine_sandbox_path`; traversal, absolute, UNC, reparse, and outside-root paths are rejected. |
| R5 | `vfs_read` returns UTF-8 text and the dialog displays it in an embedded modal editor; no external process. |
| R6 | `vfs_write` saves via temp sibling and rename, leaving the original on failure. |
| R7 | Backend rejects NUL, invalid UTF-8, over-limit files, and directories before opening or writing. |
| R8 | Editor tracks `EN_CHANGE` and confirms discard when closing or cancelling dirty text. |
| R9 | Editor shows the server error inline and stays open when `vfs_write` fails. |
| R10 | Successful `vfs_write` adds a `ProfileChange` audit event with profile, relative path, and result, never content. |
| R11 | Missing metadata returns the launch-first guidance message without creating storage. |

## Authorization and access

- Every virtual filesystem request calls `self.grants.check(connection_id, now_ms)` first:
  `vfs_list`, `vfs_read`, `vfs_write`, `vfs_import`, `vfs_delete`. Missing/expired grant returns
  `AuthRequired` and changes nothing. The existing connection-bound 5-minute management grant is
  reused; no separate password store or grant.
- The UI keeps `ensure_admin_grant` before opening the dialog. When a later call returns an auth
  error, the dialog displays the server message; the manager can close and reopen to authenticate.
- Browsing is allowed for isolated profiles only, as today. No host path is accepted from the
  manager, so access is always scoped to the profile's existing sandbox `package_root` metadata.

## Data

- No migrations and no schema change. Storage remains `%ProgramData%\Husk\sandboxes\<guid>`
  metadata plus the existing AppContainer package folder; both Dedicated user and Shared identity
  profiles resolve through the same `sandbox.json` `package_root` field. This spec adds no new
  storage ownership, soft delete, or sweep.
- File content is read/written directly under the profile's existing `package_root`. The browser
  path is relative to that root; `..`, absolute, drive-qualified, UNC, and reparse paths are
  rejected by `confine_sandbox_path`.
- Save is atomic from the manager's point of view: write a temporary sibling file, then replace
  the destination with a rename; on any failure remove the temp and leave the original intact.
- Editable files are UTF-8 text up to `VFS_EDIT_MAX_BYTES = 131_072` bytes (128 KiB); worst-case
  JSON escaping (6 bytes per byte) still fits below the 1 MiB IPC frame cap. NUL bytes and invalid
  UTF-8 are rejected before any write.

## API

| Method | Path | Permission | Request | Response |
|---|---|---|---|---|
| `vfs_list` | existing IPC method | admin grant | `{profile_id, path}` | `{entries}` (existing) |
| `vfs_read` | new IPC method | admin grant | `{profile_id, path}` | `{content}` |
| `vfs_write` | new IPC method | admin grant | `{profile_id, path, content}` | `{ok}` |
| `vfs_import` | existing IPC method | admin grant | `{profile_id, path, source_path}` | `{ok}` (existing) |
| `vfs_delete` | existing IPC method | admin grant | `{profile_id, path}` | `{ok}` (existing) |

- Error envelope is the existing `{code, message}` response. Path confinement failures use
  `vfs_denied`; missing paths use `not_found`; oversized/non-UTF-8 content fails with
  `vfs_denied`. `vfs_read` returns the decoded UTF-8 string in `content`. `vfs_write` never
  accepts a host path.
- No protocol version bump: adding methods is additive on protocol 1.
- Missing sandbox metadata returns `not_found` with the clear message
  `"sandbox storage is not initialized; launch the application once first"`.

## Events / realtime

None. Existing UI events and audit event types are unchanged. A successful `vfs_write` appends a
`ProfileChange` audit event with profile ID, relative path, and result; never content.

## Interface / screen

**Virtual filesystem dialog** (existing `Virtual filesystem` title):

- Identity line: `Identity: Dedicated user` or `Identity: Shared identity` derived from the
  selected profile via `profile_identity_badge`; both modes use the same browser.
- Path field (`Sandbox path`) holding a path relative to the sandbox storage root; `Up` moves to
  the parent directory (empty string at root); `Refresh` lists the typed path; directories are
  shown with a trailing `/` in the list.
- List (`LBS_NOTIFY` list box): double-click a directory to enter it; double-click a regular file
  to open the embedded editor; an `Edit` button opens the selected file. Empty directory shows no
  entries; listing errors appear inline in the dialog's error label. Existing `Import`,
  `Delete`, `Browse…`, and `Close` remain with their existing gates.
- **Embedded editor dialog** (`Edit file` title): label showing `Editing: <relative path>`; a
  scrollable multiline edit control with the loaded content; `Save` and `Cancel` buttons; inline
  error label. `Save` calls `vfs_write` and closes only on success; on failure it keeps the dialog
  and content open and shows the error. `Cancel` / `WM_CLOSE` asks `Discard unsaved changes?`
  when the text was changed (`EN_CHANGE` dirty flag) and closes on `IDYES`. No external process is
  started.
- **States:** loading/list refresh, empty directory, load error (including rejected binary/too
  large file), save error, dirty confirmation. Both identity labels and existing warning
  conventions are preserved; all visible strings are English only.

Visible strings added by this feature:

| Key (source language) | Translation |
|---|---|
| `Identity: Dedicated user` / `Identity: Shared identity` | same (English only) |
| `Up` | same |
| `Edit` | same |
| `Edit file` | same |
| `Editing: <path>` | same |
| `Save` | same |
| `Discard unsaved changes?` | same |

## Style

Native Win32 controls and system colors only; no image assets, webview, custom theme, or new
styling layer. Reuse the existing dialog/control helpers and DPI scaling.

## Lean (ponytail)

- Smallest complete change: two sandbox helpers, two service handlers, one updated dialog, and
  one embedded editor dialog. No new crate, no rich-text library, no file watcher.
- Explicit non-goals: binary/large files, new-file dialog, rename/move, syntax highlighting,
  encoding conversion, registry editing, external Notepad.
- `shortcut: the Win32 multiline edit control may normalize line endings to CRLF; upgrade to a
  rich/raw editor only if a profile needs byte-exact line endings.`

## Repository invariants

- Rust edition 2024, standard library only; no new dependency.
- `bash scripts/check_gate.sh` remains the verification gate; new non-trivial backend helpers
  and the service contract have unit tests in their existing `#[cfg(test)]` modules.
- File contents, passwords, and hashes are never written to the audit log.
- The UI remains a single native Win32 surface; no locale layer and no second management screen.
- Filesystem enforcement remains Windows path confinement/AppContainer storage; this UI adds no
  boundary bypass.

## Decisions

| Decision | Chosen | Rejected | Because |
|---|---|---|---|
| VFS root for both identity modes | existing `sandbox.json` `package_root` | browsing `%USERPROFILE%` or the owner's real profile | it is the sandbox's actual storage root; Shared identity must not expose host AppData |
| editor transport | embedded modal dialog in `husk` | `notepad.exe` or a shell editor | keeps the manager inside the launcher's password-gated boundary and avoids external process trust |
| save strategy | temp sibling + rename | truncate destination in place | a failed/interrupted save must not destroy the existing env/conf file |
| text scope | UTF-8, max 128 KiB, NUL rejected | arbitrary binary editing | protects memory/UI and fits the 1 MiB IPC frame even after worst-case JSON escaping |
| editor implementation | native multiline edit control | new webview/RichEdit dependency | repository stays dependency-free and matches existing dialogs |
| audit detail | profile ID + relative path + result | content or host path | audit must not leak file contents or host paths |

## Risks and rollback

- Risk: reading a huge file into the UI or overflowing the IPC frame; mitigated by the 128 KiB
  server-side cap, rejection before response allocation, and a frame-size test.
- Risk: a save truncating config; mitigated by atomic temp+rename and tests for failed saves.
- Risk: path escape/reparse point; mitigated by reusing `confine_sandbox_path` for both read and
  write plus traversal/reparse tests.
- Rollback: remove `vfs_read`/`vfs_write` handlers and the two helpers and restore the previous
  VFS dialog; no migration or stored data change, so existing sandbox files remain readable.
