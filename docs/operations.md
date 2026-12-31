# Operations

How the running system is installed, released, rolled back and recovered. Facts that can go stale
carry the date they were recorded. Read this page before anything that deletes files, changes a
database, or touches production.

Layout, commands and paths below were recorded on 2026-12-28 for the Windows x64 implementation.
The code and the [windows-sandbox-launcher spec](../specs/windows-sandbox-launcher/) are the
contract; this page is the operating procedure.

Unauthorized-launch detection is best-effort and happens after launch; it cannot prevent initial
file, network, or child-process actions.

## Layout

Husk is a Windows-only, x64, dependency-free-of-hypervisor launcher. One install directory holds
five files side by side; the service only accepts a UI process whose image is the canonical
`husk.exe` beside the running `huskd.exe`:

| File | Role |
|---|---|
| `husk.exe` | Unprivileged UI process for the owner or an allowed administrator. Connects to the management pipe; privileged actions elevate a short-lived helper through UAC. |
| `huskd.exe` | SCM service `huskd` (display name `Husk Sandbox Launcher`). Runs as LocalSystem. |
| `husk-session.exe` | Per-session helper started by `huskd` as SYSTEM in an interactive session. |
| `husk_registry.dll` | Injected 64-bit HKCU registry proxy shim for isolated applications. |
| `husk_registry_x86.dll` | Injected 32-bit build of the same shim for 32-bit isolated applications and children. |

### Service identities

- **`husk.exe`** runs in the interactive session unprivileged, normally as the designated owner;
  any local Administrator may also run it unless `allowed_windows_users` restricts the list. API
  and remote-viewer login always require an explicit `allowed_windows_users` entry; a blank list
  disables API login while local UAC still permits any local Administrator. It uses
  `\\.\pipe\husk-ui`. The pipe DACL denies AppContainer SIDs and allows SYSTEM, Administrators,
  Interactive Users, the owner SID, and resolved SIDs for listed allowed users; the service
  additionally checks that the client is the owner or a local Administrator (optionally
  restricted by `allowed_windows_users`), is not an AppContainer token, and is the canonical
  installed `husk.exe` path. Allowing Interactive Users
  in the DACL lets a newly listed administrator connect to the existing pipe without a restart;
  the post-connect token check is the authorization boundary. Privileged actions run `husk.exe --uac-approve <nonce>`
  through the Windows `runas` verb; the elevated helper records a one-time approval bound to the
  caller's session and the unprivileged launcher redeems it for a five-minute grant.
- **`huskd`** is installed by `huskd.exe install --owner <sid>` with no service account argument,
  so the SCM runs it as LocalSystem. It is auto-start with SCM recovery actions (restart after 5 s,
  then 30 s, then no action, reset period 86,400 s). It owns the store, jobs, WFP filters, launch
  monitor, authentication, audit log, and cleanup; it starts one `husk-session` per active
  interactive session and spawns session hosts on
  `\\.\pipe\husk-session-<session-id>-<nonce>`.
- **`husk-session.exe`** receives a duplicated SYSTEM token retargeted to the interactive session
  and runs on `WinSta0\Default`. It authenticates over the per-session nonce pipe, creates,
  switches, and destroys sandbox desktops on `WinSta0`, registers the lock hotkeys, samples idle
  input, and hosts the per-sandbox registry brokers. It never passes its token to a sandboxed app.
- **Registry broker** runs inside the session host as SYSTEM for one sandbox at a time. Its pipe
  is package-SID-ACL'd (`\\.\pipe\husk-registry-<guid>`), exposes only that sandbox's registry
  namespace, and has no host-write operation.
- **Isolated sandbox process** runs as the selected identity (the owner's existing user SID, or a
  dedicated non-administrator local user `HuskSbx<8 hex>`) with an AppContainer token, Low
  integrity, and a kill-on-close job object; it is never SYSTEM.
- **Launcher-only process** runs with the owner's normal token on `WinSta0\Default` in a job
  object only; it has no AppContainer token, WFP filters, sandbox desktop, or registry shim.

### Data and runtime paths

The store root is `%ProgramData%\Husk` (default `C:\ProgramData\Husk`). The service creates and
protects it with a protected DACL: full control for SYSTEM and Administrators only; ordinary
users, including the owner, reach it through the service rather than directly.

| Path | Contents |
|---|---|
| `config.json` | Schema version 1 config: `owner_sid`, profiles, `permitted_read_only_resources`, `system_components_version`, `api_bind`, `remote_base_url`, `allowed_windows_users`, removed-profile tombstones, `cleanup_required` flags. |
| `config.json.bak`, `auth.json.bak` | One-deep backups written by `huskd install` and `huskd repair` before the corresponding live files are changed. |
| `auth.json` | Legacy Argon2id verifier from older releases; ignored by current authentication builds. |
| `secrets.bin` | DPAPI LocalMachine-protected random passwords for dedicated sandbox users, keyed by profile ID. Only decryptable on the same machine. |
| `state/instances.json` | Launch records for running or locked instances, used for recovery after a service crash or restart. |
| `state/history.jsonl` | Append-only launch history, one JSON record per ended instance; rotated like the audit log. |
| `logs/audit.jsonl` | Append-only security audit log; rotated (see below). |
| `sandboxes/<profile-guid>/sandbox.json` | Sandbox metadata: AppContainer name, package SID, package root path, granted read paths. |
| `sandboxes/<profile-guid>/registry/husk.hiv` | Existing-user mode virtual HKCU hive. Dedicated-user mode uses `HKU\<dedicated-user-sid>` instead. |

Paths outside `%ProgramData%\Husk` that Husk creates:

- **AppContainer profile and package folder**: profile name `HuskSandbox.<profile-guid>`, package
  SID `S-1-15-2-...`. The exact package folder is returned by the Windows AppContainer API and
  recorded in `sandbox.json`; `home`, `appdata`, `appdata\local`, and `temp` subdirectories live
  under it.
- **Dedicated user**: local account `HuskSbx<8 hex>`, its Windows profile directory, and its
  loaded hive under `HKU\<sid>`. It is created when a dedicated-user profile is provisioned and
  is not an administrator. Husk hides it from the Windows sign-in/user picker with a zero
  `SpecialAccounts\UserList` value under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`;
  service startup reapplies the marker for existing profiles, and account deletion removes it.
- **Sandbox desktop**: `WinSta0\HuskSandbox-<profile-guid>-<instance-number>`, created by the
  session host. Windows station and desktop ACLs grant only SYSTEM and that sandbox package SID.
- **WFP**: persistent filters owned by the `HuskSandbox` provider/sublayer and keyed to the
  sandbox package SID. They are not files in the store.

## Deploying

Prerequisites: Windows x64 and the Rust toolchain (edition 2024) for building. Installation itself
needs no shell commands: the installer elevates through UAC, determines the signed-in user from
Explorer's token, registers the service with that owner SID, and adds the Start Menu launcher and
uninstaller shortcuts.

1. Run `bash scripts/check_gate.sh` on the exact commit being deployed; it must end with
   `all checks passed`. The gate does not run the elevated acceptance tests; run those on an
   elevated Windows test host before release (see below).
2. Build the single-file installer:
   ```powershell
   bash scripts/build-installer.sh
   # output: target\release\HuskSetup.exe
   ```
   Or build and stage the single-file installer with one command:
   ```powershell
   bun run build
   # output: dist\HuskSetup.exe
   ```
   The script builds the workspace binaries first and then embeds `husk.exe`, `huskd.exe`,
   `husk-session.exe`, `husk_registry.dll`, and `husk_registry_x86.dll` into `HuskSetup.exe`. Keep the installed five files
   beside each other; the service only accepts the canonical installed `husk.exe` beside
   `huskd.exe`.
3. Double-click `target\release\HuskSetup.exe`, approve the UAC prompt, and confirm the install
   prompt. A first install stops any leftover service, replaces `%ProgramFiles%\Husk`, runs service
   registration with the active interactive user as owner, starts the service, creates the **Husk
   Sandbox Launcher** and **Uninstall Husk** Start Menu shortcuts, and registers the Windows
   Settings uninstall entry (`HuskSetup.exe --uninstall`).
   Re-running it while `huskd` is active stages the new files in `%ProgramFiles%\Husk\.husk-update`
   and starts a detached elevated helper; the helper leaves running sandboxes untouched and swaps
   the service binaries/restarts `huskd` automatically once no sandbox instance is `running` or
   `locked`. The launcher may close briefly at that idle handoff; the helper writes failures to
   `%TEMP%\HuskUpdate-error.log`.
4. Launch **Husk Sandbox Launcher** from the Start Menu. There is no Husk-specific password to set:
   privileged actions open a **Windows UAC prompt**; approve it with the owner account or an
   allowed local Administrator (Windows Hello/PIN works when Windows accepts it). The elevated
   helper's account must be the owner or a local Administrator in **Sandbox → Allowed Windows
   users...** (blank allows any local Administrator). The list is an allowlist, never a grant of
   administrator rights. Switching to or attaching an already-running sandbox screen (**Switch** or
   **Launch** on an active profile) requires the same grant; the launcher caches
   `grant_expires_at`, so repeated actions within five minutes do not re-prompt. Grants last five
   minutes and are revoked when the UI disconnects; approvals and failures are audited.
5. Smoke-test the install: the service should be running, the Start Menu shortcut should open the
   launcher without a console window, and `%ProgramData%\Husk\config.json` plus
   `logs\audit.jsonl` should exist. Create a Launcher-only test profile, launch and terminate it,
   and confirm audit entries. Run the elevated acceptance command below for the OS-boundary smoke
   set.
6. Service maintenance commands (`huskd repair`, `stop`, `start`, `uninstall`, `purge`) remain
   available to an elevated administrator for recovery and direct rollback; normal installation and
   removal use `HuskSetup.exe` and Windows Settings. **Uninstall Husk** in the Start Menu asks
   whether to remove only the installation (keeping sandboxes, VFS, settings, and dedicated Windows
   users in `%ProgramData%\Husk`) or to remove the installation and all sandbox/VFS data (including
   dedicated Windows users and the entire store).

## Rollback

There is no database and no migration framework. Config, auth, secrets, and sandbox metadata are
JSON files with independent `schema_version` fields, all currently version 1. A newer or unknown
schema version is refused by preflight (`repair` and service startup), never guessed or upgraded
in place. Rollback is therefore binary/config replacement, not state migration.

Rollback sequence for a bad release:

1. Terminate running sandbox instances from the UI and stop the service:
   ```powershell
   & 'C:\Program Files\Husk\huskd.exe' stop
   ```
2. Put back the previous release's `husk.exe`, `huskd.exe`, `husk-session.exe`,
   `husk_registry.dll`, and `husk_registry_x86.dll` together in the same install directory.
3. If the bad release changed `config.json` incompatibly, restore `config.json.bak` over the live
   file while the service is stopped. It is a one-deep backup of the previous contents.
4. Re-register and start the restored release, validating the config first:
   ```powershell
   & 'C:\Program Files\Husk\huskd.exe' repair
   ```
   Then repeat the smoke check. `repair` keeps `%ProgramData%\Husk` state (profiles, logs,
   sandboxes) intact while refusing an unsupported schema.
5. If the release must be removed rather than downgraded, run the Start Menu **Uninstall Husk**
   shortcut or Windows Settings and choose installation-only to keep profiles, or full removal to
   delete sandboxes and VFS. For direct service maintenance, `huskd.exe uninstall` removes only the
   SCM service; `huskd.exe purge` deletes every sandbox/VFS, AppContainer profile, dedicated
   Windows user/profile, sandbox registry hive, WFP filter, and the `%ProgramData%\Husk` store.
   The ProgramData store remains after installation-only or plain `uninstall`, so reinstalling a
   compatible release restores profiles.

Irreversible steps: deleting `%ProgramData%\Husk`, deleting a sandbox's files/hive, deleting a
dedicated Windows user/profile, and losing `secrets.bin` (dedicated-user passwords cannot be
decrypted on another machine). Rollback with the files above is reversible; a full purge is not.

## Sandbox backups and HTTP API

- **Backup/restore (UI, API, or `backup_sandbox` / `restore_sandbox` RPC):** use the toolbar
  **Backup…** / **Restore…** actions. A backup is one `.huskbackup` single-file VFS image containing
  the profile definition, sandbox metadata, VFS tree (except the regenerated `.husk-runtime`
  staging), the existing-user virtual registry hive when present, and a DPAPI LocalMachine-protected
  dedicated-user secret blob. Back up only a stopped sandbox. Restore validates the archive, resets
  existing storage for that profile, stages the image under the protected metadata root, and applies
  the VFS/registry data inside the next launch. Dedicated-user restore keeps the local `HuskSbx…`
  account when it still exists with the recorded SID and a usable secret; if the account is missing
  or its SID differs, restore creates a dedicated `HuskSbx…` account (reusing the recorded name when
  free), reuses the backed-up password only when its DPAPI blob decrypts on this machine, otherwise
  generates a fresh password, and records the new SID. A deleted account's original SID is never
  restored, and cross-machine restore recreates the identity rather than preserving the old machine's
  SID.
- **Local HTTP API:** while `huskd` is running, OpenAPI is served at
  `http://127.0.0.1:8765/openapi.json` and Swagger UI at `http://127.0.0.1:8765/docs` (Swagger
  assets load from unpkg when online). `/health`, `/openapi.json`, `/docs`, and `/remote/<id>` are
  unauthenticated; every `/api/*` route except `POST /api/auth/login` requires `Authorization:
  Bearer <session-token>`. Login accepts a JSON `{"username","password"}` body, requires a
  nonblank `allowed_windows_users` list and an enabled local Administrator listed in it, validates
  live against Windows with `LogonUserW`, shares the management rate limiter, and returns a random
  session token. Sessions expire after 5 minutes idle or 6 hours maximum; `POST /api/auth/logout`
  revokes one and `GET /api/auth/session` reports the current session. Tokens are memory-only and
  service restart clears them. The OpenAPI document covers profile CRUD, launch/terminate/lock/
  unlock/switch/minimize, reset/delete, permitted paths, network, identity, backup/restore,
  JSON VFS list/read/write/import/delete, local Explorer++ launch, settings, remote URL/display,
  and auth. In the launcher, **Sandbox → Allowed Windows users...** edits
  `allowed_windows_users` (blank leaves API/remote login unavailable while UAC still allows any
  local Administrator).
  In the launcher, **Sandbox → Remote / API settings...** edits the listener address
  (`"api_bind"` in `%ProgramData%\Husk\config.json`, default `127.0.0.1:8765`) and the optional
  public VNC URL base (`"remote_base_url"`, for example `https://vnc.example.com`), applying
  listener changes immediately. The public base is used only when copying or displaying the VNC
  URL; point that domain/TLS reverse proxy at the API listener. Set a specific LAN IP or
  `0.0.0.0:8765` only on a trusted network/VPN or behind a TLS reverse proxy, because HTTP carries
  the Windows administrator username/password and remote display token.
- **Per-container web remote viewer:** open
  `http://127.0.0.1:8765/remote/<application-id>` (the unique display name also works, for example
  `/remote/saldo_monitor`; use `http://<lan-ip>:8765/remote/<application-id>` after setting
  `api_bind`). The launcher's **More ▾ → Copy VNC URL** menu action and right-click action copy the
  selected profile's URL (`<remote_base_url>/remote/<profile-id>`, or
  `http://<api_bind>/remote/<profile-id>` when no public base is set) to the clipboard; the same
  URL is returned by `GET /api/applications/<id>/remote/url` and in application list/detail JSON.
  Enter a Windows local Administrator username and password from `allowed_windows_users`; the page
  logs in through `/api/auth/login` and opens a WebSocket stream
  (`/api/applications/<id>/remote/ws?token=...`). The viewer shows one sign-in screen, then
  the remote desktop fills the browser viewport; there are no clipboard buttons because Ctrl+V works
  through the shared Windows clipboard. Framing carries RFB-style binary
  updates with lossless zlib-compressed RGB pixels (64x64 changed tiles, or a full frame initially
  or when most tiles change) and sends mouse, keyboard, wheel, and Unicode text back to that
  container over the same socket. The application must be running
  and unlocked. Starting a remote session switches the local interactive desktop to that container
  (WinSta0 has one active desktop), so use it from another device or expect the host display to
  show the container; only one container can be remoted at a time. Minimizing the sandbox or
  switching to another desktop pauses the stream with a status message in the viewer; restoring
  the container desktop resumes frames automatically. Thirty minutes without remote input
  disconnects the stream. Clipboard support is text-only through the shared Windows clipboard
  (Ctrl+C/Ctrl+V inside the remote desktop); no host/default desktop
  endpoint exists.

## Explorer++ VFS browser

- The **More ▾ → Explorer++ VFS** action or right-click **Open VFS in Explorer++** menu item opens the
  selected isolated profile's VFS root directly in Explorer++; Husk has no separate built-in VFS
  window. Explorer++ downloads on first use: Husk fetches the official `1.4.0` release zip from
  `github.com/derceg/explorerplusplus` over HTTPS, verifies the pinned SHA-256 (`explorerpp_x64.zip`
  or `explorerpp_x86.zip`), extracts only flat files with size limits, and caches them in
  `C:\ProgramData\Husk\third-party\explorerplusplus\1.4.0\<arch>`. The downloaded license is
  `License.txt` in the same directory; Explorer++ is GPLv3 and is not bundled in Husk.
  It runs on the default desktop as the signed-in owner, not as SYSTEM or inside the sandbox
  AppContainer. The launcher raises the new Explorer++ window to the foreground so it draws above
  the Husk window when summoned. The first use requires outbound HTTPS access to GitHub; failure
  is reported in a message box and no VFS window opens.
- Before launch, `huskd` adds the interactive owner SID to its own per-sandbox package storage ACL
  so the browser can read and manage the VFS for both shared and dedicated identities. This also
  repairs older sandbox trees that predate the owner ACE, so no manual relaunch is required. It does
  not alter Windows OS files, registry ACLs, or host application permissions.
- The browser is launched under a job owned by `huskd`; stopping the service closes it. It can
  navigate outside the VFS directory using the owner's normal file access, so treat it as a local
  file manager opened for convenience, not as a security boundary.

## Backups

- **Automatic**: `huskd.exe install` and `huskd.exe repair` copy an existing `config.json` (and
  legacy `auth.json` if present) to `config.json.bak` and `auth.json.bak` in `%ProgramData%\Husk`
  before changing them. Each backup is overwritten on the next install/repair, so only one prior
  version is kept.
- **Not backed up automatically**: `secrets.bin`, `state/instances.json`, `state/history.jsonl`,
  `logs/audit.jsonl`, sandbox directories/hives, AppContainer package folders, and dedicated
  Windows user profiles.
- **Full backup**: stop the service, copy `%ProgramData%\Husk` to protected backup storage, and
  use a machine/system backup if sandbox package folders and dedicated-user profiles must be
  preserved. Preserve `secrets.bin` with the same machine's DPAPI scope; it cannot be moved to a
  different machine and decrypted.
- **Restoring the automatic backups**: stop the service, copy `config.json.bak` over the live
  file, then run `huskd.exe repair` and confirm the service starts and UAC approval succeeds.
  The unit test `service::tests::backup_and_repair_preflight_and_orphan_cleanup`
  checks the backup copy and future-schema refusal; no automated live restore test exists.
- **Changed or lost Windows administrator password**: local launcher actions use UAC approval and
  still work with Windows Hello/PIN or a passwordless Microsoft account. The remote viewer and
  HTTP API require an enabled local Administrator with a real Windows password that is listed in
  `allowed_windows_users`; use that account's username and password, and update the password in
  Windows directly (Husk stores no Windows password). Changing a Windows password does not revoke
  an already issued API session; it ends within 5 minutes idle or 6 hours maximum, or immediately
  via logout/restart. If an account is no longer in `allowed_windows_users` or the local
  Administrators group, approve UAC with the owner/another allowed administrator and edit
  **Sandbox → Allowed Windows users...**; saving the list revokes sessions no longer allowed.
  There is no Husk password backdoor.

## Destructive commands

Read this section before running anything that deletes sandbox data or users. Prefer reset or
backup over deletion; deletion of sandbox data and Windows users cannot be undone.

| Action / command | Effect | Preserves | Preconditions |
|---|---|---|---|
| **Reset sandbox data** (UI → `reset_sandbox` IPC) | Terminates the running tree, stops the registry broker, switches to the default desktop, destroys the sandbox desktop, revokes permitted read grants, deletes the virtual registry hive, package folder, and AppContainer profile. | Profile definition in `config.json`, dedicated Windows user and its profile, logs/history, audit log. | Management authentication grant (5 min). On any failed step, sets `cleanup_required` and blocks launch until cleanup succeeds. |
| **Delete sandbox data** (UI → `delete_sandbox`, `delete_user` false) | Everything reset does, then removes the profile from `config.json` and appends a removed-profile tombstone for the process monitor. | Dedicated Windows user/profile and its DPAPI secret (unless `delete_user` is set), logs/history. | Management authentication grant. |
| **Delete sandbox data → "Delete Windows user and profile"** (`delete_user: true`) | Includes `DeleteProfileW` for the dedicated user's Windows profile directory and `NetUserDel` for the local account, plus removes the stored DPAPI secret. | Logs/history and audit log. | Management authentication grant; checkbox is offered only for dedicated-user profiles. Irreversible. |
| **`huskd.exe repair`** | Removes orphaned sandbox directories/AppContainer profiles not owned by a configured profile and clears stale WFP filters; backs up config/auth first. | Configured profiles and their sandbox data. | Elevated; valid `config.json` with supported schema. |
| **`huskd.exe uninstall`** | Stops and deletes the `huskd` SCM service. Does not delete install files, `%ProgramData%\Husk`, AppContainer profiles, dedicated users, or persistent WFP filters. | Everything on disk and all OS identities. | Elevated. Run after terminating sandboxes. |
| **`huskd.exe purge`** | Cleans every configured sandbox (revokes grants, deletes registry hives, package/VFS folders, AppContainer profiles, dedicated Windows users/profiles), removes remaining orphan sandbox storage, clears `HuskSandbox` WFP filters, and deletes `%ProgramData%\Husk`. | Installed program binaries, SCM service, Start Menu shortcuts, and Windows uninstall registration. | Elevated; run after stopping the service and terminating sandboxes. Irreversible. |
| **Full purge (manual)** | After uninstall and with the service stopped, delete `%ProgramData%\Husk`; remove remaining AppContainer profiles/dedicated users through the UI before uninstall where possible, or with Windows administration tools afterward. Prefer the uninstaller's full-removal option or `huskd.exe purge`. | Nothing from Husk unless separately backed up. | Elevated; explicit owner decision. Irreversible. |

`cleanup_required` is a fail-closed state: if reset/delete fails partway, the UI blocks launches
until cleanup is retried successfully. `huskd repair` removes orphaned sandboxes from the store
but does not delete dedicated Windows accounts; remove those through the UI's
`delete_sandbox` with `delete_user` or manual administration.

## Observability and smoke tests

### Audit and diagnostic locations

- **Security audit log**: `%ProgramData%\Husk\logs\audit.jsonl`, append-only JSONL. Each line is
  one UTC RFC 3339 timestamped event with `actor`, `event`, optional `profile_id`, `session_id`,
  `pid`, `idle_ms`, `detail`, and `result`. Events cover launches, terminations, unauthorized
  terminations, authentication failures and successes, profile and identity changes, cleanups,
  locks/unlocks, session lock, recovery, policy failures, and unverified processes. Detail strings
  are sanitized and entries redact secret keys (`password`, `current_password`, `new_password`,
  `passwd`, `secret`, `token`, `contents`, `file_contents`); passwords and file contents are never
  logged.
- **Rotation**: `audit.jsonl` and `state/history.jsonl` rotate by size at 10 MiB per file and keep
  five files total: the active file plus `.1` through `.4` (oldest deleted). Rotation is checked
  before each append and each write is flushed with `sync_data`.
- **Active state**: `%ProgramData%\Husk\state\instances.json` holds current launch records;
  `%ProgramData%\Husk\state\history.jsonl` holds ended-instance records.
- **Service diagnostics**: `huskd` and `husk-session` write startup/runtime errors to stderr, not
  to a dedicated log file. Use the SCM status (`sc.exe query huskd`) and the audit log. The UI
  shows service/connection errors and audit-unavailable events; a launch fails closed if its
  audit record cannot be written.

### Smoke and acceptance commands

```powershell
# Static/tests gate (from the repository root); expected final line:
# all checks passed
bash scripts/check_gate.sh

# Service health after install/start; expect STATE : 4 RUNNING
sc.exe query huskd

# Elevated Windows acceptance suite (compiled always; ignored unless HUSK_ACCEPTANCE=1).
# Requires an elevated test host and a supported Windows build; must run serially.
$env:HUSK_ACCEPTANCE = '1'
cargo test --test acceptance -- --ignored --test-threads=1
```

The elevated suite covers WFP block filter install/remove and reconciliation, no-VM dependency,
launcher-only never creating AppContainer/filters, token and session binding, registry broker
isolation from host HKCU, restricted-path and junction rejection, desktop ACL/switch rules, and
lock/unlock/cleanup fail-closed behavior. It is skipped by the normal gate because it needs an
elevated Windows host. The UI smoke check is launching `husk.exe` as the owner, connecting to the
service, creating a profile, launching, locking/unlocking where applicable, and terminating it
while `audit.jsonl` records the events.
