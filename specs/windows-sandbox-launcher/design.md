# Windows sandbox launcher — design

## Scope and shape

Windows-only, x64, Rust 2024 binary crate. It does not replace Explorer and does not use a
hypervisor, virtual machine, container image, or second Windows installation. The security
boundary is Windows itself: an AppContainer token derived from the selected identity, NTFS ACLs,
a job object, WFP filters, and a launcher-owned desktop on `WinSta0`.

The repository starts with one source file. This design grows it into one library plus three
binaries and one injected registry shim crate:

```text
Cargo.toml                      [lib] husk; bins husk, huskd, husk-session; workspace member crates/husk-registry
Cargo.lock
src/main.rs                     husk UI entry wiring only
src/lib.rs                      module exports and shared run helpers
src/model.rs                    Profile, LaunchMode, IdentityMode, NetworkPolicy, AppLockConfig, LaunchRecord, Instance
src/config.rs                   JSON load/save, validation, atomic replace, ProgramData layout
src/auth.rs                     Argon2id hash/verify, setup/change password, rate limiter
src/audit.rs                    append-only JSONL security log with rotation
src/ipc.rs                      framed JSON protocol, request/response/event types, named-pipe ACLs
src/service.rs                  huskd SCM service, owner check, management grants, privileged operations
src/session.rs                  husk-session per-session host, desktop creation/switching, hotkeys, registry brokers
src/identity.rs                 dedicated user lifecycle, DPAPI secret, token/session validation, env
src/sandbox.rs                  AppContainer profile, ACL grants, sandbox paths, reset/delete
src/network.rs                  WFP provider/sublayer, policy-to-filter planning
src/launcher.rs                 launch plan, suspended create, job assignment, launch records
src/monitor.rs                  WMI process watch, policy decisions, graceful/forced tree termination
src/applock.rs                  per-sandbox state machine, idle timer, lock/unlock, recovery
src/ui/mod.rs                   Win32 app bootstrap, message loop, DPI, tray/status
src/ui/main_window.rs           profile list, management dialogs, virtual filesystem view
src/ui/lock_screen.rs           full-screen launcher lock screen and password prompt
src/bin/huskd.rs                service binary entry wiring
src/bin/husk-session.rs         session-host binary entry wiring
crates/husk-registry/Cargo.toml     cdylib husk_registry.dll
crates/husk-registry/src/lib.rs     HKCU registry proxy hooks and child injection hooks
tests/acceptance.rs             elevated Windows acceptance tests, compiled always, ignored unless HUSK_ACCEPTANCE=1
```

`src/main.rs`, `src/bin/huskd.rs`, and `src/bin/husk-session.rs` contain entry wiring only. Each
other file owns one responsibility. `src/ui/` follows the existing native-control style of the
repository: no webview, no widget toolkit.

### Dependencies

| Crate | Why `std` is not enough |
|---|---|
| `windows-sys` (Win32 features used) | FFI bindings for tokens, AppContainer, ACLs, WFP, jobs, WMI, desktops, registry, SCM, named pipes, DPAPI, and cryptography RNG |
| `serde` + `serde_json` | JSON profile, IPC, and audit serialization; `std` has no JSON parser/serializer |
| `argon2` | Argon2id password hash and verification; never hand-roll password hashing |
| `detour` in `crates/husk-registry` only | x64 inline function detouring for the HKCU registry proxy; `std` has no hooking support |

No other crate is added without a call site in the same change. GUIDs come from `CoCreateGuid`;
random secrets from `BCryptGenRandom`; no `uuid` or `rand` crate. `husk-registry` is a separate
cdylib so the UI/service binaries do not carry hooking code.

## Invariant checklist

### Placement

- **Where it lives:** all product code is in this crate under `src/`; the injected registry shim is
  the only workspace member (`crates/husk-registry`). There is no existing product surface to
  extend: the repository has only a hello-world `src/main.rs`. The entry wiring stays there.
- **New surfaces:** one `husk` UI, one `huskd` LocalSystem service, one `husk-session` per active
  interactive session, and one registry shim DLL. The service and session host are infrastructure
  required to act with system privileges without using those privileges as the application identity.
- **Patterns:** match the repository's Rust 2024 style, module-per-responsibility, `#[cfg(test)]`
  tests beside code, no `TODO`/placeholder code, no dead-code suppression, no underscore-silenced
  variables. `AGENTS.md` and `docs/development.md` are the normative style pages.

### Authorization and access

- The installer designates one **owner SID** (`huskd install --owner <sid>`), normally the
  interactive user who installed the launcher. Only a client process whose token carries that SID
  and is **not** an AppContainer token may connect to the management pipe. AppContainer tokens
  include `ALL APPLICATION PACKAGES` and `ALL RESTRICTED APPLICATION PACKAGES`, which the pipe
  DACL denies; the service re-checks `TokenIsAppContainer == 0` and the client process image path.
- The sandbox administrator password is an application-level secret independent of Windows
  accounts and UAC. It is stored only as an Argon2id PHC hash in `auth.json` with a 16-byte random
  salt (m=64 MiB, t=3, p=1), never plaintext and never in the UI's persistent state. First-run
  setup requires the owner and an uninitialized store. Change requires the current password.
- **No password:** list/profile view, launch, terminate, status, lock, and switching to a sandbox
  that is already unlocked.
- **Admin grant:** add/remove/edit profiles, permitted directories, network policy, virtual
  filesystem browse/import/delete, reset/delete data, identity mode change, AppLock settings,
  password change, and the "delete Windows user" option. A successful password check creates a
  connection-bound grant in service memory for 5 minutes; every gated request checks the grant.
  No password is cached in the UI. Grant ends on disconnect, expiry, or service restart.
- **Unlock:** each unlock request carries the password; the service validates it, records the
  result, and sends a one-shot unlock to the owning session host. It does not create an admin
  grant.
- **Rate limit:** 5 failed checks in 5 minutes start a 30-second cooldown, doubling to a 300-second
  cap. Successful authentication of that purpose clears its counter. State is in service memory,
  failures are audited, and cooldowns are returned to the UI as remaining seconds.
- **Object access:** profile and instance operations are checked against the owner SID and the
  requesting session; a profile is never accepted by id alone from an untrusted session. Sandboxed
  processes cannot open the UI/service pipes or launcher-owned files because their AppContainer
  token lacks the required SID and the pipe DACL denies AppContainer SIDs.

### Data

- No database and no migrations yet. Durable state is JSON under
  `%ProgramData%\Husk\`:
  - `config.json` — schema version, owner SID, profiles, permitted read-only resources, system
    component allowlist version, network endpoint rules, removed profile tombstones.
  - `auth.json` — password hash and parameters (absent until first-run setup).
  - `secrets.bin` — DPAPI LocalMachine-protected random passwords for dedicated sandbox users.
  - `state/instances.json` — active and locked sandbox instances for crash recovery.
  - `state/history.jsonl` — launch records (profile, user SID, session, PID, start time, launch
    mode, identity mode, idle timeout, terminal status).
  - `logs/audit.jsonl` — audit events per R52.
  - `sandboxes/<profile-guid>/` — sandbox metadata and, for the registry broker, the virtual hive
    file; writable application data lives in the AppContainer package folder.
- ACLs: `%ProgramData%\Husk` and all files above are SYSTEM + Administrators full, owner SID has no
  direct file access (UI goes through IPC). This keeps the password verifier and secrets out of the
  owner's writable profile and out of any sandbox.
- Writes use temp file + `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` so a
  crash never leaves half a profile. Config writes are serialized by a service mutex.
- **Deletion:** hard delete. Reset/delete removes the sandbox's AppContainer profile/storage,
  virtual registry hive, sandbox metadata, and ACL grants; Dedicated delete additionally removes
  the Windows user and profile. No soft-delete column or tombstone except the removed-profile
  process-name record needed by R32.
- **Retention:** `history.jsonl` and `audit.jsonl` rotate at 10 MiB, keeping 5 files; no sweep job.
  Audit entries never contain passwords or file contents. Launch records are kept per instance
  until the process tree ends and then in history.

### API

There is no HTTP API. Local IPC is a length-prefixed JSON frame (4-byte little-endian length, max
1 MiB) over `\\.\pipe\husk-ui` for the UI and a nonce-protected internal pipe for the service and
each session host. Every request has `{id, method, params}`; every response has
`{id, ok, result}` or `{id, ok:false, error:{code,message}}`. Error codes:
`auth_required`, `auth_failed`, `rate_limited`, `invalid`, `not_found`, `conflict`,
`session_unavailable`, `identity_failed`, `policy_failed`, `vfs_denied`, `internal`.
The UI pipe DACL grants owner SID + SYSTEM/Administrators and denies `ALL APPLICATION PACKAGES`
and `ALL RESTRICTED APPLICATION PACKAGES`. The service verifies the client's SID, image path, and
session.

| Method | Permission | Request | Response |
|---|---|---|---|
| `hello` | pipe only | `{protocol:1}` | `{owner, has_password, profiles, instances}` |
| `setup_password` | owner, store uninitialized | `{password}` | `{ok}` |
| `list` | none | `{}` | `{profiles, instances}` |
| `launch` | none | `{profile_id, session_id}` | `{instance}` |
| `terminate` | none | `{profile_id}` | `{ok}` |
| `switch` | none when Unlocked; password when Locked | `{profile_id}` | `{ok}` |
| `lock` | none | `{profile_id}` | `{ok}` |
| `unlock` | password | `{profile_id, password}` | `{ok}` |
| `authenticate` | password | `{password}` | `{grant_expires_at}` |
| `add_profile` | admin grant | profile JSON | `{profile}` |
| `update_profile` | admin grant | `{profile}` | `{profile}` |
| `remove_profile` | admin grant | `{profile_id}` | `{ok}` |
| `set_permitted_paths` | admin grant | `{profile_id, paths}` | `{profile}` |
| `set_network` | admin grant | `{profile_id, policy, endpoints}` | `{profile}` |
| `vfs_list` | admin grant | `{profile_id, path}` | `{entries}` |
| `vfs_read` | admin grant | `{profile_id, path}` | `{content}` |
| `vfs_write` | admin grant | `{profile_id, path, content}` | `{ok}` |
| `vfs_import` | admin grant | `{profile_id, path, source_path}` | `{ok}` |
| `vfs_delete` | admin grant | `{profile_id, path}` | `{ok}` |
| `reset_sandbox` | admin grant | `{profile_id}` | `{ok}` |
| `delete_sandbox` | admin grant | `{profile_id, delete_user}` | `{ok}` |
| `change_identity` | admin grant | `{profile_id, identity_mode}` | `{profile}` |
| `change_password` | admin grant + current password | `{current, new}` | `{ok}` |

`launch`, `terminate`, and `lock` never consult the password. `switch` on a Locked sandbox is
routed to `unlock`. Changing a running profile's settings writes the new profile and marks the
instance `restart_required`; identity changes are refused while the instance exists because they
must not migrate data. The protocol is versioned by `protocol:1`; unknown versions are rejected,
not downgraded.

### Events / realtime

The UI pipe is duplex; the service pushes `{event, version, payload}` frames:
`profile_changed` (profile), `instance_changed` (instance), `lock_changed` (profile_id, state),
`unauthorized_termination` (profile_id, process image, pid, timestamp), and
`audit_unavailable` (path, error). Events carry only data the owner may see; they never carry
passwords or sandboxed file contents. On version mismatch or reconnect, the UI re-fetches `list`.

### Interface / screen

One native Win32 window, resizable, per-monitor DPI aware v2, using the system light/dark title bar
and high-contrast system colors. No image assets, no webview, no custom theme. States:

- **Loading:** "Loading applications…" disabled list; cancel closes.
- **Empty:** "No applications configured." with an "Add application" button (gated).
- **Error:** modal or inline error box with the service message; state is not changed; retry
  button. Failed auth shows remaining cooldown from `rate_limited`.
- **Profile list:** name, executable, mode badge, identity badge (isolated only), state badge
  (Stopped / Running / Locked / Terminated as unauthorized). A native menu bar (Alt-accessible)
  carries the commands: **Applications** (Add, Edit, Remove, Launch, Terminate, Switch, Lock) and
  **Sandbox** (Virtual filesystem, Change identity mode, Reset/Delete sandbox data, Sandbox
  administrator password). Management commands open the password dialog when no valid admin grant
  exists. Menus replace the earlier button-grid layout; menu items disable when unavailable.
- **Add/Edit:** executable picker, application identifier, process names, helper rules, launch
  mode radio (Isolated / Launcher-only), identity radio (Dedicated user / Shared identity) only for
  Isolated, network policy, permitted read-only directories, AppLock enabled + idle timeout in
  minutes. Inline validation disables Save until required fields exist.
- **Launcher-only selection:** shows the persistent warning that it is not isolated.
- **Shared identity selection:** shows "Shared identity — isolation is weaker than a dedicated
  sandbox user."
- **Virtual filesystem:** tree of the selected sandbox's storage root with its identity label;
  browse directories, open UTF-8 text files in an embedded editor, save edits, import, delete, and
  refresh; operations path-confined and password-gated.
- **Reset/Delete dialogs:** confirm destructive action, checkbox "Delete Windows user and profile"
  only for Dedicated; result/error.
- **Lock screen:** a full-screen launcher window on the default desktop, rendered by `husk`, with
  sandbox name, password field, Unlock, and Terminate sandbox (no password). Failed attempts stay on
  the lock screen; cooldown text appears after rate limiting.
- **Focus/keyboard:** native tab order, default button, Esc closes non-destructive dialogs; buttons
  have visible focus. No app-drawn controls.

Visible strings (English only; this repository has no locale layer):

| Key (source language) | Translation |
|---|---|
| `Isolated` | same (English only) |
| `Launcher-only` | same |
| `Not isolated` | same |
| `Dedicated user` | same |
| `Shared identity` | same |
| `Shared identity — isolation is weaker than a dedicated sandbox user.` | same |
| `This application runs without isolation. It can modify files, the registry, and the network like a normal application.` | same |
| `Unauthorized-launch detection is best-effort and happens after launch; it cannot prevent initial file, network, or child-process actions.` | same |
| `Locked` / `Unlocked` | same |
| `Lock` / `Unlock` / `Terminate sandbox` | same |
| `Sandbox administrator password` | same |
| `Set sandbox administrator password` | same |
| `Current password` / `New password` | same |
| `Unlock failed` / `Too many attempts. Try again in {seconds} seconds.` | same with interpolation |
| `AppLock` / `Idle timeout (minutes)` | same |
| `Allow` / `Block` / `Restrict` | same |
| `Virtual filesystem` / `Permitted directories` | same |
| `Reset sandbox data` / `Delete sandbox data` | same |
| `Delete Windows user and profile` | same |
| `Change identity mode` | same |
| `No applications configured.` / `Loading applications…` | same |

### Style

Native Win32 controls only; system colors and metrics, no hardcoded colors; high contrast and
per-monitor DPI. The UI process has no elevated token. Dialogs are `TASKDIALOG`/standard window
controls; the lock screen is an owned topmost window on the default desktop. No bespoke CSS or
cross-platform toolkit.

### Lean (ponytail)

- Use Windows AppContainer, NTFS ACLs, jobs, WFP, desktops, and `RegLoadAppKey` instead of writing a
  filesystem filter, a container runtime, or a VM.
- No config file format choice: JSON only. No theme engine, no webview, no plugin system.
- The registry shim is the only injected code because Windows does not transparently overlay
  arbitrary HKCU writes for an unpackaged AppContainer app; it is a compatibility layer, never the
  security boundary. It is loaded only for isolated profiles and fails closed when it cannot
  initialize.
- **Shortcut:** the registry shim hooks the common Win32 registry APIs for the direct isolated
  process. Child processes are not injected by `CreateProcessInternalW`; their HKCU writes fail
  closed under AppContainer instead of reaching host storage. Upgrade child injection or native
  registry hooks only if a registered application needs child registry compatibility.
- **Shortcut:** unauthorized-process monitoring polls Toolhelp process snapshots every 500 ms
  instead of a kernel callback driver; this is the accepted best-effort, post-launch control.
  Upgrade to WMI/ETW or a kernel callback only if detection latency becomes a requirement.
- No writable shared host directories, no multi-owner support, no multi-instance profiles.

### Repository invariants

- Rust binary crate, edition 2024; `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test`, then `bun test scripts/memory scripts/live` via `bash scripts/check_gate.sh`.
- No `.agents` auto-files, no `.gitignore` edits, no dependencies without a real call site.
- `docs/development.md` documents tests, versioning, and gate; `docs/operations.md` and
  `docs/design-notes.md` are updated by the final lane.
- Every non-trivial security branch (identity selection, path confinement, ACL plan, network
  plan, monitor decision, AppLock transition, rate limiting) gets one deterministic unit test
  beside the code. Real OS behavior is exercised by `tests/acceptance.rs` on an elevated test host.

## Architecture

### Process model and trust boundary

```text
husk (owner user, medium IL, default desktop)
  |  \\.\pipe\husk-ui (owner only; no AppContainer)
  v
huskd (LocalSystem, session 0, auto-start service)
  |  internal pipe with per-session nonce (SYSTEM + owner)
  +--> husk-session (one per interactive session, SYSTEM in that session)
  |      - creates sandbox desktop(s) on WinSta0, desktop and WinSta0 ACLs
  |      - owns registry broker, SwitchDesktop, hotkeys, idle sampling, lock-screen bridge
  +--> service launches suspended process on the fully qualified WinSta0 sandbox desktop
       (duplicated token, verified token/session/AppContainer SID, job, shim), then resumes
  +--> AppContainer sandbox process tree (selected identity token, Low IL, job)
  +--> Toolhelp process monitor and audit log
  +--> DPAPI secrets, dedicated local users, ACL grants, WFP filters
```

 **Why a session host:** a service in session 0 cannot obtain handles to another session's
 `WinSta0` or modify its desktop DACL; only a process running inside the session can create and
 switch launcher-owned desktops. `husk-session` is spawned by `huskd` with the service's SYSTEM
 token in the target session (using `SetTokenInformation(TokenSessionId)`), then is the only
 component that can switch desktops. It exists to enforce policy for the session, not as the
 application identity. The app token is always derived from the selected profile identity; the
 session-host token is never passed to the app. The suspended process is created by `huskd` with
 the validated token bound to the requesting session and the fully qualified `WinSta0\<desktop>`
 name; `huskd` verifies the created PID session, token session, user SID, and AppContainer SID
 before resuming, while `husk-session` owns the desktop ACLs, broker, and desktop switching.

**Why a registry shim:** AppContainer restricts access to a package-private registry location,
but unpackaged applications expect `HKCU\Software\...` semantics. `husk-registry.dll` intercepts
common `HKCU` registry calls and forwards them to a per-sandbox broker in `husk-session`, which
writes to a sandbox hive and falls back to the selected identity's hive for reads. If the shim is
not present or a raw syscall bypasses it, AppContainer denies host writes, so the boundary holds;
the application may see a failed registry write, which is reported as a launch/runtime warning
rather than a security bypass.

**Session host lifetime:** `huskd` starts one host per active interactive session, kills it on
session logoff, and restarts it on failure. Hosts are not shared between sessions. The service
restarts itself through the SCM recovery actions. A surviving sandbox process tree outlives the
UI; its instance record and job handle are owned by the service so reconnection can find it.

### Launch pipeline

1. UI sends `launch {profile_id, session_id}`. Service resolves the profile and verifies the
   client is the owner in that session.
2. Validate the profile: registered mode, required fields, executable exists and is absolute,
   identity selected for Isolated. Resolve the profile identity:
   - **Dedicated user:** stored SID/name; decrypt random account password with DPAPI LocalMachine;
     `LogonUser(LOGON32_LOGON_INTERACTIVE)`; verify token SID matches stored SID; load profile
     (`LoadUserProfile`); ensure local user is not in Administrators (fail closed).
   - **Existing user:** obtain the requesting user's token with `WTSQueryUserToken(session_id)`;
     verify `TokenUser` SID equals the client's owner SID and `TokenSessionId` equals the requested
     active session; never use the service's own token.
   - **Launcher-only:** only the existing user token path; no AppContainer, no identity user.
3. For Isolated, create/derive the per-profile AppContainer profile and package SID under the
   target user, duplicate the identity token, bind its `TokenSessionId` to the requested
   interactive session, set Low integrity, and pass the package SID plus the
   `internetClient`/`privateNetworkClientServer` capability SIDs through
   `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`. Verify `TokenIsAppContainer` and `TokenUser`
   SID. Never grant the sandbox user Administrators or SeDebug.
4. Apply policy before process creation: ensure sandbox storage and ACLs (R19), AppContainer
   folder root, read-only grants (R15), verify no read grant to restricted roots (R16), create
   persistent WFP filters for Block/Restrict (R25), ensure registry broker hive (R22-R23).
5. Build the environment: clone the identity's environment with `CreateEnvironmentBlock`, then
   override `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `TEMP`, `TMP` to per-sandbox paths (R13);
   set `HUSK_SANDBOX_ID` only as an internal marker; never pass the admin password or DPAPI secret.
6. Ask the target session host to create a desktop named
   `HuskSandbox-<profile-guid>-<instance-number>` on `WinSta0`, apply its restricted DACL and a
   minimal per-package WinSta0 ACE, and create a job object (`KILL_ON_JOB_CLOSE`, no breakaway; UI
   restrictions enabled).
7. Service calls `CreateProcessAsUser` suspended with the validated token and the fully qualified
   `WinSta0\HuskSandbox-<profile-guid>-<instance-number>` desktop; assigns the process to the job;
   injects `husk-registry.dll` for Isolated; starts and confirms the per-sandbox registry broker
   before resume; verifies the created PID session, token session, user SID, and AppContainer SID;
   then resumes. The session host owns desktop ACLs, broker lifecycle, and switching.
8. Service writes the launch record (R28) and audit event and returns the instance. If any step
   fails, the suspended process is terminated, the job closed, filters/ACLs granted for this
   attempt are rolled back, and the UI shows the specific error. No fallback to the user desktop,
   no `SYSTEM`/service token.
9. The session host switches the interactive session to the sandbox desktop. The UI remains on
   the default desktop, not visible to the app.

For launched processes, process-tree membership is authoritative (job membership + PID/start
time). No signed environment token is used: a process can read its own environment, so a signed
token in the environment would not distinguish a process started outside the launcher; job
membership and the launch record do.

**Launcher-only:** step 2 uses the existing user token, steps 3-5 apply no AppContainer, no
sandbox ACL/WFP/registry, steps 6-7 use the default desktop (`WinSta0\Default`), working directory,
and normal user environment, and step 8 records a job and launch record. It is visibly "Not
isolated" and is never a fallback for a failed isolated launch.

### Identity and session details

- Dedicated users are named `HuskSbx<8 hex>` (local account, `UF_SCRIPT`, password never expires,
  member of `Users`, not `Administrators`), created with `NetUserAdd`, SID looked up with
  `LookupAccountNameW`. The random 32-byte password is stored only DPAPI LocalMachine-encrypted in
  `secrets.bin` with service-only ACL. Profile directory is the OS user profile (`C:\Users\...`);
  profile loading uses `LoadUserProfileW` with roaming disabled.
- Existing-user mode leaves the Windows user and profile untouched; its sandbox data lives in the
  profile's AppContainer package folder and ProgramData metadata. The token's user SID is the
  existing user SID; the AppContainer package SID is the isolation identity. No new Windows account
  is created.
- Child processes inherit the primary token, AppContainer package SID, job, desktop, and
  environment; the job prevents breakaway. `CreateProcessAsUser` is used from the in-session host
  with the duplicated primary token; `CreateProcessWithTokenW` is an equivalent fallback only if
  the in-session host has the token and the same validation.
- Identity mode change is refused while a sandbox instance is running; otherwise only the profile's
  `identity_mode` is updated. Existing AppContainer/account data is left where it is; the next launch
  starts with the new identity and does not copy, convert, or delete old data. The UI states this.
- If the interactive session is unavailable, disconnected, or the token cannot be validated, the
  launch fails with `session_unavailable`/`identity_failed`; no fallback to the service token.

### Filesystem virtualization and storage

- **AppContainer virtualization is the filesystem view.** The sandbox token sees only:
  - read access to its executable directory (service adds an inherited read/execute ACE for the
    package SID if Windows' `ALL APPLICATION PACKAGES` read ACE is not already effective), required
    system locations under `%SystemRoot%`, `C:\Program Files`, `C:\Program Files (x86)` when
    granted by the OS, and read-only permitted resources;
  - read/write access to its per-sandbox AppContainer folder and metadata storage.
- Writes to the sandbox's redirected locations go to the package folder (R17). Writes to read-only
  locations are denied; they are never silently passed to the host (R16/R18). There is no general
  host write path, no writable permitted directory, and no `Program Files` write redirection. This
  is the deliberate boundary that makes a host-location write bypass fail closed.
- **Sandbox writable root:** `%ProgramData%\Husk\sandboxes\<profile-guid>` is metadata and the
  virtual registry hive; the AppContainer package folder
  (`GetAppContainerFolderPath(package_sid)`) contains `home`, `appdata/roaming`, `appdata/local`,
  `temp`. The service creates those directories with an explicit DACL (package SID + SYSTEM full,
  owner SYSTEM, inheritance removed) and a Low mandatory label so the Low-IL AppContainer can write
  while the host user and other AppContainers cannot open them. The env variables map to these
  folders (R13). The package folder's registry location is the normal OS location for allowed
  AppContainer writes.
- Restricted defaults: AppContainer + no read grants means `%USERPROFILE%\AppData`, Documents,
  Desktop, other user profiles, credential stores, browser profiles, and Windows configuration
  directories are not readable. The service verifies at launch that no explicit read grant covers
  a restricted root; if one does, the launch fails closed with `policy_failed`.
- **Permitted directories** are absolute existing directories outside restricted roots; the service
  adds a read/execute ACE for the package SID with inheritance, records the path and ACE marker in
  the profile, and revokes only grants it added when removed/reset. Grants never include write,
  delete, or take-ownership rights.
- **Virtual filesystem UI** operates through `huskd` only on the sandbox's storage root: list,
  read/write UTF-8 text files up to 128 KiB through the embedded editor, import a host file into
  sandbox storage, delete. Paths are canonicalized and confined; `..`, reparse points, UNC paths,
  and paths outside the root are rejected (`vfs_denied`). Imports copy bytes; no host handle is
  exposed to the sandbox.
- **Reset** terminates the sandbox tree, stops the registry broker, deletes the package folder,
  registry hive, ACL grants, and OS AppContainer profile (`DeleteAppContainerProfile`), then
  recreates the AppContainer profile on next launch. Dedicated user account and Windows profile
  both stay on reset. **Delete** removes the Windows user and profile only when the manager
  requests `delete_user`: unload profile, `DeleteProfileW`, `NetUserDel`, delete AppContainer
  profile. Any failure leaves the profile record with `cleanup_required` and an error; no success is
  reported until cleanup completes. R20/R24.
- If a profile is running, reset/delete first terminates it (password already required for the
  management action), then cleans up. Launch is refused while reset/delete is in progress.

### Registry isolation

- **Dedicated user:** the service loads that user's profile hive; the registry broker reads and
  writes `HKU\<dedicated-sid>` for the sandbox. Writes therefore stay in the dedicated user's hive
  (R23). `HKCU` host hive is untouched. On reset/delete, the profile/hive is deleted/unloaded with
  the filesystem cleanup.
- **Existing user:** the broker loads a per-sandbox hive file at
  `%ProgramData%\Husk\sandboxes\<profile-guid>\registry\husk.hiv` via `RegLoadAppKeyW`; writes are
  applied there. Reads resolve first in the sandbox hive, then in `HKU\<owner-sid>` (read-only).
  This gives the overlay required by R23 without writing the host hive. The broker exposes only
  this sandbox's namespace.
- `husk-registry.dll` is injected into the direct isolated process before resume; it intercepts the
  common Win32 `RegOpenKeyEx`, `RegCreateKeyEx`, `RegQueryValueEx`, `RegSetValueEx`,
  `RegDeleteKeyEx`, `RegDeleteValue`, `RegEnumKeyEx`, `RegEnumValue`, and `RegCloseKey` calls for
  `HKEY_CURRENT_USER` and forwards them over a package-SID-ACL'd pipe to the broker. Handles are
  shim-allocated tokens, not real host handles; unhooked APIs receive synthetic handles and fail
  closed. Child processes are not injected; their HKCU writes fail closed under AppContainer. The
  shim never runs for Launcher-only.
- **Boundary:** AppContainer denies direct writes to host `HKCU` because the package SID has no
  write ACE; the shim is compatibility, not security. An app that bypasses it gets access denied
  from Windows, not a host write. The broker process is SYSTEM but is not the app identity and
  exposes no host-write operation.
- Read access to host registry is limited by AppContainer; only tokens explicitly in the broker's
  read path are returned. No host `HKCU` write ACL is added. A unit test verifies namespace/path
  validation; an elevated acceptance test writes a sentinel under host `HKCU`, launches an
  isolated app that writes the same path, and proves the host sentinel is unchanged and the
  sandbox value is visible only inside the sandbox.
- **Shortcut:** the shim covers common Win32 APIs for the direct process only; an unhooked registry
  call or an uninjected child is denied on writes by AppContainer. Upgrade to child injection or
  native `ntdll` hooks only if a registered app needs another API. R22-R24.

### Network and other policies

- Every isolated AppContainer profile is created with network capabilities `internetClient` and
  `privateNetworkClientServer` so that WFP can make the final decision; `internetClientServer` is
  never granted unless an explicit policy option later adds inbound, which this spec does not.
  The `allow` policy relies on these outbound capabilities and exposes no inbound listener.
- **Block:** persistent WFP filters at `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` and
  `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6` matching `FWPM_CONDITION_ALE_PACKAGE_ID` = the sandbox
  package SID, action BLOCK, weight 0xFFFF. Loopback is blocked too. Capabilities alone do not
  override the filters.
- **Restrict:** Block filters at weight 0, plus higher-weight PERMIT filters for loopback and each
  configured endpoint `{protocol, remote_address/CIDR, port}` for the package SID; inbound is
  blocked. Endpoint validation rejects malformed addresses/ports; at most 64 endpoints per profile.
- **Allow:** no Block filters; Windows' AppContainer outbound rules apply (internet/private client,
  no inbound server).
- Filters are owned by the `HuskSandbox` WFP provider/sublayer and are persistent so a service crash
  cannot silently grant network access. On startup and after each crash the service reconciles:
  remove filters for profiles not running, ensure filters for active isolated instances. Filter
  creation/removal is checked; if a filter cannot be installed, launch fails with `policy_failed`
  and no process is started.
- Child processes share the AppContainer package SID and inherit the filters (R14/R25/R26).
  Launcher-only profiles receive no AppContainer, no WFP filters, and no device/IPC restrictions
  (R4/R25).
- **IPC/device:** AppContainer default isolation denies access to arbitrary named objects, devices,
  and other processes; no device capability is granted. Keyboard/mouse remain available only while
  the sandbox desktop is active and unlocked. The registry broker pipe is the sole launcher pipe
  reachable by the package SID and exposes only the sandbox namespace.
- If policy application fails at any point, launch fails closed and no process is created.

### Process containment, launch policy, and monitoring

- Each launcher start gets a job object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and
  `JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK` unset. The initial process is created suspended, assigned
  to the job, then resumed; children cannot break away. The service keeps the job handle and
  records the PID/start time. User termination closes all top-level windows on the sandbox desktop
  (graceful, 3-second wait), then calls `TerminateJobObject`; status updates on job completion
  (R27/R29).
- **Launch records** contain `instance_id`, `profile_id`, owner SID, session ID, PID, start time,
  launch mode, identity mode, identity SID/name, AppContainer package SID, desktop name, AppLock
  timeout, and state. Records live in `instances.json` while the tree runs and are appended to
  history when it ends (R28). A new launch of a running profile returns the existing instance and requests a switch instead of creating a second process tree; if that instance is locked, it returns `lock_required` and the UI asks for the unlock password.
- **Monitor:** `huskd` polls Toolhelp process snapshots every 500 ms (shortcut: replace with WMI
  `Win32_ProcessStartTrace`/`StopTrace` if detection latency becomes a requirement) and checks
  launcher job completion for status. On each new process in the owner's or active dedicated
  identity SIDs' interactive sessions it evaluates, in order:
  1. service, session host, UI, and registry broker: exact installed image path + signed binary;
  2. active launch record: PID is in the job or its parent chain/PID+start time belongs to the
     active instance, or the process matches the active profile's helper rule (profile-specific
     name/path and an active instance). Authorized; no termination;
  3. built-in system components: exact image paths from the versioned `system_components` list
     (signed Microsoft shell, taskbar, Start menu, input, and desktop components); never a
     wildcard/category such as "system program"; `cmd.exe`, `powershell.exe`, `pwsh.exe`,
     `wscript.exe`, `cscript.exe`, `mshta.exe`, `regedit.exe`, `mmc.exe`, and similar tools are
     excluded as system components;
  4. registered or removed application profile: if the image matches a configured or removed
     profile's executable/process names, it is unauthorized outside an active launch; append audit
     event, show an `unauthorized_termination` event in the UI, attempt graceful close of the
     process's top-level windows for 3 seconds, then terminate the process tree (parent/child
     snapshot for a non-job process) and force if needed;
  5. otherwise ignored: unrelated user and Windows processes are not terminated. In particular,
     an unregistered interpreter or administrative tool is allowed to run as a normal user process;
     it is blocked as a system component and terminated only when it belongs to a registered or
     removed profile outside an active launch.
  - If a process's token/session/path cannot be read, log an `unverified` audit entry and do not
    kill it; this prevents killing protected OS processes while remaining best-effort.
  - A registered application started outside the launcher has no active record, so it is
    unauthorized even though its executable is registered. Removing a profile writes a tombstone
    with its registered process names/paths so a later launch is still recognized and terminated
    (R32). Helpers allowed by one profile never authorize helpers of another (R31).
  - Browser profiles must declare each executable/process family and helper rules explicitly; no
    implicit wildcard for `chrome.exe`-like families (R32).
- The monitor is explicitly post-launch; initial file, network, or child-process actions can occur
  before termination. The UI displays the disclaimer and docs repeat it (R35). R30-R35, R51.

### AppLock and desktops

- **Desktop placement.** Windows only displays and sends input to desktops on the interactive
  window station, `WinSta0`; a separate non-interactive window station cannot be switched to and
  cannot show the application (documented by `SwitchDesktop`: fails for an invisible window
  station; `Desktops`: only `WinSta0` desktops can be active). Therefore each isolated instance
  gets a dedicated desktop `HuskSandbox-<profile-guid>-<n>` on `WinSta0`, owned and created by
  `husk-session`. This satisfies R43's Windows desktop security boundary; the rejected alternative
  (dedicated window station) is not visible or switchable. The default desktop is the launcher's
  trusted desktop; the sandbox desktop is never the default desktop.
- Desktop and window-station DACLs: `husk-session` creates the desktop with an explicit DACL
  granting SYSTEM and the sandbox AppContainer package SID the desktop rights needed to create
  windows and receive input; no grant to the owner's normal token, other AppContainer SIDs, or
  other sandboxes. For the AppContainer to be able to attach, the session host adds a minimal
  per-package ACE to `WinSta0` (read/attribute access, not `WINSTA_SWITCHDESKTOP`, not
  `WINSTA_READSCREEN`), removes it when the instance ends, and verifies the DACL before launch.
  The app cannot open the default desktop or call `SwitchDesktop`. AppContainer's own window
  isolation and Low IL add defense in depth.
- **States:** each instance has `Unlocked` or `Locked`; an isolated profile with AppLock disabled
  still runs on its sandbox desktop (desktop isolation remains) but has no idle auto-lock and no
  manual lock control. Launcher-only has no AppLock state.
- **Switch/unlock/lock:**
  - `husk-session` opens the sandbox desktop and calls `SwitchDesktop`; the UI lock screen and
    default desktop are inactive while an app is active.
  - Lock (manual `Ctrl+Alt+L` or idle timeout) records `Locked`, switches to the default desktop,
    asks the UI to show the lock screen, and stops the idle timer. No password is required to
    lock and the process tree keeps running.
  - Unlock sends the entered password to `huskd`; on success it instructs the host to switch back
    to the sandbox desktop, hide the lock screen, set `Unlocked`, and reset the idle timer.
    Failed attempts rate-limit and audit; the lock screen remains.
  - `Ctrl+Alt+Home` on the sandbox desktop requests a lock (when AppLock enabled) and returns to
    the launcher default desktop. The hotkeys are registered by the session host on the sandbox
    desktop before the app launches; an app cannot pre-empt them and does not receive the key
    combination.
  - Multiple profiles can run: each has its own desktop, job, timer, and state. Switching to an
    unlocked running profile is password-free; switching to a locked one goes through unlock.
    Locking one does not lock another (R47).
- **Input blocking:** input goes only to the active desktop. While Locked, the sandbox desktop is
  not active, so no mouse/keyboard event reaches the app or its children; overlays/message hooks
  are not used as the boundary. `BlockInput` is not used. AppContainer window isolation and DACLs
  prevent the sandbox from reaching the lock screen; the lock-screen window is created by the
  owner's `husk` process on the default desktop. R42/R43.
- **Lock screen:** `src/ui/lock_screen.rs` renders a full-screen default-desktop window (sandbox
  name, password field, Unlock, Terminate sandbox, error/cooldown). It is not created or owned by
  the sandbox. Keyboard/mouse input to this window cannot reach the sandbox desktop. The Unlock
  button sends `unlock` over the owner pipe; the service verifies Argon2id and rate limit. The
  Terminate button sends password-free `terminate` (R44/R48).
- **Idle timer:** `husk-session` samples `GetLastInputInfo` once per second only while that
  sandbox desktop is active and the instance is Unlocked and AppLock enabled. On desktop
  activation/unlock it resets the baseline to the current tick; it locks when
  `now - last_input >= timeout`. While another desktop is active, while Locked, or while the
  session is locked/disconnected, it does not run. Input on the lock screen, password dialog,
  tray, or default desktop happens on a different desktop and never resets a sandbox baseline
  (R46/R47). Lock event audit fields: profile ID, requesting user SID, session ID, PID, idle
  duration, timestamp (R45).
- **Session lock/disconnect and crash:** `huskd` receives WTS session notifications. On session
  lock, disconnect, or logoff it immediately marks every running isolated instance `Locked`,
  switches/asks the host to switch to the default/secure desktop, stops timers, and keeps the
  sandbox locked until a valid unlock after the session returns (R48). On service/session-host/UI
  crash or restart: instance records are read from `instances.json`; every running instance is
  forced to `Locked` before any UI is shown, session host switches to the default desktop, and the
  app remains isolated with its job/token/desktop until a valid unlock or termination (R49). If
  the process tree already died, the record is marked stopped, not locked. Lock screen unlock is
  always required after recovery even if AppLock was disabled.
- **Locked guarantees:** locking only changes desktop activation/visibility and state; it does not
  remove the AppContainer token, job, ACLs, registry broker, network filters, or desktop DACL;
  children remain in the job and can receive no input; terminate is allowed without password
  (R48). R40-R49.

### Passwords, rate limiting, audit

- First run of the UI when `auth.json` is absent shows `Set sandbox administrator password`
  (minimum 12 Unicode scalar values, maximum 256 bytes, no composition rules; confirmation
  required). Setup is refused after the file exists. Changing requires current + new; the old
  verifier is replaced atomically only after successful verification. The password is independent
  of Windows accounts and UAC (R37/R39).
- Verification uses `argon2` Argon2id with a fresh 16-byte salt; comparison is the crate's
  constant-time verify. No password is written to config, logs, IPC error text, or crash state.
  The UI clears the password buffer after send.
- The rate limiter is in `src/auth.rs`, shared by management authentication and unlock, with the
  counters described under Authorization. Lockout is returned as `rate_limited` with remaining
  seconds. Failures and rate-limit events are audited without the attempted password (R38/R44).
- Audit log (`logs/audit.jsonl`) fields: `timestamp` (UTC RFC 3339), `actor` (Windows SID/name or
  `system`), `event` (`launch`, `terminate`, `unauthorized_termination`, `auth_failure`,
  `auth_success`, `profile_change`, `identity_change`, `cleanup`, `lock`, `unlock`,
  `session_lock`, `recovery`, `policy_failure`), `profile_id`, `session_id`, `pid`, `result`,
  `detail` (no secrets/paths outside the installed paths), and `idle_ms` where applicable. Writes
  are append-only with `FILE_APPEND_DATA`, synchronized, and failure to write is reported as
  `audit_unavailable` and fails management actions that require audit? Security events must be
  logged; if the audit file cannot be written, service logs to Windows Event Log and reports
  `audit_unavailable` in the UI (R52). No passwords or file contents ever.

## Decisions

| Decision | Chosen | Rejected | Because |
|---|---|---|---|
| Filesystem virtualization | Windows AppContainer file virtualization + per-sandbox storage + read-only ACL grants | USVFS; custom file hook; kernel filter | USVFS is GPL-3.0 and hook-based, not an OS boundary; a custom hook has the same bypass problem; AppContainer is enforced by Windows and needs no driver signing |
| Sandbox identity | AppContainer token derived from selected identity token; dedicated local user or existing user | separate Windows VM; SYSTEM token; always dedicated user | no VM/second install; existing mode must keep the user SID; SYSTEM is forbidden |
| Isolated desktop | per-sandbox desktop on interactive `WinSta0`, ACL-isolated; launcher-owned default desktop | per-sandbox dedicated window station | Windows only displays/switches desktops on the interactive station; an invisible station cannot show the app |
| Registry virtualization | per-sandbox broker + hive; shim in `husk-registry.dll` for HKCU compatibility | AppContainer-only registry; direct host HKCU writes | unpackaged apps expect HKCU APIs; AppContainer alone does not give a transparent write overlay for them; host writes must be impossible |
| Privileged broker | `huskd` LocalSystem service + per-session SYSTEM host + unprivileged UI | elevate the UI; let UI call CreateProcessAsUser; run app as SYSTEM | cross-session desktop handling and token creation need privilege; app identity must stay selected identity; UI attack surface stays unprivileged |
| Launch policy | broad post-launch monitor with explicit system component allowlist and active launch records | registered-app-only monitor; parent-PID check only | user requires outside-launcher applications terminated; parent PID is spoofable and registered names alone authorize too much |
| Process recognition | job membership + PID/start time/launch record | signed environment launch token | a process can read its own environment; the token cannot prove origin; job membership is stronger and available |
| Launch identity for Launcher-only | requesting user's normal token, default desktop | dedicated sandbox user; AppContainer; SYSTEM | launcher-only must behave like a normal launch and is not a sandbox |
| UI | native Win32 controls, English only | webview/egui/Electron | no dependency/runtime; native controls honor high contrast and DPI; repo has no locale layer |
| State store | JSON under ProgramData with atomic replace | SQLite/TOML/multiple files | small config/state, no migration framework yet; one format; sqlite adds a dependency without need |
| AppLock default | enabled for isolated profiles, 300 s; manual/auto | disabled by default | the product exists to confine apps; timeout is visible/editable per profile; launcher-only ignored |
| Multiple instances | one instance per profile | multiple concurrent windows of same profile | one sandbox storage/identity per profile; simpler lock/record semantics; launch focuses existing instance |
| Password recovery | elevated administrator deletes `auth.json`/service config and re-runs setup | backdoor/recovery code | no backdoor; host admin already controls the machine |
| Detection mechanism | 500 ms Toolhelp snapshot polling + job completion | kernel callback driver; ETW; WMI | no driver signing; polling meets the best-effort post-launch requirement pending WMI upgrade |
| Launch token | not implemented; job/PID/start-time records | signed env token/private handshake | self-readable token is not a boundary; job containment plus token/path checks is sufficient for best-effort |
| Sandbox key storage | DPAPI LocalMachine for dedicated-user random passwords; Argon2id for admin password | plaintext config; admin password in Windows credential store | DPAPI protects the machine secret from other users; Argon2id keeps admin password verifier one-way and independent of UAC |

## Requirement traceability

| Requirement | Design home |
|---|---|
| R1, R2, R6, R9 | Data; Launch pipeline step 2; UI Add/Edit |
| R3, R4, R5 | Launch pipeline "Launcher-only"; UI labels |
| R7, R8, R10, R11, R12, R13, R14 | Identity and session details; Launch pipeline steps 2-7; Data |
| R15, R16, R17, R18, R19, R20, R21 | Filesystem virtualization and storage; Data cleanup; UI virtual filesystem |
| R22, R23, R24 | Registry isolation; cleanup |
| R25, R26 | Network and other policies |
| R27, R28, R29 | Launch pipeline; Process containment |
| R30, R31, R32, R33, R34, R35 | Process containment/monitoring; UI disclaimer; Scope (shell kept) |
| R36, R37, R38, R39 | Authorization and access; Passwords, rate limiting, audit; UI |
| R40, R41, R42, R43, R44, R45, R46, R47, R48, R49 | AppLock and desktops |
| R50 | Scope and shape; Decisions |
| R51 | Launch pipeline failure paths; Network policy failure; Filesystem grant verification |
| R52 | Passwords, rate limiting, audit; Data; Events |

## Risks and rollback

- **AppContainer compatibility:** unpackaged Chromium/Edge and other desktop apps may reject
  AppContainer tokens, require an unsupported capability, or fail to launch because a helper
  cannot start. This is accepted and visible: launch reports `identity_failed`/`policy_failed` and
  does not fall back to Launcher-only. Add per-profile read grants for app directories and helper
  rules, or move that application to Launcher-only by explicit manager action; never silently.
- **First failure mode:** a filesystem ACL or WFP filter is missing. Mitigation: launch fails if
  policy verification fails; acceptance tests check host sentinels, sibling isolation, and denied
  restricted paths. If a regression is found, stop the service; the SCM recovery stops sandboxes
  and the monitor; the manager can terminate through UI or `TerminateJobObject`, and disabling
  Isolated launches (move profiles to Launcher-only) is an explicit, password-gated fallback.
- **AppContainer desktop access:** Windows requires package access to `WinSta0` and the desktop.
  The session host adds a minimal tracked ACE; a wrong ACE could either block the app or weaken
  desktop access. Acceptance tests open the default desktop and call `SwitchDesktop` from inside
  a sandbox and expect access denied; the ACE is removed on exit/crash recovery and verified.
- **Process monitor race:** short-lived processes may start before termination; detection is
  best-effort by requirement. UI/docs state this; no claim of prevention. A process whose identity
  cannot be read is not killed to avoid killing protected OS components; security audit records
  `unverified`.
- **Registry shim limits:** unhooked APIs or uninjected children lose registry writes, not
  isolation; a browser helper that writes registry without the shim may be denied. Acceptance
  tests cover common writes and a raw bypass; document as a shortcut.
- **Privileged session host:** SYSTEM in an interactive session is a high-value target. It is
  minimal, unreachable from AppContainer (pipe DACL/nonce), validates all commands, and never
  passes its token to the app. A compromise would still require escaping the AppContainer/desktop
  boundary; treat as a critical audit item.
- **Process-policy false positives:** terminating unrelated processes would make the desktop
  unusable; the monitor therefore terminates only processes matching a registered or removed
  application profile outside an active launch. The system allowlist only exempts exact signed
  shell components from profile matching; it never kills unregistered tools. Unreadable tokens
  remain fail-safe no-kill. Rollback by installing the previous release and restarting the
  service; config schema version 1 is preserved (no migration). Unknown future schema versions are
  refused, never guessed.
- **Rollback without migration:** all state is JSON files and OS-created sandbox storage; no
  database schema. Stopping/uninstalling the service, restoring the prior binary/config backup
  (operations doc), and deleting `%ProgramData%\Husk` only on explicit purge returns the machine
  to the prior state. Deleting sandboxes/users is destructive and requires explicit confirmation.
