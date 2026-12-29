# Windows sandbox launcher — tasks

> Base: commit `d8ae911` plus the working-tree crate bootstrap (`Cargo.toml`, `Cargo.lock`,
> `src/main.rs`); commit the bootstrap together with this spec before dispatching lanes so every
> worktree sees the crate. Every lane runs `bash scripts/check_gate.sh` before claiming its line
> green; per-task `Verify:` commands are the smallest check for that task.
>
> Single-code-lane note: the crate starts with one source file. Lane A owns `Cargo.toml`,
> `Cargo.lock`, and `src/main.rs` and therefore owns every new file under `src/` and
> `crates/husk-registry/`; its tasks are deliberately serial. Lane B is documentation only and
> runs after Lane A merges. No two lanes name the same file.

## Lane A — service, sandbox, desktops, and UI
> Files: `Cargo.toml`, `Cargo.lock`, `src/main.rs`

### T1.1 — Foundation: models, JSON store, password hash, audit, IPC framing
- Requirement: R1, R2, R6, R9, R37, R39, R52
- Files: `Cargo.toml`, `Cargo.lock`, `src/main.rs`
- Depends on: none
- Verify: `cargo test --lib` → all tests pass and include model validation, JSON round-trip, Argon2id verify, atomic store, and audit redaction cases
- Notes: create `src/lib.rs`, `src/model.rs`, `src/config.rs`, `src/auth.rs`, `src/audit.rs`, `src/ipc.rs` and their `#[cfg(test)]` tests. Keep `src/main.rs` to entry wiring. Add only `windows-sys`, `serde`, `serde_json`, `argon2` with the features actually used. Store under `%ProgramData%\Husk`; define `Profile` with required executable path, app id, process names, explicit `LaunchMode`, and required `IdentityMode` for Isolated; define `LaunchRecord` fields from R28. Argon2id m=64 MiB, t=3, p=1, 16-byte salt, PHC string; password min 12 chars / max 256 bytes. Audit fields and rotation per design; never log passwords or file contents. IPC frame is 4-byte LE length + JSON, 1 MiB cap, error envelope. Add `src/bin/` placeholders only when the next task needs them; no dead modules.

### T1.2 — Privileged service, session host, owner-only IPC, management grants
- Requirement: R36, R37, R38, R39, R51, R52
- Files: `Cargo.toml`, `Cargo.lock`, `src/main.rs`
- Depends on: T1.1
- Verify: `cargo test --lib` → all tests pass and include owner SID check, app-container client rejection, admin grant expiry/revocation, and rate-limit cooldown cases
- Notes: create `src/service.rs`, `src/session.rs`, `src/bin/huskd.rs`, `src/bin/husk-session.rs`. Register the SCM service (auto-start, recovery) and install/uninstall commands with owner SID from `--owner <sid>` (required; fail if absent). Named pipe `\\.\pipe\husk-ui` DACL grants owner + SYSTEM/Administrators and denies `ALL APPLICATION PACKAGES`/`ALL RESTRICTED APPLICATION PACKAGES`; service re-checks client SID, image path, session, and `TokenIsAppContainer == 0`. Implement `hello`, `authenticate`, `setup_password`, `change_password`, grant expiry 5 min, 5 failures/5 min → 30 s doubling to 300 s cap, audit auth events. Session host gets SYSTEM in a target session via token session-id change and authenticates with a service-issued nonce on an internal pipe. No app launch yet.

### T1.3 — Launcher window, profile management, labels, and management dialogs
- Requirement: R1, R2, R4, R6, R8, R10, R20, R21, R25, R35, R36, R38, R39, R40
- Files: `Cargo.toml`, `Cargo.lock`, `src/main.rs`
- Depends on: T1.2
- Verify: `cargo test --lib` → all tests pass and include mode/identity label selection, form validation, and warning strings
- Notes: create `src/ui/mod.rs`, `src/ui/main_window.rs`. Native Win32 controls, resize, per-monitor DPI, high contrast; no webview. Implement `hello`/`list`, add/edit/remove forms (password dialog before every gated action unless a live grant exists), virtual filesystem view (calls later IPC methods), reset/delete dialogs, identity change dialog, AppLock + timeout + network policy inputs, permitted-directory input. List all design strings verbatim, especially "Not isolated", "Shared identity — isolation is weaker than a dedicated sandbox user.", the best-effort disclaimer, and rate-limit/error states. Buttons for launch/terminate/switch/lock are present but disabled until the service methods exist; do not fake actions. Empty/loading/error states per design. No launch/terminate logic here.

### T1.4 — Launcher-only mode end to end
- Requirement: R3, R4, R5, R27, R28, R29, R34, R51
- Files: `Cargo.toml`, `Cargo.lock`, `src/main.rs`
- Depends on: T1.3
- Verify: `cargo test --lib` → all tests pass and include launcher-only launch plan, default desktop/cwd, job creation, launch record, and terminate-tree decision cases
- Notes: create `src/launcher.rs`. For Launcher-only use the requesting user's token (`WTSQueryUserToken` validated against owner/session), normal environment/cwd, `WinSta0\Default`, no AppContainer/ACL/WFP/registry changes. Create suspended process, assign to job (`KILL_ON_JOB_CLOSE`, no breakaway), resume, record R28 fields, expose launch/terminate/status through IPC. Terminate gracefully then `TerminateJobObject`. Never switch to SYSTEM or change identity. Leave Explorer/taskbar intact. Add UI wiring for launch/terminate/status and show "Not isolated". Verify with unit tests; real token/process launch belongs to the ignored acceptance suite.

### T1.5 — Identity engine and isolated launch binding
- Requirement: R6, R7, R8, R9, R10, R11, R12, R13, R14, R19, R51
- Files: `Cargo.toml`, `Cargo.lock`, `src/main.rs`
- Depends on: T1.4
- Verify: `cargo test --lib` → all tests pass and include dedicated-user naming/SID validation, existing-user token SID/session checks, identity-change refusal without migration, environment override, and fail-closed mismatch cases
- Notes: create `src/identity.rs` and extend `src/launcher.rs`/`src/session.rs`. Dedicated: `NetUserAdd` non-admin `Users` member, random 32-byte password encrypted with DPAPI LocalMachine in `secrets.bin` (service ACL only), `LogonUser`, `LoadUserProfile`, SID check; refuse if Administrators membership. Existing: obtain the requesting user's active session token via `WTSQueryUserToken`, require token user SID = owner and token session = requested session; never use the service token. Implement `change_identity` (grant required, refuse running profile, preserve data). Build environment with `CreateEnvironmentBlock` then override `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `TEMP`, `TMP` to the per-sandbox paths from T1.6 (for T1.5 use the deterministic path plan). Add isolated launch orchestration that fails closed if token/session/mode cannot be validated; AppContainer creation lands in T1.6. Ensure any error rolls back created users/jobs/tokens. Add ignored acceptance test stubs in `tests/acceptance.rs` for real token/session assertions.

### T1.6 — Filesystem sandbox, AppContainer storage, virtual filesystem, reset/delete
- Requirement: R13, R15, R16, R17, R18, R19, R20, R21, R51
- Files: `Cargo.toml`, `Cargo.lock`, `src/main.rs`
- Depends on: T1.5
- Verify: `cargo test --lib` → all tests pass and include path confinement (`..`, UNC, reparse, outside root), restricted-root grant rejection, ACL grant plan, env path mapping, reset/delete rollback, and AppContainer profile naming
- Notes: create `src/sandbox.rs`; extend `src/launcher.rs`, `src/service.rs`. Create/derive per-profile AppContainer profile under the selected identity, create package-SID token, set Low IL, verify `TokenIsAppContainer` and user SID. Create sandbox subdirs under the AppContainer folder (`home`, `appdata/roaming`, `appdata/local`, `temp`) with explicit DACL package SID + SYSTEM, owner SYSTEM, Low mandatory label. Validate no read grant to restricted roots (`%USERPROFILE%\AppData`, Documents, Desktop, other users, Windows config); add read/execute inherited ACE for approved app directory if needed; permitted directories are read-only only and recorded for revocation. Implement `vfs_list`/`vfs_import`/`vfs_delete`, `reset_sandbox`, `delete_sandbox`; reset/delete terminate first, remove AppContainer storage/ACL grants, unload/delete dedicated profile consistently with T1.5; Dedicated delete optionally deletes user/profile and reports failures with `cleanup_required`; never report success on partial cleanup. No USVFS, no file hooks, no writable shared host dirs. This is the filesystem boundary; do not gate it on the registry shim.

### T1.7 — Registry isolation for dedicated and shared identity
- Requirement: R20, R22, R23, R24, R51
- Files: `Cargo.toml`, `Cargo.lock`, `src/main.rs`
- Depends on: T1.6
- Verify: `cargo test --lib` → all tests pass and include hive-path selection per identity mode, broker namespace/path validation, handle-token mapping, and cleanup of hive files
- Notes: create `crates/husk-registry/Cargo.toml`, `crates/husk-registry/src/lib.rs` (cdylib, `detour`, `windows-sys`, `serde_json` if needed); extend `src/session.rs`/`src/sandbox.rs`. Dedicated broker uses `HKU\<dedicated-sid>`; Existing broker loads per-sandbox hive at `sandbox/registry/husk.hiv` via `RegLoadAppKeyW`, reads host `HKU\<owner-sid>` only as fallback, writes only the sandbox hive. Broker pipe ACL grants package SID + SYSTEM and exposes no host write. Shim targets `HKCU` common APIs from the design, maps handles to shim tokens, returns fail-closed results for unknown handles; injected by session host into suspended process before resume and into children via hooked `CreateProcessInternalW`. AppContainer denies host writes if the shim is bypassed; do not add host `HKCU` write ACEs. Reset/delete unloads/deletes hive with data. Add an ignored acceptance test for host HKCU sentinel + sandbox write.

### T1.8 — Network and device/IPC/child policies
- Requirement: R25, R26, R48, R51
- Files: `Cargo.toml`, `Cargo.lock`, `src/main.rs`
- Depends on: T1.7
- Verify: `cargo test --lib` → all tests pass and include policy-to-filter plans for Allow/Block/Restrict, loopback/endpoint matching, launcher-only no-op, and failure rollback
- Notes: create `src/network.rs`; extend `src/sandbox.rs`/`src/launcher.rs`/`src/service.rs`. Create AppContainer profile with `internetClient` and `privateNetworkClientServer` capabilities (never `internetClientServer`). Implement persistent WFP provider/sublayer `HuskSandbox`; Block = package-SID BLOCK filters at ALE_AUTH_CONNECT and ALE_AUTH_RECV_ACCEPT v4/v6 weight 0xFFFF; Restrict = weight-0 BLOCK plus weight-100 PERMIT for loopback and configured endpoints; Allow = no filters. Reconcile on service start; roll back on failure; fail launch if filters cannot be installed. Launcher-only creates none. Use AppContainer default device/IPC isolation; grant no device capabilities. Child processes inherit package SID and job. `set_network` requires grant and applies on next launch or live for running filter; document. Ensure policies survive desktop lock (T1.10 only switches desktops). Add ignored acceptance test stubs for WFP.

### T1.9 — Process monitor, launch policy, unauthorized termination
- Requirement: R30, R31, R32, R33, R34, R35, R51, R52
- Files: `Cargo.toml`, `Cargo.lock`, `src/main.rs`
- Depends on: T1.8
- Verify: `cargo test --lib` → all tests pass and include decision cases for active job, active helper, unauthorized registered app, another profile's helper, system component allowlist, interpreter blocked outside launch, failed query (unverified, no kill), and graceful→forced termination
- Notes: create `src/monitor.rs`; extend `src/service.rs`/`src/config.rs`/`src/ipc.rs`. Subscribe to WMI `Win32_ProcessStartTrace`/`StopTrace` for the owner's sessions; evaluate per design order: trusted husk binaries, active job/PID-start-time/helper rule, exact signed system component allowlist, otherwise unauthorized. System allowlist is versioned exact paths, excludes cmd/powershell/pwsh/wscript/cscript/mshta/regedit/mmc and similar. Registered app outside a launch record is unauthorized; removed profiles leave process-name tombstones; helpers are profile-specific. Graceful close top-level windows 3 s then terminate tree; audit and push `unauthorized_termination`. Unreadable process metadata logs `unverified` and does not kill. Show disclaimer + unauthorized state in UI; keep shell components alive and never replace Explorer. `TerminateJobObject` on instance terminate. Update launch history and status. No kernel driver. Ignored acceptance cases for real process start/termination.

### T1.10 — Desktops, AppLock state machine, lock screen, idle, recovery
- Requirement: R40, R41, R42, R43, R44, R45, R46, R47, R48, R49, R51, R52
- Files: `Cargo.toml`, `Cargo.lock`, `src/main.rs`
- Depends on: T1.9
- Verify: `cargo test --lib` → all tests pass and include state transitions, idle baseline/reset/pause/per-instance, lock succeeds without password, unlock needs password, unlock rate limit, lock-screen rendering selection, session-lock/recovery lock-all, locked terminate, and logging fields
- Notes: create `src/applock.rs`, `src/ui/lock_screen.rs`; extend `src/session.rs`/`src/service.rs`/`src/ui/main_window.rs`. Session host creates `WinSta0\HuskSandbox-<profile-guid>-<n>` with explicit DACL (SYSTEM + package SID), minimal tracked WinSta0 ACE, no default desktop access for package. Launch isolated processes there, switch to sandbox desktop; `Ctrl+Alt+L` lock, `Ctrl+Alt+Home` lock/return; terminate locked allowed. Lock switches to default desktop, shows UI lock screen; unlock validates password via service one-shot, switches back, resets idle. Sample `GetLastInputInfo` 1 s only while that desktop is active, Unlocked, AppLock enabled; timeout default 300 s; pause inactive/locked; reset on unlock. `AppLock` disabled disables manual/auto lock controls but desktop isolation remains. WTS session lock/disconnect marks all locked; UI/session-host/service crash recovery reads `instances.json`, marks running instances locked, switches to default before showing UI; UI is restarted by service when missing. Log lock fields (profile, user SID, session, PID, idle duration, timestamp) and audit. Never use `BlockInput`, overlays, or messages as the boundary. Add ignored acceptance tests for desktop switch, default-desktop access denial, input blocked, and crash restart.

### T1.11 — Cleanup, installer lifecycle, acceptance suite, full gate
- Requirement: R18, R20, R34, R50, R51, R52
- Files: `Cargo.toml`, `Cargo.lock`, `src/main.rs`
- Depends on: T1.10
- Verify: `bash scripts/check_gate.sh` → `all checks passed`
- Notes: create `tests/acceptance.rs` harness (`#[ignore = "requires elevated Windows test host; set HUSK_ACCEPTANCE=1"]` with explicit run guard) and operational commands in `huskd` install/uninstall/repair; add service start/stop/recovery reconcile, leftover filter/ACL/user cleanup, backup of config/auth before upgrade, schema-version refusal, no VM/hypervisor dependency or files. Add docs commands? Docs go in Lane B; here implement only the CLI behavior. If a test is gated by elevation, gate compile still passes. Run `HUSK_ACCEPTANCE=1 cargo test --test acceptance -- --ignored --test-threads=1` on the elevated Windows test host for release evidence (not claimable from a non-elevated shell); record results in the execution log. Then `bash scripts/check_gate.sh` must be green. No placeholders, no dead code, no warnings.

## Lane B — operations and design notes (runs after Lane A merges)
> Files: `docs/operations.md`, `docs/design-notes.md`

### T2.1 — Document install, cleanup, rollback, and the security decisions
- Requirement: R35, R43, R50, R52
- Files: `docs/operations.md`, `docs/design-notes.md`
- Depends on: T1.11
- Verify: `bash scripts/check_gate.sh` → `all checks passed`
- Notes: fill `docs/operations.md` with install/uninstall commands, ProgramData paths, service identities, backup (config/auth), rollback without migration, destructive cleanup (`reset_sandbox`, `delete_sandbox`, uninstall), smoke commands, audit/log locations and rotation, and the elevated acceptance command. Fill `docs/design-notes.md` with the why/trap entries: AppContainer instead of USVFS/GPL hooks, per-sandbox desktop on `WinSta0` instead of a separate window station, selected identity vs privileged session host, registry broker as compatibility not boundary, one owner SID, best-effort monitoring, no VM. Repeat the R35 disclaimer and link the spec; do not duplicate requirement text or log session narrative.

## Execution log — 2026-12-28

### Lane A

| Lane | Tasks | Commits |
|---|---|---|
| A | T1.1 → T1.11 + review remediation + residual fixes | 454fb3f, ac483e6, 2afda82, 1678807, da79258, 57263fb, 1f66731, 8075ccf, 7681919, 08a332b, 74f1f36, 75673bd, 591e499 |

- Merged `2f4963b..advisor/lane-1` into `master`, no conflicts.
- `bash scripts/check_gate.sh` → `all checks passed` (85 lib tests, 8 ignored acceptance tests, 30 loop tests).
- Decisions recorded in `design.md`: isolated process creation stays in `huskd` with the validated
  session-bound token and fully qualified sandbox desktop, while `husk-session` owns desktops,
  ACLs, switching, hotkeys, idle sampling, and the registry broker; monitoring uses 500 ms
  Toolhelp snapshots as a documented shortcut; the registry shim covers the direct process only,
  with child HKCU writes failing closed; reset preserves the dedicated user/profile and
  `delete_sandbox{delete_user:true}` removes both.
- Elevated acceptance: on 2026-12-29,
  `HUSK_ACCEPTANCE=1 cargo test --test acceptance -- --ignored --test-threads=1` →
  `8 passed; 0 failed` on an elevated Windows host. Fixes committed in `10a3312`: treat WFP
  `FWP_E_NEVER_MATCH` as an empty provider filter set, and enable/restore `SeBackupPrivilege`
  around `RegSaveKeyW` when seeding the per-sandbox registry hive.

### Lane B

| Lane | Tasks | Commits |
|---|---|---|
| B | T2.1 | e24aba6 |

- Lane B based on `ef437ba`; merged `ef437ba..advisor/lane-2`, no conflicts.
- `bash scripts/check_gate.sh` → `all checks passed` (85 lib tests, 8 ignored acceptance tests, 30 loop tests).
- Documented Lane A decisions, install/cleanup/rollback procedures, the best-effort disclaimer, and
  the elevated acceptance command. Elevated acceptance passed on 2026-12-29 (`8 passed; 0 failed`).

### Post-install smoke fixes — 2026-12-29

- `d1c16de`: named pipes now use overlapped I/O with per-call `OVERLAPPED` waits. The previous
  synchronous pipe handles serialized I/O, so a reader blocked in `ReadFile` prevented the writer
  thread from sending the UI `hello` response and froze the launcher at "Loading applications…".
  Added `overlapped_pipe_allows_concurrent_read_and_write`.
- `d1c16de`: replaced the two bottom button rows with an Alt-accessible **Applications** / **Sandbox**
  native menu bar; menu items reuse the same gated commands and enable/disable rules.
 - `bash scripts/check_gate.sh` → `all checks passed` (86 unit tests, 9 ignored acceptance tests,
   30 loop tests). Installer clippy and shortcut test passed; debug UI menu enumeration confirmed
   both menus and a responsive window.
- Dialog windows now convert requested client dimensions through `AdjustWindowRectEx`, keeping the
  password and management dialog buttons inside the visible frame.
- Skipped: elevated acceptance rerun and Windows UI smoke after installing the rebuilt
  `target/release/HuskSetup.exe`; the installer still needs the user's UAC approval.
