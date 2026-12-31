# Design notes

Why shipped features are the way they are: decisions, constraints and the traps found on the way.
The code is the authority; a newer change may have moved a detail. This page is for the moment a
change looks wrong and you need to know whether the oddness is on purpose.

Procedures are not here. They live in the repository's skills
([`.agents/skills/`](../.agents/skills)) and in [`development.md`](./development.md) and
[`operations.md`](./operations.md).

The binding contract for this implementation is the
[windows-sandbox-launcher spec](../specs/windows-sandbox-launcher/).

Unauthorized-launch detection is best-effort and happens after launch; it cannot prevent initial
file, network, or child-process actions.

## Format

Each entry names the decision, the reason it exists, and the trap it prevents:

- **Decision** — what is done this way, with the file or surface it affects.
- **Why** — the constraint, incident or product choice that forced it.
- **Trap** — what breaks when someone "fixes" it without knowing the reason.

## Decisions

- **Decision — Filesystem virtualization uses Windows AppContainer plus per-sandbox storage,
  read-only ACL grants, and a narrow Win32 path remap in the injected shim, not a driver or
  USVFS** (`src/sandbox.rs`, `src/launcher.rs`, `crates/husk-registry/src/lib.rs`). `huskd`
  launches the original executable in place and grants the AppContainer read/execute on the
  executable's directory tree, never copying the executable or its siblings into the sandbox
  `app` directory. The injected shim maps the original executable directory (for example
  `E:\Rizki\...`) to the sandbox `app` directory for writes while reads fall through to the
  original directory first when the sandbox copy is absent, so the app loads its real sibling
  binaries and config from its original install path while writes stay in the sandbox VFS and
  the host directory stays untouched. Additional `permitted_paths` mount host folders
  read-only through the same overlay. AppContainer still enforces host isolation; the shim is a
  compatibility layer, not the security boundary. **Why — AppContainer file isolation is
  enforced by Windows with no driver signing or third-party license; launcher executables need
  their whole install directory visible, and copying the directory or only the executable into
  `app` breaks sibling-binary discovery; USVFS is GPL-3.0 and hook-based. **Trap — Do not
  replace AppContainer with a user-mode hook or USVFS to make an app work, do not give the
  sandbox write access to the host install directory, and treat direct NT syscalls or unhooked
  APIs as fail-closed on host writes, not as covered by the shim.

- **Decision — Isolated processes start in the original executable directory with virtual
  writable overlay paths** (`src/launcher.rs`, `crates/husk-registry/src/lib.rs`). **Why —
  launchers resolve sibling binaries/config by relative name or `ShellExecute` from their
  install directory; keeping cwd at the original directory makes those lookups find the real
  files, while the shim maps writes and copy-up into the sandbox `app` directory so the host
  directory stays read-only. **Trap — Do not copy the executable into `app` or set cwd to
  `app`; environment variables (`USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `TEMP`, `TMP`)
  remain redirected to sandbox storage, and the sandbox `app` directory must keep the same
  package/identity ACLs as the rest of the package root.

- **Decision — Protected runtime DLLs are copied into per-sandbox storage and redirected by the
  injected shim, never by changing Windows ACLs** (`src/sandbox.rs`, `src/launcher.rs`,
  `crates/husk-registry/src/lib.rs`). Add/Edit application detects files in the CLR runtime
  directory (and PE imports) that lack an AppContainer read ACE, stores the selected absolute paths
  in `Profile.runtime_dlls`, and `huskd` copies only selected DLLs into the package's
  `.husk-runtime\dlls` directory, passes the redirect map inline through the environment, and
  redirects `LoadLibrary*`, `CreateFileW`, and file-attribute lookups to those copies; the shim
  also serves a minimal zero-object `HKEY_PERFORMANCE_DATA\Global` block and hides service `Performance`
  keys so .NET Framework SQL static initialization skips unavailable performance counters instead
  of failing inside the AppContainer. Since 0.4.0 detection also follows delay-load imports,
  imports of install-tree DLLs, and imports of protected DLLs, and `launch_isolated` unions the
  detected set with `Profile.runtime_dlls` on every launch (profile entries first), so an updated
  application is re-detected without editing config; the staged `.husk-runtime\dlls` directory is
  appended to the process `PATH` so name-based loader resolution finds staged copies for the
  process and children. Detection stays a static walk capped at 4096 PE files; readable system
  DLLs are not recursed. **Why — Windows framework files such as .NET Framework 3.5
  `mscorwks.dll` can lack an `ALL APPLICATION PACKAGES` ACE, and modifying system file or registry
  ACLs is forbidden; relying on static exe imports and a hand-saved list missed delay-loaded and
  plugin dependencies and went stale after updates. **Trap — Do not grant package SIDs on Windows
  system files or registry keys, do not mirror the runtime directory by copying or hard-linking
  unselected files (hard-linking system files fails with access denied), and do not copy every
  runtime DLL; selection must remain ACL-driven and only selected DLLs may be copied. Do not write
  detected paths back into the profile.

- **Decision — A second, 32-bit compatibility shim is built, installed, and injected by
  architecture** (`crates/husk-registry/src/lib.rs`, `src/launcher.rs`, `installer/src/main.rs`,
  `scripts/build-installer.sh`, `scripts/dist.ts`, `scripts/check_gate.sh`). `husk_registry.dll`
  stays the x64 build;
  `husk_registry_x86.dll` is the same crate built with `--target i686-pc-windows-msvc`, embedded by
  the installer, and covered by the gate's x86 clippy step. Launch selects the shim by
  `IsWow64Process` on the created suspended process; the executable's PE machine is not
  authoritative because a .NET AnyCPU (`ILONLY`) PE32 image has an i386 header but starts as a
  64-bit process on x64 Windows. A suspended WOW64 target has no loader module list
  until its loader initializes, so the injector runs a one-byte `ret` thread to complete loader
  initialization without executing application code, then reads the target's PEB32 module list and
  PE export table through `ReadProcessMemory` to resolve the target's own `LoadLibraryW`, which it
  calls through `CreateRemoteThread`; the same technique is used by the shim when injecting a
  cross-bitness child. Synthetic registry/find handles derive their tag and id from `usize::BITS`
  so one code path is correct on both widths. **Why — the shim was x64-only, so 32-bit apps could
  not launch in an isolated profile and 64-bit apps could not start 32-bit helpers. **Trap — Do
  not add executables to the install directory for this, do not write executable shellcode into a
  target process or choose `LoadLibraryW` from the injector's address space for a cross-bitness
  target, do not choose the shim from the file's PE machine (an AnyCPU PE32 image starts as a
  64-bit process), and do not spawn-and-inject a process from a cargo test: Windows Defender quarantines
  that pattern as process injection, so pure helpers are unit-tested and the live 32-bit launch is
  a manual hand-check. A 32-bit shim cannot create a thread in a 64-bit child; that child is
  terminated and the create fails closed. Loader initialization for a 32-bit target may run its
  static imports' `DllMain` before the shim is loaded; the registry shim's hooks therefore cover
  the process after injection, not the static imports' initial initialization.

- **Decision — Each isolated instance gets its own desktop
  `WinSta0\HuskSandbox-<profile-guid>-<instance-number>` on interactive `WinSta0`, with an ACL
  granting only SYSTEM, the sandbox package SID, and the token's logon SID** (`src/session.rs`,
  `src/launcher.rs`).
  The session host adds minimal tracked `WinSta0` ACEs for both the package SID and the token's
  logon SID (enumerate/read attributes, not `WINSTA_SWITCHDESKTOP` or `WINSTA_READSCREEN`),
  verifies them, and removes them when the desktop is destroyed. The desktop is created with a
  Low mandatory label (`S:(ML;;NW;;;LW)`) alongside its DACL. **Why — Windows only displays and
  switches desktops on the interactive window station, so a per-sandbox window station is
  invisible and cannot show the app. The desktop is the R43 input-isolation boundary: input goes
  only to the active desktop, and a locked sandbox desktop is not active, so message filtering
  and overlays are only supplements. The Low label is required because the sandbox token is Low
  integrity: an unlabelled desktop counts as Medium and user32 initialization fails with
  `0xC0000142` before the app runs. AppContainer access checks also require both a restricted
  SID (package SID) and a normal SID (the token's logon SID) ACE; the interactive session's
  default `WinSta0` DACL has no entry for a dedicated sandbox user's logon SID, so omitting it
  fails user32 initialization the same way. **Trap — Do not move sandboxes to a dedicated
  non-interactive window station, the default desktop, or drop the desktop's mandatory label or
  the logon SID ACE, and do not weaken the desktop/`WinSta0` DACLs to "fix" launch failures; the
  app must not open the default desktop or call `SwitchDesktop`.

- **Decision — Isolated launch runs in `huskd` using a verified, session-bound token and creates
  the app on a fully qualified `WinSta0\...` desktop** (`src/service.rs`, `src/launcher.rs`). The
  service checks the launch request's session against the authenticated UI connection, obtains
  the owner token with `WTSQueryUserToken` (or logs on the dedicated user), validates the active
  interactive session and owner SID and token session ID, creates the process suspended, verifies
  the created process's session and AppContainer/package SID, injects the registry shim, assigns
  the job, and only then resumes it. **Why — token creation and cross-session desktop handling
  need privilege, and the service owns the job and launch records; keeping process creation in
  `huskd` keeps the UI unprivileged and makes policy failure atomic (no process on failure).
  **Trap — Do not move process creation into the UI or session host, accept a bare desktop name
  without `WinSta0\`, skip post-create session/AppContainer verification, or resume before the
  job and shim are in place; failures must fail closed, never fall back to Launcher-only.

- **Decision — The application runs as the selected identity, while `huskd`, `husk-session`, and
  the registry broker are privileged helpers that never become the app identity**
  (`src/identity.rs`, `src/service.rs`, `src/session.rs`). Existing-user mode uses the owner's
  token; dedicated-user mode uses a non-administrator local `HuskSbx<8 hex>` account with a
  DPAPI-protected random password. `husk-session` runs as SYSTEM in the interactive session but
  only handles desktops, hotkeys, idle snapshots, and the sandbox registry namespace; it
  authenticates over a per-session nonce pipe and never passes its token to the app. **Why — the
  product needs per-sandbox desktops and registry isolation without elevating the UI or running
  the app as SYSTEM; the privileged surface stays minimal and separate from the sandboxed
  process. **Trap — Do not let the UI call `CreateProcessAsUser`, run the app with the service or
  session-host token, or add a session-host command that acts on host files/registry. Treat a
  session-host compromise as a critical audit item because SYSTEM in an interactive session is a
  high-value target. **Trap — `huskd` must not statically import `user32` or any DLL that pulls it
  in (including `ole32`, which windows-sys uses for `CoCreateGuid` and `CoTaskMemFree`): the
  AppContainer profile helper runs as the dedicated user without an interactive window station, so
  a user32 import fails DLL initialization (`0xC0000142`) before `huskd_main` can dispatch
  `--appcontainer-helper`. Use `BCryptGenRandom` for GUIDs and `combase.dll` for task memory.

- **Decision — One owner SID per installation** (`src/service.rs`, `src/model.rs`). `config.json`
  stores a single `owner_sid`; the UI pipe DACL and `authorize_client` admit only that SID (plus
  SYSTEM/Administrators), and every launch/management request is bound to that owner and the
  connection's session. **Why — one unprivileged UI identity and one trust decision keep the
  service's authorization model simple and auditable; other local users are not silently granted
  management access. **Trap — Do not add "any administrator" or "any local user" as a UI client
  exception, and do not infer the owner from the caller at runtime after install; the configured
  owner is the authority and changes only through elevated install with `--owner`.

- **Decision — The registry broker and injected shim are compatibility, not a security boundary**
  (`src/session.rs`, `crates/husk-registry/src/lib.rs`). AppContainer denies direct host `HKCU`
  writes because the package SID has no write ACE; the shim intercepts common Win32 `HKCU` APIs
  for the isolated process and injects itself into children created through
  `CreateProcessW`/`CreateProcessAsUserW` (including the ShellExecute path used by
  `Process.Start`), forwarding them over the package/identity-SID pipe to a broker that exposes only
  that sandbox's hive (dedicated user's `HKU\<sid>` or existing-user virtual `husk.hiv`) with read-only
  host fallback. The broker pipe DACL grants SYSTEM, the sandbox identity SID (the AppContainer
  token's normal user SID), and the package SID (the restricted-token SID), because Windows checks
  both token SID lists for AppContainer clients. Handles are synthetic tokens; unhooked APIs fail
  closed; cross-bitness children fail closed. The shim also hides the `TokenIsAppContainer` query
  result from .NET Framework 4
  so `PerformanceCounter` reaches the shim's registry/Perflib compatibility layer instead of
  throwing `NotSupportedException` during `SqlConnection` static initialization, while the OS
  token remains an AppContainer token. **Why — unpackaged apps expect `HKCU` APIs and a write
  overlay, while AppContainer alone still must remain the enforcement point. **Trap — Do not
  treat shim API coverage as the boundary, add a host-write operation to the broker, pass the
  owner's real registry handles, or assume child processes inherit registry compatibility; keep
  injecting children on process creation, add `ntdll` hooks only if a registered app needs
  another API, and never weaken AppContainer ACLs.

- **Decision — Unauthorized-launch monitoring is best-effort and post-launch** (`src/monitor.rs`,
  `src/ui/mod.rs`). Every 500 ms `huskd` polls a Toolhelp process snapshot and compares new
  processes against installed signed binaries, active launch records/job membership/helpers,
  and an exact versioned system-component allowlist; unreadable tokens produce an `unverified`
  audit event and are not killed. Termination is limited to processes matching a registered or
  removed application profile's executable/process names outside an active launch; unrelated
  user and Windows processes are ignored, and interpreters are blocked as system components only
  when registered or launched by the launcher. Terminations are graceful-window close then tree
  kill after a 3 s timeout. The UI and docs state the best-effort disclaimer. **Why — the
  requirement needs termination of outside-launcher registered applications without a kernel
  driver, while the normal desktop must remain usable; parent-PID checks or signed environment
  tokens are spoofable or self-readable, and job membership plus PID/start time/launch records
  is the strongest available signal. **Trap — Do not present this as a complete parent-process
  security boundary or prevention of initial file/network/child actions, do not kill processes
  whose identity cannot be read, do not widen termination to arbitrary processes, and do not
  widen the system list to wildcards or interpreters (`cmd`, PowerShell, `regedit`, etc.). The
  500 ms Toolhelp poll is a deliberate shortcut: replace it with WMI `Win32_ProcessStartTrace`
  only when detection latency is a requirement.

- **Decision — Named pipes use overlapped I/O on both server and client handles**
  (`src/service.rs`). `PipeStream::read`/`write` pass per-call `OVERLAPPED` + event and wait with
  `GetOverlappedResult`; `accept_pipe` uses an overlapped `ConnectNamedPipe`; pipe creation and
  client open set `FILE_FLAG_OVERLAPPED`. **Why — synchronous named-pipe handles serialize I/O on
  the shared file object: a reader thread blocked in `ReadFile` prevents the writer thread from
  sending a response on a duplicate handle, so the UI hangs at "Loading applications…" and
  session-host commands deadlock too. **Trap — Do not remove `FILE_FLAG_OVERLAPPED` or pass null
  `OVERLAPPED` on read/write/connect while reader and writer threads share one pipe; keep
  `overlapped_pipe_allows_concurrent_read_and_write` green.

- **Decision — The main window uses a native Alt-accessible menu bar with a compact command bar
  and a two-column summary strip** (`src/ui/main_window.rs`). Default window is 680×450 at 100% DPI
  (min 640×400, resizable, DPI-scaled); the application list has Name, App ID, Executable,
  Mode, Identity, Net, State, and Menu columns with the Executable column absorbing width and
  ellipsis truncation; one compact command strip (32px icon buttons over 26px two-line-capable
  labels, 4px gaps) groups Launch/Terminate | Add/Backup/Restore/Remove | More; the 72px
  two-column details strip summarizes name, state, isolation/identity, network/AppLock, executable,
  paths/DLLs, sandbox ID, and URL. Explorer++ VFS and Copy VNC URL live in the More overflow menu
  and the row context menu. Icons are GDI+ vector paths loaded dynamically through gdiplus.dll
  (no Direct2D SVG, no runtime SVG parser) with tooltips on hover and tooltip buffer ownership kept
  in `AppState`. **Applications** and **Sandbox** menus
  plus the context menu remain and use the same command IDs and enable/disable rules. **Why — the
  previous tall margins and details pane wasted most of the default window, while the list alone
  hid operational context and actions. List rows carry a subtle state tint (`#F0FDF4` running
  green, `#FFFBEB` minimized amber, `#FEF2F2` unauthorized red, white stopped) while selected rows
  keep the normal selection highlight. **Trap — Keep every toolbar/menu/context command backed by
  the same gated service call and keep the retry path; do not reintroduce a parallel grid of
  unrelated controls.
- **Decision — All custom dialogs share one theme path** (`src/ui/mod.rs` `dialog_theme_proc`,
  `src/ui/main_window.rs` `apply_modern_dialog_theme`). Every modal dialog class registers with
  the white dialog surface, handles `WM_CTLCOLOR*`/`WM_PAINT`/`WM_ERASEBKGND` centrally, strips
  `WS_EX_CLIENTEDGE`, paints a flat 1px input border (`#D1D5DB`, accent `#2563EB` on focus),
  sets `EM_SETMARGINS`, paints flat push buttons (blue primary `IDOK`, outlined secondary), and
  draws a 1px `#E5E7EB` footer divider. Dialogs are created hidden, themed before first paint,
  and `error_label` status controls start hidden; `configure_dialog_status` collapses the footer
  up when they are empty and expands the dialog only when status text is set. Section
  labels use tight measured widths so no wide STATIC rectangle can paint a band. Section headers
  use a dedicated 10.5pt semibold `FontRole::Section` heading color with a 1px `#E5E7EB` bottom
  divider, field labels use 9pt regular `#4B5563`, while checkbox/radio labels keep 9pt `#111827`.
  **Why — the
  previous dialogs mixed gray class background with classic 3D edits and stock buttons, and each
  WndProc had its own color handling; early paint before user-data setup also let default gray
  `WM_CTLCOLORSTATIC` brushes stick behind labels. **Trap — Keep `BS_DEFPUSHBUTTON` style on
  primary buttons (the button subclass only paints; it forwards all non-paint messages so
  `IsDialogMessageW` Enter/Esc behavior stays intact), call `win::dialog_theme_proc` before any
  null-state guard, and use the `field_label`/`section_label`/`hint_label`/`error_label` helpers
  instead of raw STATIC creation.

- **Decision — Virtual filesystem management is performed in Explorer++, with no duplicate built-in
  VFS window** (`src/sandbox.rs`, `src/service.rs`, `src/ui/main_window.rs`). The toolbar and context
  menu **Explorer++ VFS** action sends `open_vfs_browser` behind the admin grant; `huskd` validates
  the profile's `sandbox.json` `package_root`, repairs the interactive owner's access on Husk's own
  package storage tree, downloads/launches Explorer++ there, and returns any launch/download error
  directly to the main window. The `vfs_list`/`vfs_read`/`vfs_write`/`vfs_import`/`vfs_delete` RPCs
  remain path-confined, edit only UTF-8 text up to 128 KiB, and save through a sibling temp plus
  rename for API and backup tooling. **Why — keeping a second file browser and editor in Husk
  duplicated Explorer++ and confused users about which window owned the VFS; one Explorer++ window
  per action is the real VFS surface, while API mutations remain behind the same service gate.
  **Trap — Do not bypass `grants.check`, expose host paths or file contents in audit logs, write
  the destination in place, or raise `VFS_EDIT_MAX_BYTES` past what the IPC frame can carry in the
  worst case.

- **Decision — One double-click desktop installer bundles the runtime as a single GUI
  `HuskSetup.exe`** (`installer/src/main.rs`, `scripts/build-installer.sh`). The installer embeds
  the four runtime files, self-elevates through UAC, resolves the active interactive user from
  Explorer's token, runs the existing `huskd install --owner <sid>` path hidden, starts the
  service, creates all-users Start Menu shortcuts for **Husk Sandbox Launcher** and **Uninstall
  Husk**, and registers the Windows Settings uninstall entry against
  `HuskSetup.exe --uninstall`. `HuskSetup.exe --uninstall` is the interactive uninstaller: it asks
  whether to remove the installation only or remove the installation and all sandbox data. The
  full-removal branch runs `huskd.exe purge` before deleting the service and program files;
  installation-only keeps `%ProgramData%\Husk`, sandboxes, VFS, and dedicated Windows users.
  `husk.exe` and `husk-session.exe` use the Windows GUI subsystem so launch and service startup
  show no console window. **Why — a non-technical user should double-click one file, not run
  PowerShell, copy binaries, compute a SID, or call `sc`/`huskd` commands; keeping application
  deletion and data deletion separate avoids losing sandboxes and VFS accidentally. **Trap — Do
  not register `HuskSetup.exe` itself as the service binary, do not derive the owner from an
  elevated account when UAC used different credentials (use the interactive Explorer token), do
  not remove the embedded DLL from the installed directory, and do not delete `%ProgramData%\Husk`
  without first applying sandbox cleanup and dedicated-user removal so orphaned OS artifacts are
  not left behind.

- **Decision — Explorer++ is downloaded at runtime, never embedded or redistributed**
  (`src/explorer.rs`, `src/service.rs`, `src/ui/main_window.rs`). The toolbar/context **Explorer++ VFS**
  action asks `huskd` to download the pinned official `1.4.0` release zip over HTTPS with WinHTTP,
  verify its SHA-256 against a compiled-in hash, reject archive entries with separators/traversal,
  extract flat files with size limits, and cache them under
  `%ProgramData%\Husk\third-party\explorerplusplus\1.4.0\<arch>`. Before launch `huskd` re-applies
  Husk's package-storage ACL with the owner SID (also fixing older sandboxes created before that
  ACE existed), then launches Explorer++ on the owner's default desktop as the interactive owner
  token (not inside the sandbox AppContainer or as SYSTEM) with the validated VFS directory as both
  its argument and working directory. The launcher process then waits briefly for the new
  Explorer++ top-level window and raises it (`AllowSetForegroundWindow`, topmost round-trip,
  `SetForegroundWindow`) so it draws in front of the Husk window when summoned. Package storage
  ACLs include the owner SID alongside SYSTEM,
  the sandbox identity SID, and the package SID so the owner can browse both shared and dedicated
  VFS trees; this modifies only Husk's own AppContainer package storage, never Windows OS files or
  ACLs. **Why — using Explorer++ from MO2-style deployments gives a familiar file-manager view
  without vendoring GPLv3 binaries; runtime download keeps third-party binaries out of Husk's
  distribution and the pinned hash makes a compromised mirror fail closed. **Trap — Never skip the
  hash check, never extract non-flat or traversal archive entries, never run the downloaded binary
  as SYSTEM, never download over HTTP, and report download/launch failures in the main window
  instead of falling back to a duplicate built-in browser. `x86` is selected for x86/ARM64 targets;
  the official release has no ARM64 asset.
- **Decision — Sandbox backup and restore use a single `.huskbackup` VFS image plus profile data**
  (`src/backup.rs`, `src/service.rs`, `src/launcher.rs`, `src/ui/main_window.rs`). The image contains a
  versioned JSON manifest (profile, sandbox metadata, file entries, optional virtual registry hive,
  and a DPAPI LocalMachine-protected dedicated-user secret blob) followed by the VFS directory and
  file bytes. Backup requires a management grant and a stopped sandbox; restore validates the whole
  archive, cleans existing sandbox storage, stages the image under the protected metadata root, and
  applies it inside `launch_isolated` immediately after `prepare_sandbox` creates the AppContainer
  package folder and before ACL hardening. Restoration keeps a recorded dedicated account only when
  the local `HuskSbx…` account still exists with the recorded SID and a usable secret; otherwise it
  creates a dedicated account (reusing the recorded name when free), reuses the backed-up password
  only when its DPAPI blob decrypts on this machine, and records the new SID. **Why — managers need
  a portable single-file image for disaster recovery without exposing host paths or weakening
  AppContainer live-directory enforcement; Windows does not let Husk recreate a deleted account's
  SID and DPAPI LocalMachine blobs do not decrypt on another machine. **Trap — Do not write directly
  to the destination on save, do not accept traversal or reparse paths during extraction, do not
  adopt an existing account whose SID differs from the recorded SID, do not allocate a new sandbox
  GUID while a pending restore exists (launch must keep it so `apply_pending_restore` finds the
  staged image), and do not replace the live VFS directory with a mounted disk image.
- **Decision — Live VFS remains an NTFS directory tree, not a mounted virtual-machine disk**
  (`src/sandbox.rs`, `src/backup.rs`). **Why — AppContainer package storage, Low-integrity labels,
  package SID ACLs, and `prepare_sandbox` all operate on real NTFS paths; attaching VHD/VHDX images
  would require privileged virtual-disk plumbing and break the project's no-VM boundary. The
  single-file `.huskbackup` archive is the supported disk-like image for export/backup/restore.
  **Trap — Do not treat `.huskbackup` as a live mount or move the package root onto a virtual disk.
- **Decision — Local management uses UAC approval; the HTTP API and remote viewer use short-lived
  session tokens obtained from live Windows login** (`src/api.rs`, `src/auth.rs`, `src/service.rs`,
  `src/model.rs`, `src/ui/mod.rs`). `huskd` binds `127.0.0.1:8765` by default (`Config.api_bind`
  can be set to another `IP:port`), serves `/openapi.json`, `/docs` (Swagger UI assets from unpkg),
  `/health`, and a typed REST API for profiles, lifecycle, VFS JSON file operations, backup/restore,
  settings, remote URLs/display, and session login. The local launcher connects over the
  installed-image management pipe as the owner or a local Administrator (the optional
  `allowed_windows_users` list restricts which accounts); privileged actions launch
  `husk.exe --uac-approve <nonce>` with `ShellExecuteExW(..., "runas")`, and the elevated helper
  records a one-time nonce bound to the launcher's session for 120 seconds. The unprivileged
  launcher redeems it for a five-minute grant and caches `grant_expires_at`; switching to or
  attaching an already-running isolated sandbox screen (`switch`, or `launch` when that profile
  already has a Running/Locked instance) is grant-gated like settings and unlock, so one UAC
  approval covers repeated screen attachments until expiry. No Windows password or PIN is handled
  by the local launcher, so UAC/Windows Hello works for passwordless accounts. Remote
  HTTP/WebSocket clients cannot trigger local UAC; `POST /api/auth/login` requires a nonblank
  `allowed_windows_users` list and an enabled local Administrator listed there, validates live
  with `LogonUserW`, shares the management rate limiter, audits attempts, and returns an in-memory
  Bearer token. Sessions expire after 5 minutes idle or 6 hours maximum, can be logged out, and
  are bound to the Windows account; changing the allowed-user list revokes sessions no longer
  allowed. No Windows password is stored.
  The viewer and Swagger login helper use `/api/auth/login`; `remote_start` issues a per-session
  remote token for the WebSocket. A blank allowed list disables API/remote login while local UAC
  still permits any local Administrator. **Why — UAC/Windows Hello covers local passwordless
  administrators, while the remote viewer and API need a credential usable from another device;
  login sessions avoid storing or re-sending Windows passwords on every request while keeping a
  short idle and absolute lifetime. **Trap — Do not accept a UAC-approved nonce from an unelevated
  or non-allowed client, do not skip nonce session binding/expiry/single-use, do not cache/store
  Windows passwords, do not skip rate limiting/auditing, do not allow API login with a blank
  allowed-user list, and do not bind the listener to a non-loopback address by default.
- **Decision — Each container can be viewed and controlled through a per-container web remote
  viewer, never the host desktop** (`src/session.rs`, `src/service.rs`, `src/api.rs`, `src/remote.rs`).
  `GET /remote/{profile_id}` serves a self-contained HTML canvas viewer; the viewer first logs in
  with `POST /api/auth/login`, then calls `POST /api/applications/{id}/remote/start` with its
  session Bearer token to obtain a per-profile random remote token and switch to that running
  isolated instance's `HuskSandbox-*` desktop. The session host
  captures only that desktop via GDI in a worker thread attached to it, diffs 64x64 tiles, encodes
  changed tiles (or a full frame for the initial/dense update) as lossless zlib-compressed RGB
  rectangles, and pushes them as binary RFB-style `FramebufferUpdate` packets over a per-container
  WebSocket (`/remote/ws`); unchanged frames are skipped by hash. The session IPC frame limit is
  8 MiB to carry a full initial base64 update. Mouse, keyboard, Unicode text, and wheel input
  travel back as JSON batches on the same WebSocket, only while the requested sandbox desktop is
  still the active input desktop. Clipboard text is read from the selective sandbox session
  context and browser clipboard text is typed into the container via Unicode input. **Why —
  per-container remote desktop is useful from another device while preserving desktop isolation;
  a persistent WebSocket stream avoids HTTP polling latency and full-frame JPEG artifacts, while
  lossless zlib keeps browser rendering crisp and requires no WebRTC/media stack. **Trap — Keep the
  binary framebuffer header and zlib payload in sync between `remote::encode_framebuffer_update`
  and the viewer's `drawFrame`; do not reintroduce an HTTP frame-polling endpoint. **Trap — Do not
  capture or inject when the active input desktop is not the target sandbox desktop, do not allow
  remote for launcher-only or non-running profiles, do not expose a host-wide display endpoint,
  do not weaken remote token validation, and remember that only one container can be
  remoted at a time because WinSta0 has one active desktop; a true parallel multi-container remote
  would require separate Windows sessions/RDP or virtual displays. Remote input refreshes the
  session activity timestamp; 30 minutes without input expires the remote session and closes the
  WebSocket. Clipboard is text-only and shares the Windows session clipboard, so it is not a
  secrecy boundary; HTTP exposure beyond loopback requires a trusted network/VPN or TLS reverse
  proxy.
- **Decision — Updates are staged while the service runs and applied once sandboxes are idle**
  (`installer/src/main.rs`). The installer copies new binaries into `.husk-update` beside the
  installed files and spawns a detached elevated helper; the helper waits until `huskd` reports no
  `running` or `locked` instances, stops the service only then, atomically replaces the binaries,
  re-registers, and restarts it. **Why — stopping the service immediately kills job-owned sandboxes;
  staging preserves running sandboxes and avoids forcing the user to stop work. **Trap — Do not
  stop the service before staging or swap locked binaries while it runs; keep the helper waiting for
  idle state and clean up staging only after the restart succeeds.
- **Decision — No virtual machine, hypervisor, container image, or second Windows installation**
  (`Cargo.toml`, `src/sandbox.rs`, `src/network.rs`). The security boundary is Windows itself:
  AppContainer token derived from the selected identity, NTFS ACLs, job objects, WFP filters,
  and a launcher-owned desktop on `WinSta0`. **Why — the machine already provides the isolation
  primitives and the product must not require virtualization hardware, driver signing, or a
  guest OS image. **Trap — Do not make a VM or container engine a prerequisite or fallback for
  compatibility; if an app cannot run under AppContainer, fail closed and use an explicit
  Launcher-only profile decision instead.

- **Decision — Reset preserves the dedicated Windows account and profile; only
  `delete_sandbox` with `delete_user` removes both** (`src/sandbox.rs`, `src/service.rs`,
  `src/identity.rs`). `reset_sandbox` and `delete_sandbox` both terminate the tree, stop the
  broker, revoke read grants, delete the registry hive, package folder, and AppContainer profile;
  reset keeps the profile definition and dedicated identity, delete removes the profile record
  and writes a monitor tombstone, and `delete_user: true` additionally calls `DeleteProfileW`,
  `NetUserDel`, and removes the stored DPAPI secret. Any failed step sets `cleanup_required` and
  blocks launch. **Why — reset is the reversible recovery action; deleting a Windows user
  profile is destructive and must be an explicit, grant-gated choice. **Trap — Do not make
  reset delete dedicated users, do not make delete silently default `delete_user` to true, and do
  not clear `cleanup_required` after a partial failure.
