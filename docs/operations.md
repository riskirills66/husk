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
four files side by side; the service only accepts a UI process whose image is the canonical
`husk.exe` beside the running `huskd.exe`:

| File | Role |
|---|---|
| `husk.exe` | Unprivileged owner UI process. Connects to the service's owner-only management pipe. |
| `huskd.exe` | SCM service `huskd` (display name `Husk Sandbox Launcher`). Runs as LocalSystem. |
| `husk-session.exe` | Per-session helper started by `huskd` as SYSTEM in an interactive session. |
| `husk_registry.dll` | Injected HKCU registry proxy shim for isolated applications. |

### Service identities

- **`husk.exe`** runs as the designated owner user in the interactive session, unprivileged. It
  uses `\\.\pipe\husk-ui`. The pipe DACL allows SYSTEM, Administrators, and the owner SID and
  denies AppContainer SIDs; the service additionally checks that the client is the owner SID, is
  not an AppContainer token, and is the canonical installed `husk.exe` path.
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
| `config.json` | Schema version 1 config: `owner_sid`, profiles, `permitted_read_only_resources`, `system_components_version`, removed-profile tombstones, `cleanup_required` flags. |
| `config.json.bak`, `auth.json.bak` | One-deep backups written by `huskd install` and `huskd repair` before the corresponding live files are changed. |
| `auth.json` | Argon2id PHC verifier for the sandbox administrator password. No plaintext password. |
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
  is not an administrator.
- **Sandbox desktop**: `WinSta0\HuskSandbox-<profile-guid>-<instance-number>`, created by the
  session host. Windows station and desktop ACLs grant only SYSTEM and that sandbox package SID.
- **WFP**: persistent filters owned by the `HuskSandbox` provider/sublayer and keyed to the
  sandbox package SID. They are not files in the store.

## Deploying

Prerequisites: Windows x64, an elevated shell for installation/service commands, Rust toolchain
(edition 2024) for building, and the owner's SID (`whoami /user` or
`[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value` in PowerShell).

1. Run `bash scripts/check_gate.sh` on the exact commit being deployed; it must end with
   `all checks passed`. The gate does not run the elevated acceptance tests; run those on an
   elevated Windows test host before release (see below).
2. Build and stage the four files:
   ```powershell
   cargo build --release --workspace
   # outputs: target\release\husk.exe, huskd.exe, husk-session.exe, husk_registry.dll
   ```
   Copy all four into one install directory, for example `C:\Program Files\Husk\`. Keep
   `husk.exe`, `husk-session.exe`, and `husk_registry.dll` beside `huskd.exe`; do not launch or
   register a copy of `husk.exe` from another directory.
3. Elevated install or update:
   ```powershell
   # Stop first when replacing binaries on an existing install.
   & 'C:\Program Files\Husk\huskd.exe' stop
   & 'C:\Program Files\Husk\huskd.exe' install --owner <owner-sid>
   & 'C:\Program Files\Husk\huskd.exe' start
   ```
   `install` creates the ProgramData layout, secures its DACLs, backs up existing
   `config.json`/`auth.json` to `.bak`, creates or updates the `huskd` SCM service (auto-start and
   recovery actions), and records `--owner` as the owner SID. It does not start the service; run
   `huskd.exe start` (or `sc.exe start huskd`). Re-running `install --owner <sid>` changes the
   configured owner.
4. To repair an existing install without manually reinstalling (requires a valid existing
   `config.json`; refuses missing or future schema versions):
   ```powershell
   & 'C:\Program Files\Husk\huskd.exe' repair
   ```
   `repair` backs up `config.json`/`auth.json`, removes orphaned sandbox directories and their
   AppContainer profiles that no configured profile owns, reconciles WFP by removing all
   `HuskSandbox` provider filters, updates the service registration, and starts the service.
5. Launch `husk.exe` from the install directory as the owner user. On the first connection
   without `auth.json`, the UI asks to set the sandbox administrator password (at least 12
   characters, at most 256 bytes). Management actions (profile edits, cleanup, identity changes)
   require authenticating that password for the connection; the grant lasts five minutes and is
   revoked when the UI disconnects. Failed attempts are rate-limited and audited.
6. Smoke-test the install:
   ```powershell
   sc.exe query huskd
   # expect STATE : 4 RUNNING
   & 'C:\Program Files\Husk\husk.exe'
   # UI must connect without "Cannot connect to the Husk service"; first run prompts for setup.
   ```
   Then create a Launcher-only test profile, launch and terminate it, and check that
   `%ProgramData%\Husk\logs\audit.jsonl` records launch and termination events. Run the elevated
   acceptance command below for the OS-boundary smoke set.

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
2. Put back the previous release's `husk.exe`, `huskd.exe`, `husk-session.exe`, and
   `husk_registry.dll` together in the same install directory.
3. If the bad release changed `config.json` or `auth.json` incompatibly, restore
   `config.json.bak` / `auth.json.bak` over the live files while the service is stopped. Both are
   one-deep backups of the previous contents.
4. Re-register and start the restored release, validating the config first:
   ```powershell
   & 'C:\Program Files\Husk\huskd.exe' repair
   ```
   Then repeat the smoke check. `repair` keeps `%ProgramData%\Husk` state (profiles, logs,
   sandboxes) intact while refusing an unsupported schema.
5. If the release must be removed rather than downgraded, run `huskd.exe uninstall` (see
   Destructive commands). The ProgramData store remains, so reinstalling a compatible release
   restores profiles. Persistent WFP filters are removed on the next service startup
   (`huskd start` or `repair`) which reconciles and clears the `HuskSandbox` provider; `uninstall`
   alone does not clear them. To leave no filters behind, stop all sandboxes, start and stop the
   service once to reconcile, then uninstall.

Irreversible steps: deleting `%ProgramData%\Husk`, deleting a sandbox's files/hive, deleting a
dedicated Windows user/profile, and losing `secrets.bin` (dedicated-user passwords cannot be
decrypted on another machine). Rollback with the files above is reversible; a full purge is not.

## Backups

- **Automatic**: `huskd.exe install` and `huskd.exe repair` copy an existing `config.json` and
  `auth.json` to `config.json.bak` and `auth.json.bak` in `%ProgramData%\Husk` before changing
  them. Each backup is overwritten on the next install/repair, so only one prior version is kept.
- **Not backed up automatically**: `secrets.bin`, `state/instances.json`, `state/history.jsonl`,
  `logs/audit.jsonl`, sandbox directories/hives, AppContainer package folders, and dedicated
  Windows user profiles.
- **Full backup**: stop the service, copy `%ProgramData%\Husk` to protected backup storage, and
  use a machine/system backup if sandbox package folders and dedicated-user profiles must be
  preserved. Preserve `secrets.bin` with the same machine's DPAPI scope; it cannot be moved to a
  different machine and decrypted.
- **Restoring the automatic backups**: stop the service, copy `config.json.bak` and/or
  `auth.json.bak` over the live files, then run `huskd.exe repair` and confirm the service starts
  and the administrator password is accepted. The unit test
  `service::tests::backup_and_repair_preflight_and_orphan_cleanup` checks the backup copy and
  future-schema refusal; no automated live restore test exists.
- **Forgotten administrator password**: an elevated administrator stops the service, deletes
  `auth.json`, starts the service, and re-runs first-run setup in the UI. There is no backdoor.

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
| **Full purge (manual)** | After uninstall and with the service stopped, delete `%ProgramData%\Husk`; remove remaining AppContainer profiles/dedicated users through the UI before uninstall where possible, or with Windows administration tools afterward. | Nothing from Husk unless separately backed up. | Elevated; explicit owner decision. Irreversible. |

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
