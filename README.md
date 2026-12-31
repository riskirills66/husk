<div align="center">

# Husk

**Run Windows apps in isolated, per-app sandboxes — no VM, no hypervisor, no kernel driver.**

[![Rust](https://img.shields.io/badge/Rust-2024-000000?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Windows](https://img.shields.io/badge/platform-Windows%20x64-0078D6?logo=windows11&logoColor=white)](#requirements)
[![Version](https://img.shields.io/badge/version-0.3.1-2f81f7)](Cargo.toml)
[![Isolation](https://img.shields.io/badge/isolation-AppContainer-3fb950)](#security-model)

[Features](#features) · [Architecture](#architecture) · [Build from source](#build-from-source) · [Security model](#security-model) · [Documentation](#documentation)

</div>

---

Husk launches installed Windows applications inside an AppContainer sandbox backed by native OS
primitives. Each application gets its own writable filesystem overlay, private registry view,
network policy, and isolated desktop while the original installation stays untouched.

## Features

- **OS-enforced isolation** — AppContainer token, Low integrity, package-SID ACLs, a kill-on-close
  job object, and WFP filters. No virtualization stack, driver, or second Windows installation.
- **Per-sandbox filesystem** — apps run from their original install path; writes are overlaid into
  per-sandbox storage, reads fall through to the real directory, and permitted folders are mounted
  read-only.
- **Runtime dependency compatibility** — launch-time dependency detection covers static,
  delay-loaded, and transitive DLLs without an AppContainer read ACE, stages only those into
  per-sandbox storage, and puts the staged directory on the module search path; a 32-bit
  compatibility shim (`husk_registry_x86.dll`) matches 32-bit applications and children.
- **Registry compatibility** — an injected `husk_registry.dll` shim and per-sandbox broker expose a
  private `HKCU` view (and minimal Perflib compatibility) without granting host registry writes.
- **Per-sandbox networking** — Windows Filtering Platform rules keyed to the sandbox package SID
  allow or block remote addresses and ports per profile.
- **Identity modes** — run isolated apps as a dedicated non-admin local user (`HuskSbx<hex>`) or
  with the existing user's shared identity, with explicit labels for the weaker mode.
- **Isolated desktops and AppLock** — every sandbox instance runs on its own `WinSta0` desktop;
  optional lock hotkeys, idle auto-lock, and password unlock keep background windows out of reach.
- **Launcher-only profiles** — tracked and terminable applications that explicitly opt out of
  isolation and are labeled "Not isolated" in every surface.
- **Backup, restore, reset** — portable single-file `.huskbackup` images preserve profile, VFS,
  registry hive, and identity secret; restore reuses an existing dedicated account or recreates one
  when missing, reset keeps the sandbox identity, explicit delete removes it.
- **Native management UI** — compact Win32 application list, command bar, context menus, UAC-gated
  actions, Explorer++ VFS browsing (downloaded from the pinned official release, SHA-256 verified),
  and a security audit log.
- **HTTP API and remote viewer** — typed REST API with `/openapi.json` and Swagger UI, plus a
  per-container browser viewer over a persistent WebSocket stream with mouse, keyboard, text, and
  clipboard input.
- **Zero-downtime updates** — the installer stages new binaries and swaps them once running
  sandboxes go idle, leaving active work untouched.

## Architecture

```mermaid
flowchart LR
    subgraph User["Interactive user session"]
        UI["husk.exe<br/>Management UI"]
        SessionHost["husk-session.exe<br/>Desktops · input · brokers"]
        Desktop["Per-sandbox desktop<br/>WinSta0 / HuskSandbox-*"]
        App["Sandboxed app<br/>AppContainer + Low IL + job"]
        Shim["husk_registry.dll<br/>Injected HKCU shim"]
    end

    subgraph Service["LocalSystem service"]
        Svc["huskd.exe<br/>Policy · launch · audit"]
    end

    subgraph Host["Windows host"]
        VFS["Per-sandbox storage<br/>AppContainer package + VFS"]
        Original["Original install directory<br/>Read-only"]
        WFP["WFP filters<br/>Per-sandbox network policy"]
        API["HTTP API · Swagger UI · Remote viewer<br/>127.0.0.1:8765"]
    end

    UI -- "management pipe + UAC grant" --> Svc
    Svc -- "spawn and control" --> SessionHost
    SessionHost -- "create and switch" --> Desktop
    Desktop --> App
    App -- "HKCU calls" --> Shim
    Shim -- "broker pipe" --> SessionHost
    App -- "writes (overlay)" --> VFS
    App -. "reads fall through" .-> Original
    App -- "traffic filtered by" --> WFP
    Svc -- "REST and WebSocket" --> API
```

| Component | Role |
|---|---|
| `husk.exe` | Unprivileged management UI; privileged actions elevate through UAC. |
| `huskd.exe` | LocalSystem service: config store, authorization, launch orchestration, WFP, monitoring, audit, API. |
| `husk-session.exe` | Per-session SYSTEM helper: sandbox desktops, input lock, idle tracking, registry brokers, remote capture. |
| `husk_registry.dll` | Injected 64-bit compatibility shim for Win32 `HKCU`/VFS APIs in sandboxed processes and their children. |
| `husk_registry_x86.dll` | Injected 32-bit build of the compatibility shim, selected by the target executable's PE machine. |
| Sandboxed process | Runs under the selected identity with AppContainer, Low integrity, job object, and desktop isolation. |

## Build from source

### Requirements

- Windows x64
- Rust stable with edition 2024 support
- Bun 1.4+ (for the build and repository scripts)

### Build the installer

```powershell
git clone https://github.com/riskirills66/husk.git
cd husk
bun run build
```

This builds the release workspace and produces a single-file installer at
`dist\HuskSetup.exe`. Run it and approve the UAC prompt; it installs the runtime to
`%ProgramFiles%\Husk`, registers the `huskd` service, adds **Husk Sandbox Launcher** and
**Uninstall Husk** Start Menu shortcuts, and creates the Windows uninstall entry. The uninstaller
offers installation-only removal (keeping sandboxes and VFS) or full removal including all sandbox
data and dedicated Windows users.

### Verify

```bash
bash scripts/check_gate.sh
```

The gate runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and
the repository loop tests under `scripts/memory` and `scripts/live`.

## Quick start

1. Open **Husk** from the Start Menu.
2. Select **Add**, choose an executable, and configure its launch mode, identity mode, network
   rules, permitted read-only folders, and optional runtime DLLs. Changes require a UAC approval.
3. Select the application and choose **Launch**, **Terminate**, **Backup**, **Restore**, **Explorer++
   VFS**, **Reset**, or **Delete** from the command bar or context menu. Launching a stopped
   profile is immediate; switching to or attaching an already-running sandbox screen requires UAC
   approval, reused until the five-minute grant expires.
4. For automation, open `http://127.0.0.1:8765/docs` for the Swagger UI or
   `http://127.0.0.1:8765/remote/<application-id>` for the web viewer. API and remote login require
   an explicit nonblank `allowed_windows_users` entry for a local administrator account.

> [!WARNING]
> Unauthorized-launch detection is best-effort and runs after launch. It cannot prevent an
> application's initial file, network, or child-process actions.

## Security model

- **The boundary is Windows itself** — AppContainer token derived from the selected identity,
  package-SID and logon-SID ACLs, Low integrity, job objects, WFP filters, and per-sandbox
  desktops. The registry shim and broker are compatibility layers, not the security boundary;
  unhooked or direct syscalls fail closed on host writes.
- **The service is separated from the app** — `huskd` owns privileged process creation, policy,
  jobs, and audit. `husk-session` is a limited per-session helper that never passes its SYSTEM token
  to a sandboxed process.
- **Management requires authentication** — local management uses canonical-path validation and
  single-use UAC-approved grants bound to the caller's session. HTTP and WebSocket sessions use
  Windows login sessions (5 minutes idle, 6 hours maximum); a blank `allowed_windows_users` list
  disables remote login.
- **Remote viewing is limited** — only one container can be remoted at a time because `WinSta0` has
  one active desktop. Clipboard support is text-only and shares the Windows session clipboard. The
  API binds to loopback by default; expose it beyond loopback only through a trusted network or a
  TLS reverse proxy.
- **Storage is real NTFS, not a virtual disk** — AppContainer storage and ACLs require live package
  directories. `.huskbackup` is the portable snapshot format, not a mounted VHD.

## Repository layout

```text
src/                  husk crate: service, launcher, sandbox, session, network, API, remote, UI
src/bin/              huskd.exe and husk-session.exe entry points
crates/husk-registry/ Injected registry proxy shim (husk_registry.dll)
installer/            Single-file HuskSetup.exe bootstrapper
tests/                Acceptance tests
specs/                Binding requirements, design, and tasks for shipped features
docs/                 Operations, development rules, and design notes
scripts/              Build, verification gate, memory, and parallel-session tooling
assets/               Icons, manifest, and Windows version resources
memory/               Offline searchable agent memory store
```

## Documentation

| Document | Contents |
|---|---|
| [`docs/operations.md`](docs/operations.md) | Install, deploy, rollback, backups, API, Explorer++ VFS, destructive commands, smoke tests |
| [`docs/development.md`](docs/development.md) | Toolchain, verification gate, workflow, specs and worktree lanes, versioning |
| [`docs/design-notes.md`](docs/design-notes.md) | Why shipped features work the way they do, and the traps that break them |
| [`specs/windows-sandbox-launcher/`](specs/windows-sandbox-launcher/) | Binding contract for isolation, identity, access control, AppLock, and auditing |
| [`specs/vfs-browser-editor/`](specs/vfs-browser-editor/) | Virtual filesystem browser and editor contract |
| [`AGENTS.md`](AGENTS.md) | Repository engineering rules and the agent workflow loop |

## Contributing

Read [`docs/development.md`](docs/development.md) and [`AGENTS.md`](AGENTS.md) before changing code.
Keep changes small, add tests for non-trivial behavior, run `bash scripts/check_gate.sh` after the
last edit, and update the relevant spec or docs in the same change when behavior moves.
