# Application compatibility: architecture and runtime dependencies — requirements

## Problem

Husk runs apps in an AppContainer. That works when every file the app loads is either readable by
every AppContainer or already listed by the operator: the app's own install tree gets a read grant,
and protected system files (for example .NET Framework 2.0/3.5 runtime files) must be pre-selected
in the profile and staged into sandbox storage.

Two gaps break ordinary Windows applications:

- 32-bit applications cannot launch in an isolated profile at all, because the injected compatibility
  shim exists only as a 64-bit binary, and a 64-bit DLL cannot load into a 32-bit process. The same
  gap makes a 64-bit app unable to start 32-bit helper processes (they are terminated uninjected).
- Protected runtime dependencies are discovered from the executable's static import table only, and
  must be discovered by the operator in the application form before saving. Delay-loaded DLLs,
  DLLs loaded by the app's own DLLs/plugins, and dependencies of protected DLLs are missed, so the
  app fails to start or exits during startup with no staged copy. Even when staging succeeds, the
  staged directory is not on the process module search path, so implicit dependency resolution
  cannot find staged copies by name.

Operators need isolated launches to find their DLLs and dependencies for both 32-bit and 64-bit
applications, including after an application updates its files, without weakening AppContainer
isolation or editing Windows system files.

## Users

| Who | What they need |
|---|---|
| Windows user / manager | register and isolate a 32-bit or 64-bit application, launch it, and have its runtime DLLs and helper processes work without hand-maintaining a DLL list |
| Auditor | confirm that dependency staging never adds host write access or modifies Windows system files/ACLs, that a process never runs without the compatibility shim, and that failures stay explicit and fail closed |

## Requirements

### R1 — 32-bit isolated applications launch

WHEN a manager launches a 32-bit executable in an isolated profile
THE SYSTEM SHALL load the compatibility shim built for that executable's architecture before the
application's code runs, and SHALL leave 64-bit launches using the 64-bit shim.

### R2 — Architecture-matched child injection

WHEN an isolated process starts a child process of either architecture and the creating process can
load a shim built for that child's architecture
THE SYSTEM SHALL inject the compatibility shim matching the child's architecture before the child
runs; a 32-bit process cannot create a thread in a 64-bit child, so that child is terminated and
the create fails per R3.

### R3 — Fail closed when the shim cannot load

IF the architecture-matching shim cannot be loaded into a launched process or a child process
THEN THE SYSTEM SHALL fail the launch, or terminate the child and report the failed start, and SHALL
NOT let the process run without the compatibility shim.

### R4 — Complete protected dependency discovery

WHEN the system detects an application's protected runtime dependencies for the application form or
before an isolated launch
THE SYSTEM SHALL include every DLL reachable from the executable through static imports,
delay-load imports, imports of the application's own executables and DLLs in its install directory,
and imports of protected DLLs already discovered, that the sandbox identity cannot read from its
original location.

### R5 — Launch-time staging without a manual list

WHEN an isolated application launches
THE SYSTEM SHALL discover its protected runtime dependencies at launch and stage them even when the
saved profile lists none, and SHALL still stage every runtime DLL the profile lists explicitly.

### R6 — Staged dependencies resolve by module name

WHEN an isolated process or one of its child processes resolves a dependency by module name during
the launch
THE SYSTEM SHALL make staged runtime dependencies available on the same name-based resolution path
as the original Windows directories, while keeping the original lookup order ahead of them.

### R7 — Both shims ship with the installation

WHEN Husk is installed or updated
THE SYSTEM SHALL place the 64-bit and 32-bit compatibility shims in the installation directory and
SHALL remove both on uninstall, and the project's verification gate SHALL compile-check the 32-bit
shim so a release cannot ship it broken.

## Non-goals

| Not doing | Because |
|---|---|
| Machine-wide registry (`HKLM`) write overlay or extra host registry access | HKCU compatibility is the existing shim contract; HKLM needs its own design decision |
| Automatic read/write redirection for `C:\ProgramData` or other machine folders | `permitted_paths` stays the explicit read-only grant mechanism; write overlays stay limited to the install tree |
| Loopback exemptions, named-pipe grants, or COM/device capabilities | AppContainer network/IPC policy is a separate feature; those stay explicit per-profile decisions |
| A compatibility diagnostics log or UI report | launch failure messages and the existing debug log are the evidence in this change |
| 32-bit builds of `husk.exe`, `huskd.exe`, or `husk-session.exe` | hosts stay 64-bit; only the injected shim needs a 32-bit build |
| Granting package SIDs on Windows system files or registry keys | forbidden by the security model; protected files are copied into per-sandbox storage instead |
| ARM64 support | Husk ships x64 only; ARM64 needs a separate toolchain decision |

## Open questions

| Question | Recommended answer | Decision |
|---|---|---|
| Should automatically detected DLLs be persisted into `Profile.runtime_dlls`? | No — compute the union at launch and leave the profile's list as the operator's explicit entries; nothing silently edits config on launch | decided: no; union is in memory per launch |
| Should every launch re-run dependency detection, or only when the list is empty? | Every launch — an app update can add a protected import while the saved list is still non-empty | decided: every launch, union with the profile list |
| Where does the staged DLL directory join module resolution? | Append to the process `PATH` environment variable after existing entries; Windows' standard search order already tries the app directory and system directories first | decided: append to `PATH` after existing entries |
| Should the 32-bit shim also be clippy-checked by the gate? | Yes — the x86 build is where pointer-width constants break; document the rustup target requirement | decided: `cargo clippy -p husk-registry --target i686-pc-windows-msvc --all-targets -- -D warnings` is a gate step |
