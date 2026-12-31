# Application compatibility: architecture and runtime dependencies — design

## Scope

Three file-disjoint lanes:

- **Lane A — `src/sandbox.rs`:** PE delay-import parsing and transitive protected dependency
  detection.
- **Lane B — shim crate + packaging:** make `husk-registry` build and work as a 32-bit DLL with
  architecture-matched child injection; build, embed, install and gate-check `husk_registry_x86.dll`.
- **Lane C — `src/launcher.rs`:** select the launch shim by executable architecture, union detected
  runtime DLLs with the profile list at launch, put the staged DLL directory on the process `PATH`,
  and use cross-bitness injection for 32-bit launches.

Lanes A and B run in parallel; Lane C declares both as dependencies because it consumes A's
`detect_protected_runtime_dlls` result and B's shim file names. The contracts below are fixed so
each lane compiles and passes its own verification alone.

## The invariant checklist

### Placement

- `src/sandbox.rs`: owns PE inspection (`parse_pe_info`, `PeInfo`), the ACL probe
  (`file_allows_appcontainer_read`), and detection (`detect_protected_runtime_dlls`). Staging
  (`stage_runtime_dlls`) is unchanged.
- `crates/husk-registry/src/lib.rs`: owns the injected shim, synthetic handle encoding, and child
  process shim injection (`inject_shim_into_child`, `finish_child_process`).
- `src/launcher.rs`: owns `launch_isolated` (environment, staging call, shim injection) and all
  Win32 process creation for isolated launches.
- `installer/src/main.rs`, `scripts/build-installer.sh`, `scripts/check_gate.sh`,
  `docs/development.md`: packaging, build, gate, toolchain documentation.
- No new modules, files, crates, or dependencies. `detour`/`windows-sys` features already present
  are enough; `IsWow64Process` lives in the shim's existing `Win32_System_Threading` feature.

### Authorization and access

- No new entry points. Launch still fails closed with `policy_failed`/`identity_failed`; no shim or
  permission change. No host ACL or registry key is modified.
- Staged runtime files remain per-sandbox copies in the package root (`.husk-runtime\dlls`), covered
  by the existing package-storage ACL and Low-integrity label.

### Data

- No schema or migration change. `Profile.runtime_dlls` stays the operator's explicit list and stays
  validated by the existing `validate_runtime_dlls` at profile save and launch.
- Detection results are computed in memory per launch; they are not written to `config.json`.
- No retention or sweep involvement.

### API

- No endpoint, request, or response shape changes. Existing `runtime_dlls` array in the application
  JSON is unchanged.
- Error envelope unchanged; the existing missing-shim `policy_failed` message becomes
  `<shim file name> is missing; isolated launch fails closed` (for example
  `husk_registry_x86.dll is missing; isolated launch fails closed`).

### Events / realtime

Not touched. Launch status and the debug log lines are unchanged except for the shim name in the
missing-shim error.

### Interface / screen

- No new screen, control, or dialog. The application form's runtime DLL text box keeps calling
  `detect_protected_runtime_dlls`; its prefill now contains the closure from R4 without UI edits.
- New/changed visible strings:

| Key (source language) | Translation |
|---|---|
| `<shim file name> is missing; isolated launch fails closed` (replaces a fixed `husk_registry.dll` message) | none — English only, like the rest of the launcher |

- No style-token or theme work; no colors.

### Style

Not touched; no UI styling changes.

### Lean (ponytail)

- Reuse the existing PE parser, ACL probe, staging pipeline, shim redirection map, and launcher
  environment merge. No new dependency, no new crate, no config option.
- Accepted shortcuts (each gets a `shortcut:` comment in code where the limit lives):
  - dependency walking is static (no runtime module-load tracing) and scans at most 4096 PE files
    in the install tree; upgrade to shim-reported load failures if an app ships a protected DLL
    reachable only dynamically;
  - readable Windows system DLLs are not recursively walked (their own imports are assumed
    readable); recurse there only if a real app shows a protected System32 dependency behind a
    readable DLL;
  - staged DLL files whose base name collided are prefixed (`1-name.dll`) and therefore not
    discoverable by name through the search path; upgrade only if a real app hits a collision.
- Not built: HKLM virtualization, ProgramData redirection, loopback/pipe/COM capability grants,
  compatibility event log/UI, ARM64. Failures keep failing closed.

### Repository invariants

- Rust 2024, `windows-sys` only; no new third-party dependency.
- Windows compatibility: no registry/OS-file/ACL edits to make an app pass; no host-specific
  workarounds. The 32-bit shim must work on any x64 Windows install.
- `bash scripts/check_gate.sh` remains the single green definition; the x86 shim clippy step is
  added to it and the rustup target added to `docs/development.md`.
- No `TODO`, no dead-code suppression, no underscore variables; warnings are errors.
- Fail closed: an uninjectable process is never resumed or left running.

## Contracts

### Shim file names (install directory)

| File | Architecture | Built from |
|---|---|---|
| `husk_registry.dll` | x86_64 | `cargo build --release --workspace` (existing) |
| `husk_registry_x86.dll` | i686 | `cargo build --release -p husk-registry --target i686-pc-windows-msvc`, embedded from `target/i686-pc-windows-msvc/release/husk_registry.dll` |

Both files sit beside `husk.exe` / `huskd.exe` in the installation directory and are updated and
removed together with the other installed files.

### Launch shim selection (launcher)

- After process creation, call `IsWow64Process` on the created suspended process:
  `true` selects `husk_registry_x86.dll`, `false` selects `husk_registry.dll`. The file's COFF
  machine is not authoritative: a .NET AnyCPU (`ILONLY`, not `32BITREQUIRED`) PE32 image carries
  an i386 header but starts as a 64-bit process on x64 Windows. A failed `IsWow64Process` call
  fails closed.
- Target bitness for injection follows the same result. Same-bitness injection keeps today's
  method (remote `LoadLibraryW` address from the injector's own `kernel32.dll`). Cross-bitness
  injection (x64 launcher → x86 target) resolves `LoadLibraryW` inside the target, then calls it
  with the UTF-16 shim path.
- The missing-shim message names the selected file.

### Child shim selection and injection (shim)

- After the suspended child is created, `IsWow64Process(child, &wow64) != 0 && wow64 != 0` means a
  32-bit child on this x64 Windows host; otherwise the child is 64-bit.
- Child shim name: 32-bit child → `husk_registry_x86.dll`; 64-bit child → `husk_registry.dll`,
  resolved relative to the directory of the currently loaded shim module (`shim_module_path`).
- Same-bitness child injection keeps today's direct `LoadLibraryW` path. Cross-bitness injection
  by a 64-bit shim into a 32-bit child resolves `LoadLibraryW` inside the child (after a one-byte
  `ret` loader-init thread for a suspended target), then calls it with the chosen shim path.
  Failure to load terminates the child and makes the parent's create call fail (existing
  `finish_child_process` fail-closed behavior). A 32-bit shim cannot create a thread in a 64-bit
  child; that child is terminated and the create fails closed (R3); lifting this needs a 64-bit
  helper process and is not in scope.
- Synthetic handle encoding must be pointer-width independent:
  - tag is the top 16 bits: registry `0x4855`, find handle `0x4857`;
  - id occupies the remaining bits (`usize::MAX >> 16`);
  - constants derive from `usize::BITS` so 64-bit values are numerically identical to today and an
    x86 build compiles without overflow (`usize` literals of 48 bits or more are forbidden).

### Dependency closure (sandbox detection)

- `PeInfo` gains `delay_imports: Vec<String>`. `parse_pe_info` reads the delay-import directory
  (optional header data directory index 13): 32-byte descriptors, name at offset 4, RVA form when
  `grAttrs & 1 != 0`, VA form minus the optional-header image base otherwise; stop at the all-zero
  descriptor; cap 4096 descriptors and 256 name bytes.
- Detection is an internal pure function taking the executable path and an `allows_read` predicate
  (so tests use a fake predicate, not host ACLs):
  1. Parse the executable. If unreadable, return empty (today's behavior).
  2. Module search order for an import name: executable's parent directory, then the system
     directory matching the image machine (`SysWOW64` for `0x14c`, otherwise `System32`), then the
     Windows directory; try the name as-is and with `.dll` appended when it has no extension.
     Skip names with path separators, and unnamed/zero entries.
  3. Worklist: the executable; every `.exe`/`.dll` in the executable's parent directory tree
     (sorted deterministically, symlinks/reparse points skipped, at most 4096 files); every
     `.exe`/`.dll` in the CLR runtime directory when `clr_version` is present (existing behavior —
     add one without a read ACE and parse its imports too).
  4. For each parsed image, every static and delay import name is resolved through the search
     order. A resolved file that fails `allows_read` is added to the result and to the worklist
     (so its own imports are parsed). A readable file outside the executable tree and not from the
     CLR directory is not recursed.
  5. Return canonical absolute paths, sorted and deduplicated case-insensitively — same shape as
     today's `detect_protected_runtime_dlls`.
- `detect_protected_runtime_dlls(executable)` keeps its exact signature and calls the closure with
  `file_allows_appcontainer_read`.

### Launch-time staging and search path (launcher)

- Before `stage_runtime_dlls`, `launch_isolated` computes
  `detect_protected_runtime_dlls(&profile.executable)` and appends every result not already in the
  profile list (case-insensitive compare, preserving profile order first) to the list passed to
  `stage_runtime_dlls`. Failures to read/parse the executable simply yield no detected entries;
  explicit profile entries still stage and validate as today.
- When staging produced a map, the process environment gets the staged directory
  `package_root\.husk-runtime\dlls` appended to its `PATH` value (existing `PATH` entries keep
  their order; separator `;`; no duplicate append; a missing `PATH` entry is created with just the
  staged directory). The merged environment block is what `CreateProcessAsUser` receives, so
  children inherit it. Other environment overrides are unchanged.

## Requirement traceability

| Requirement | Design section |
|---|---|
| R1 | Launch shim selection (launcher), Shim file names |
| R2 | Child shim selection and injection (shim) |
| R3 | Launch shim selection (launcher), Child shim selection and injection (shim), Risks and rollback |
| R4 | Dependency closure (sandbox detection) |
| R5 | Launch-time staging and search path (launcher) |
| R6 | Launch-time staging and search path (launcher) |
| R7 | Shim file names, packaging task in `tasks.md` |

## Decisions

| Decision | Chosen | Rejected | Because |
|---|---|---|---|
| Where launch detection happens | `launch_isolated` in `src/launcher.rs`, unioned with profile list | persisting detected paths into `Profile.runtime_dlls` | app updates change imports; config must not mutate on launch |
| Staged DLL resolution | append staged dir to process `PATH` | `SetDllDirectoryW` in shim init, per-file loader hooks | PATH applies before loader work, is inherited by children, and needs no extra shim hook; standard search order keeps app/system dirs first |
| 32-bit child injection | resolve `LoadLibraryW` inside the target for cross-bitness injection | patching/hacking WOW64 state or shipping a 32-bit host binary | must work from the x64 `huskd` and from either shim bitness; no extra executable to install and update |
| Shim architecture selection | `IsWow64Process` of the created process / of the child | PE machine of the executable, or try-load both shims and keep whichever succeeds | deterministic, one attempt, clear error naming the expected file; the PE machine misreads .NET AnyCPU PE32 images as 32-bit on x64 |
| Synthetic handles on x86 | width-derived tag/ID constants | 32-bit-only handle encoding | one code path, 64-bit values stay numerically identical |
| Dependency closure scope | static + delay imports of install-tree images and protected files | tracing runtime loads through shim logging | static closure closes the known gap with no runtime hook; runtime tracing is a bigger feature |
| Where detection runs in tests | predicate-injected internal helper | testing against real host system ACLs | deterministic tests on any Windows machine |
| Cross-bitness injection verification | pure helper unit tests plus a manual 32-bit launch hand-check | a cargo test that spawns a suspended `SysWOW64\cmd.exe` and injects into it | Windows Defender quarantined the test binary as process injection (2026-12-31); automated tests must never spawn-and-inject |

## Risks and rollback

- **Cross-bitness injection fails under real apps** (e.g. process mitigation policies such as ACG
  or child created in a protected way). Consequence: launch fails closed with the existing
  "failed to load" error; the app can be moved to Launcher-only explicitly. Rollback: revert the
  launcher/shim commits; no data or config migration exists.
- **Dependency closure misses a dynamic load.** Consequence: same failure as today (missing DLL at
  startup). Detection is capped and static; the debug log and error message still identify the
  launch failure. Upgrade path is the `shortcut:` comments.
- **Static install-tree scan cost on huge apps.** Consequence: slower launch (bounded by 4096 PE
  header/import reads, milliseconds to low hundreds of ms). Mitigation: cap, deterministic order,
  parse only PE files (`MZ`/`PE\0\0` check); recorded as a shortcut.
- **x86 shim hooks behave differently under `detour` on 32-bit.** Consequence: `install_hooks`
  fails → shim `DllMain` returns 0 → launch fails closed with "failed to load". The x86 build is
  clippy-checked in the gate; live 32-bit app verification is a documented hand-check because
  elevated isolation is required.
- **Cross-bitness loader initialization runs the target's static-import initialization before the
  shim is loaded** (a one-byte `ret` thread completes loader initialization; the target's
  application code does not run). Consequence: hooks cover the process after injection, not
  static-import DLL initialization. Rollback: revert the shim/launcher commits.
- **Automated tests must not inject into other processes.** Consequence: a cargo test that spawned
  `SysWOW64\cmd.exe` and injected a DLL was quarantined by Windows Defender as suspicious behavior.
  Mitigation: unit tests cover pure helpers (architecture selection, PE/export parsing, union, PATH);
  cross-bitness injection is verified by a manual 32-bit launch hand-check recorded in the execution
  log, never by a test that spawns and injects a process.
- **Installation update leaves an old/missing x86 shim.** Consequence: 32-bit launches fail with
  `<file> is missing; isolated launch fails closed`; the installer installs, updates, and removes
  both files together.
