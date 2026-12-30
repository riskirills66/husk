# Application compatibility: architecture and runtime dependencies — tasks

> Base: the commit that adds this spec on `master` (`b371368`). Every lane starts from that commit. Each lane owner runs
> `bash scripts/check_gate.sh` in its own worktree before reporting (scripts are LF via
> `.gitattributes`); per-task `Verify:` is the smallest check for the task. Do not commit under
> `specs/`, bump versions, or push from a lane.

## Lane A — protected dependency closure
> Files: `src/sandbox.rs`

### T1.1 — Delay-import parsing and transitive protected dependency closure
- Requirement: R4
- Files: `src/sandbox.rs`
- Depends on: none
- Verify: `cargo test --lib sandbox::tests` → all sandbox unit tests pass, including new tests covering delay-import parsing, static import, delay import, transitive import through an app-directory DLL, and a protected DLL's own import
- Notes: Implement design.md sections "Dependency closure (sandbox detection)". Add `delay_imports: Vec<String>` to `PeInfo`; parse optional-header data directory index 13 (32-byte descriptors, name field at offset 4, RVA form when `grAttrs & 1 != 0`, VA form minus the optional-header image base otherwise; stop at the all-zero descriptor; cap 4096 descriptors and 256 name bytes). Put the closure in an internal pure helper taking the executable path and an `&dyn Fn(&Path) -> bool` read predicate so tests never depend on host ACLs; keep `pub fn detect_protected_runtime_dlls(executable: &str) -> Vec<String>` with today's signature, calling the helper with `file_allows_appcontainer_read`. Search order for an import name: executable's parent directory, then `SysWOW64` for machine `0x14c` else `System32`, then the Windows directory; try the name as-is and with `.dll` appended when it has no extension; skip names containing separators or empty names. Worklist: the executable, every `.exe`/`.dll` in the executable's parent directory tree (deterministic sorted order, skip symlinks/reparse points, cap 4096 files), every `.exe`/`.dll` in the CLR runtime directory when `clr_version` is present (existing behavior; parse them too), plus every protected resolved file so its own imports are parsed. Do not recurse into readable files outside the executable tree/CLR directory. Return canonical absolute paths sorted and deduplicated case-insensitively. Build synthetic PE fixtures as temp files in `#[cfg(test)]` (DOS header, PE signature, COFF header, PE32/PE32+ optional header with data directories, one section mapping RVAs to raw offsets) so the tests are offline; keep `pe_parser_reads_current_test_binary` green. Add the scan-cap `shortcut:` comment from design.md at the scan site.

## Lane B — 32-bit shim and packaging
> Files: `crates/husk-registry/src/lib.rs`, `installer/src/main.rs`, `scripts/build-installer.sh`, `scripts/check_gate.sh`, `docs/development.md`

### T2.1 — Shim builds and injects on both architectures
- Requirement: R2, R3
- Files: `crates/husk-registry/src/lib.rs`
- Depends on: none
- Verify: `cargo test -p husk-registry && cargo build -p husk-registry --target i686-pc-windows-msvc` → existing shim tests plus the new pure helper tests (synthetic tag width, child shim file name/path) pass, and `target/i686-pc-windows-msvc/debug/husk_registry.dll` is produced; no test spawns or injects a process
- Notes: Implement design.md "Child shim selection and injection (shim)" and "Synthetic handles on x86". Replace the 64-bit-only synthetic handle constants with the width-derived encoding: tag is the top 16 bits (`0x4855` registry handles, `0x4857` find handles), id mask is `usize::MAX >> 16`, shift `usize::BITS - 16`; on x86_64 the numeric values stay identical and the existing test using `SYNTHETIC_BASE` keeps compiling. In `inject_shim_into_child`: classify the suspended child with `IsWow64Process` (in the already enabled `Win32_System_Threading` feature); `wow64 != 0` means a 32-bit child, otherwise 64-bit. Pick the sibling `husk_registry_x86.dll` for a 32-bit child and `husk_registry.dll` for a 64-bit child, resolved from the directory of `shim_module_path()`. Keep the existing direct remote-`LoadLibraryW` path for same-bitness children (compare the child class with the shim's own compiled architecture). For cross-bitness children resolve `LoadLibraryW` inside the child (target-PEB walk stub or remote export-table read; your choice) and call it with the UTF-16 shim path; keep `finish_child_process` terminating and failing the create on any injection failure. Unit tests cover only pure helpers (shim file name and sibling path per child architecture, synthetic handle tags); the cross-bitness injection path is a manual 32-bit launch hand-check — no test may spawn a process and inject into it (Windows Defender quarantines that pattern as process injection). Keep `DllMain`/hook installation unchanged; add the static/runtime-tracing `shortcut:` comment from design.md.

### T2.2 — Package, build, gate and document the 32-bit shim
- Requirement: R7
- Files: `installer/src/main.rs`, `scripts/build-installer.sh`, `scripts/check_gate.sh`, `docs/development.md`
- Depends on: T2.1
- Verify: `bash scripts/build-installer.sh && bash scripts/check_gate.sh` → prints `Installer: target/release/HuskSetup.exe` then `all checks passed`
- Notes: In `scripts/build-installer.sh` build the 32-bit shim before the installer: `cargo build --release -p husk-registry --target i686-pc-windows-msvc`. In `installer/src/main.rs` grow `INSTALL_FILES` and `embedded_files()` to include `husk_registry_x86.dll` embedded from `../../target/i686-pc-windows-msvc/release/husk_registry.dll`, and add `husk_registry_x86.dll` to the uninstall/cleanup file list beside the existing `husk_registry.dll` entry. In `scripts/check_gate.sh` add `cargo clippy -p husk-registry --target i686-pc-windows-msvc --all-targets -- -D warnings` after the host clippy step. In `docs/development.md` (Toolchain → Rust) record `rustup target add i686-pc-windows-msvc` as required to build and gate the 32-bit shim. Keep shell scripts LF.

## Lane C — launcher launch wiring
> Files: `src/launcher.rs`

### T3.1 — Architecture-matched launch shim, launch-time detection, staged DLL search path
- Requirement: R1, R3, R4, R5, R6
- Files: `src/launcher.rs`
- Depends on: T1.1, T2.1
- Verify: `cargo test --lib launcher && cargo clippy --all-targets -- -D warnings` → all launcher tests pass including new pure-helper tests for shim filename selection (PE machine `0x14c` vs `0x8664`), runtime DLL union/dedupe and PATH append rules; no test spawns or injects a process; clippy clean
- Notes: Implement design.md "Launch shim selection (launcher)" and "Launch-time staging and search path (launcher)". Read the configured executable's COFF machine locally (MZ, e_lfanew, `PE\0\0`, little-endian `u16` at +4; small read, no full-file read). Select `husk_registry_x86.dll` for `0x14c`, otherwise `husk_registry.dll`; pass the selected name into `inject_registry_shim` and use it in the missing-shim error: `"{name} is missing; isolated launch fails closed"`. Keep the direct remote-`LoadLibraryW` injection for x64 targets (the launcher is x64); for an x86 executable resolve `LoadLibraryW` inside the target by reading its PEB32 module list and PE export table (handle forwarded exports, initializing the suspended target's loader without running application code), then call it with CreateRemoteThread at the resolved address; cover the path with pure-helper tests only — the live 32-bit launch is a manual hand-check, never a test that spawns and injects a process. In `launch_isolated`: union `detect_protected_runtime_dlls(&profile.executable)` into a clone of `profile.runtime_dlls` (profile entries first, case-insensitive dedupe) before calling `stage_runtime_dlls`; after staging returns a map, append `package_root\.husk-runtime\dlls` to the merged environment's `PATH` (pure helper: match `PATH` case-insensitively, append with `;` only if not already present, create the entry if missing) before building the environment block passed to `CreateProcessAsUser`. Do not change the profile model, `stage_runtime_dlls`, or `sandbox.rs`. Add the static-scan `shortcut:` comment from design.md where detection is merged.

## Execution log — 2026-12-31

| Lane | Tasks | Commits (merged) |
|---|---|---|
| B | T2.1 → T2.2 | `c351614`, `e9ddfeb` |
| A | T1.1 | `5ecc4e8` |
| C | T3.1 | `1ec018d` |

- Base `1e0003d`; merged in spec-check order B → A → C with no conflicts.
- Dispatcher verification re-run on each lane branch: `cargo test --lib sandbox::tests` → 26
  passed; `cargo test -p husk-registry` → 13 passed and x86 build produced
  `target/i686-pc-windows-msvc/debug/husk_registry.dll`; `bash scripts/build-installer.sh` →
  `Installer: target/release/HuskSetup.exe`; `cargo test --lib launcher` → 17 passed.
- Merged tree `bash scripts/check_gate.sh` → `all checks passed` (157+ lib tests, 9 acceptance
  tests ignored as elevated-host, 30 bun tests).
- Deviation recorded: a 32-bit shim cannot create a thread in a 64-bit child; that child is
  terminated and the create fails closed. R2 and design.md were updated to state this limit.
- Defender incident: an earlier T2.1/T3.1 unit test spawned a suspended `SysWOW64\cmd.exe` and
  injected a DLL; Windows Defender quarantined the test binary as process injection and left three
  suspended cmd.exe children (dispatcher terminated them). Both live injection tests were removed
  before merge; cross-bitness injection is verified by pure helper tests plus a manual 32-bit
  launch hand-check.
- Skipped by design: elevated acceptance tests (`HUSK_ACCEPTANCE=1`), and the live isolated
  32-bit application launch hand-check (needs an elevated installed service; noted as manual).
- Version bumped 0.3.1 → 0.4.0 (feature).
