# Windows sandbox launcher — requirements

## Problem

Windows users who run installed applications such as browsers currently grant those applications
the full rights of the signed-in user: profile data, documents, credentials, the registry, devices,
and the network. A user needs to launch those same applications from one launcher, see them in
their own session, and keep each application's writable state separate without a virtual machine
or a second Windows installation. Management of the rules and sandbox data, and unlocking a
sandbox that has been hidden from input, must not be available to the application being confined.

## Users

| Who | What they need |
|---|---|
| Windows user | launch approved applications in an isolated or launcher-only profile, see status, terminate them, and unlock an AppLock lock with the sandbox administrator password |
| Administrator / manager | register executable families, choose isolation and identity modes, permit directories and network destinations, inspect and reset sandbox data, and change policy only after authenticating |
| Auditor | verify from process tokens, file ACLs, registry state, network state, and audit records that the sandbox boundary and identity rules hold |

## Requirements

### Profiles and launch modes

### R1 — Registration gate

WHEN a manager registers an application profile
THE SYSTEM SHALL require an executable path, an application identifier, at least one expected process name, an explicit launch mode, and, for isolated profiles, an explicit identity mode before the profile can be used.

### R2 — Explicit launch mode

THE SYSTEM SHALL require every profile to select exactly one launch mode: Isolated or Launcher-only.

### R3 — Launcher-only launch

WHILE a profile is in Launcher-only mode
THE SYSTEM SHALL start its application in the requesting user's interactive session, desktop, and working directory with that user's normal identity and without virtualizing or restricting it.

### R4 — Launcher-only disclosure and exclusions

WHILE a profile is in Launcher-only mode
THE SYSTEM SHALL label the profile "Not isolated" in every launcher surface and SHALL NOT virtualize, redirect, restrict, or clean up its filesystem, registry, network, IPC, or device access.

### R5 — Launcher-only tracking

WHEN a profile in Launcher-only mode is launched
THE SYSTEM SHALL record launch status and associate the process tree with the launcher for status display and termination.

### Identity and session

### R6 — Explicit identity mode

THE SYSTEM SHALL require every isolated profile to select exactly one identity mode: Dedicated user or Existing user.

### R7 — Dedicated sandbox identity

WHEN an isolated sandbox selects Dedicated user mode
THE SYSTEM SHALL create and persist one dedicated non-administrator Windows user and profile for that sandbox that is never shared with another sandbox.

### R8 — Existing user identity

WHILE an isolated sandbox selects Existing user mode
THE SYSTEM SHALL use the requesting user's Windows identity without creating a Windows user or separate Windows profile, and SHALL label the mode "Shared identity" with a warning that isolation is weaker than Dedicated user mode.

### R9 — Identity mode record

THE SYSTEM SHALL record the selected identity mode in the profile and in every launch record.

### R10 — Identity mode change

WHEN a manager changes the identity mode of an existing sandbox
THE SYSTEM SHALL require the sandbox administrator password and SHALL preserve existing sandbox data without migrating, merging, or deleting it.

### R11 — Selected identity at launch

WHEN an isolated launch succeeds
THE SYSTEM SHALL run the application under the Windows identity selected for its profile, in the requesting user's interactive session and intended desktop, and SHALL NOT use SYSTEM, a service account, an administrator account, or any unrelated user as the application identity.

### R12 — Request binding and fail-closed launch

WHEN an isolated launch is requested
THE SYSTEM SHALL bind the request to the requesting user's identity, the requesting user's active interactive session, and the selected profile; IF any of these cannot be validated, THEN THE SYSTEM SHALL refuse the launch without falling back to another identity, session, or mode.

### R13 — Environment and profile

WHEN an isolated process starts
THE SYSTEM SHALL load the selected identity's profile and set USERPROFILE, APPDATA, LOCALAPPDATA, TEMP, and TMP for that process and its children to the selected identity's or sandbox's redirected locations.

### R14 — Child inheritance

THE SYSTEM SHALL make every child process inherit the selected sandbox identity and all sandbox restrictions.

### Filesystem and sandbox storage

### R15 — Default readable locations

WHILE an isolated profile is running
THE SYSTEM SHALL allow read access to approved installed application directories, required Windows system libraries and runtimes, and explicitly permitted shared resources, and SHALL let installed applications be launched without reinstalling them.

### R16 — Default restricted locations

WHILE an isolated profile is running
THE SYSTEM SHALL deny access to the requesting user's AppData, Documents, Desktop, other users' personal directories, browser profiles and saved credentials, and other restricted Windows configuration paths unless an explicit permitted-resource rule allows read-only access.

### R17 — Write isolation and overlay

WHEN an isolated application writes to a filesystem location that the sandbox exposes as writable
THE SYSTEM SHALL store the change in that sandbox's storage so the host filesystem is unchanged, and SHALL expose the sandbox change over the original location to subsequent reads in that sandbox.

### R18 — OS-enforced filesystem boundary

THE SYSTEM SHALL enforce filesystem access and write restrictions through Windows security boundaries that remain effective when an application bypasses user-mode API interception.

### R19 — Per-sandbox storage isolation

THE SYSTEM SHALL keep each sandbox's writable storage isolated from every other sandbox and from unauthorized users by Windows security identifier, regardless of identity mode.

### R20 — Sandbox data reset and deletion

WHEN a manager resets or deletes sandbox data
THE SYSTEM SHALL require the sandbox administrator password, remove that sandbox's redirected filesystem and registry data, and, when requested in Dedicated user mode, remove the sandbox's Windows user and profile.

### R21 — Virtual filesystem management

WHEN a manager browses or changes the sandbox virtual filesystem
THE SYSTEM SHALL require the sandbox administrator password and SHALL confine every operation to that sandbox's storage.

### Registry isolation

### R22 — Registry write isolation

WHILE an isolated profile is running
THE SYSTEM SHALL keep its registry writes inside the selected identity's registry hive or the sandbox's virtual registry and SHALL NOT modify the requesting user's host registry.

### R23 — Registry mode by identity

WHEN Dedicated user mode is selected, THE SYSTEM SHALL use the dedicated user's own registry hive; WHEN Existing user mode is selected, THE SYSTEM SHALL use a per-sandbox virtual registry overlaid on reads of the user's registry.

### R24 — Registry cleanup

WHEN sandbox data is reset or deleted
THE SYSTEM SHALL delete or reset the sandbox's isolated registry data together with its filesystem data.

### Network and other policies

### R25 — Network policy

WHILE an isolated profile is running
THE SYSTEM SHALL apply that profile's network policy of Allow, Block, or Restrict to the sandbox and its child processes and SHALL NOT apply sandbox network restrictions in Launcher-only mode.

### R26 — IPC, device, and child-process policies

WHILE an isolated profile is running
THE SYSTEM SHALL apply its configured IPC, device, and child-process restrictions where Windows supports them, and SHALL inherit those restrictions into child processes.

### Process management and launch policy

### R27 — Password-free launch and termination

THE SYSTEM SHALL allow viewing configured applications, viewing their status, launching them, and terminating launcher-started applications without the sandbox administrator password in both launch modes.

### R28 — Launch record

WHEN the launcher starts an application
THE SYSTEM SHALL create a launch record containing the profile identifier, requesting user SID, session identifier, process identifier, start time, launch mode, identity mode, and AppLock idle timeout, and SHALL associate the process tree with that record.

### R29 — Tree termination

WHEN a launcher-managed process is terminated
THE SYSTEM SHALL terminate its child processes and update its status.

### R30 — Unauthorized process response

WHEN a process belonging to a registered or removed application profile appears without a matching active launcher launch record
THE SYSTEM SHALL log the event, attempt graceful termination, forcibly terminate the process tree when necessary, and show it as terminated as unauthorized; unrelated user and Windows processes SHALL be left alone.

### R31 — Profile-specific helpers

WHEN a helper process has a name different from the registered application name
THE SYSTEM SHALL treat it as authorized only when the active profile's helper rules allow it, and SHALL NOT terminate an already-authorized helper merely because its name differs.

### R32 — Application families and removals

WHEN a manager registers an application
THE SYSTEM SHALL authorize its executable and declared process family, SHALL require browsers and other multi-process applications to be registered explicitly, and SHALL treat system components as explicitly listed entries rather than an unrestricted category; WHEN an application is removed, THE SYSTEM SHALL disable launcher starts and treat any later launch outside the launcher as unauthorized.

### R33 — System components and powerful tools

THE SYSTEM SHALL permit explicitly listed Windows system components required for normal operation and SHALL NOT treat interpreters or administrative tools as system components; an interpreter or administrative tool SHALL be authorized only by an active launcher launch or explicit application registration, and SHALL be terminated outside a launch only when it belongs to such a registered or removed profile.

### R34 — Shell retained

THE SYSTEM SHALL keep Explorer, the taskbar, the Start menu, and the normal Windows desktop available and SHALL NOT replace the Windows shell.

### R35 — Best-effort disclosure

THE SYSTEM SHALL state in the launcher interface and documentation that unauthorized-launch detection is a best-effort, post-launch control and SHALL NOT present it as a complete parent-process security boundary.

### Access control and interface

### R36 — Management authentication

THE SYSTEM SHALL provide one launcher interface in which adding or removing applications, editing configurations, browsing or managing the virtual filesystem, configuring permitted directories, configuring network permissions, resetting sandbox data, changing identity mode, and modifying sandbox settings require the sandbox administrator password.

### R37 — Password protection

THE SYSTEM SHALL protect sandbox administration with a salted password hash or Windows credential store, SHALL never persist the plaintext password, and SHALL keep it independent of Windows accounts and UAC.

### R38 — Failed authentication

IF a sandbox administrator password check fails
THEN THE SYSTEM SHALL reject the action without changing state, display an error, rate-limit further attempts, and log the failure.

### R39 — Password change

WHEN a manager changes the sandbox administrator password
THE SYSTEM SHALL require the current password and persist only the new salted password verifier.

### AppLock

### R40 — AppLock configuration

THE SYSTEM SHALL let each isolated profile enable or disable AppLock and configure its idle timeout, with a default timeout of 5 minutes.

### R41 — Lock states

THE SYSTEM SHALL keep each isolated sandbox instance in exactly one of the Unlocked or Locked states; locking SHALL NOT terminate the application or require the sandbox administrator password, and unlocking SHALL require the sandbox administrator password.

### R42 — Locked input and visibility

WHILE a sandbox is Locked
THE SYSTEM SHALL prevent its application and child processes from receiving mouse or keyboard input, keep its windows hidden from the active display, and prevent access by key combinations while leaving the application running.

### R43 — Input isolation boundary

THE SYSTEM SHALL enforce input isolation through a Windows desktop security boundary, using overlays, window disabling, and message filtering only as supplementary measures and system-wide input blocking only as an emergency supplement.

### R44 — Lock screen and unlock

WHILE a sandbox is Locked
THE SYSTEM SHALL render the lock screen from the launcher outside the sandbox's control, require the sandbox administrator password to unlock, rate-limit and log failed unlock attempts, restore the sandbox desktop on success, and reset the idle timer.

### R45 — Idle auto-lock

WHEN AppLock is enabled and the idle timeout elapses while a sandbox is active and unlocked
THE SYSTEM SHALL lock that sandbox automatically without user action or a password and SHALL log the lock event with profile identifier, requesting user SID, session identifier, process identifier, idle duration, and timestamp.

### R46 — Idle measurement

THE SYSTEM SHALL measure idle time from the last mouse or keyboard input delivered while that sandbox was unlocked and active, and SHALL NOT count input to the launcher lock screen, password prompt, or tray interface as sandbox activity.

### R47 — Per-sandbox idle timers

THE SYSTEM SHALL keep idle timers separate per sandbox instance, pause a sandbox's timer while it is locked or inactive, reset it on unlock, and SHALL NOT lock other sandboxes when one locks.

### R48 — Locked-state guarantees

WHILE a sandbox is Locked
THE SYSTEM SHALL preserve its filesystem, registry, network, and process restrictions, deny input to its child processes, permit termination without the sandbox administrator password, and keep the sandbox locked if the requesting user's session is locked or disconnected until a valid unlock occurs.

### R49 — Crash recovery

IF the launcher crashes or restarts
THEN THE SYSTEM SHALL treat every affected sandbox as Locked until a valid unlock occurs.

### Security invariants

### R50 — No virtual machine

THE SYSTEM SHALL NOT require or create a virtual machine or a separate Windows installation.

### R51 — Fail closed

WHEN any launcher operation cannot satisfy the selected identity, session, or sandbox policy
THEN THE SYSTEM SHALL fail closed, leave the host unchanged, and report the failure rather than run the application outside the policy.

### R52 — Security audit log

THE SYSTEM SHALL log launches, terminations, unauthorized terminations, authentication failures, sandbox configuration changes, cleanups, lock events, and unlocks with timestamp, actor, profile, session, and result, without logging passwords or file contents.

## Non-goals

| Not doing | Because |
|---|---|
| Replacing Explorer, the taskbar, or the Start menu | the launcher is an entry point, not a shell replacement; the user keeps normal Windows |
| Virtual machines or a separate Windows installation | explicitly excluded; applications stay on the installed Windows |
| A kernel filesystem filter or API-hook-only confinement | the filesystem boundary must be a Windows security boundary; hooks do not survive bypass |
| A guarantee that an unapproved process never starts | monitoring is post-launch and best-effort, stated in the interface and docs |
| Protection from a malicious host administrator | an administrator can alter the OS, service, config, and audit files; the password is an application-level gate |
| Writable shared host directories | sharing a host directory read-write would break write isolation; permitted shared resources are read-only |
| Multiple concurrent instances of one profile | one profile is one sandbox and one process tree; launching a running profile focuses it |
| Multiple launcher owner accounts on one Windows installation | the installer designates one owner SID; multi-user ownership is a separate feature |
| Network content inspection or per-URL filtering | the network policy is allow, block, or restrict to endpoints, not a proxy or DLP engine |
| Localization | this repository has no locale layer; all strings are English |
| Password recovery | a forgotten sandbox password is reset by an elevated administrator through service configuration; no backdoor |

## Open questions

| Question | Recommended answer | Decision |
|---|---|---|
| What does Restrict mean for network access? | loopback plus explicitly configured remote endpoints only | decided: Restrict allows loopback and listed protocol/address/port endpoints; all other network traffic is blocked |
| Should AppLock be enabled by default for isolated profiles? | yes, 300 seconds, editable per profile | decided: enabled by default for isolated profiles; launcher-only profiles have no AppLock |
| Is a separate window station used for the sandbox desktop? | no; Windows only displays desktops on the interactive window station | decided: per-sandbox desktop on WinSta0, ACL-isolated; a non-interactive window station cannot display or receive input |
| How is filesystem virtualization implemented? | Windows AppContainer virtualization plus ACLs and per-sandbox storage | decided: no USVFS (GPL-3.0 and hook-only) and no custom file hook; AppContainer is the boundary |
| Which UI stack? | native Win32 controls in Rust | decided: no webview; one native launcher window plus lock screen |
| Which Windows versions? | Windows 10 22H2 x64 and Windows 11 x64 | decided: x64 only; AppContainer, WFP, desktops, and job objects are required |
| Where is configuration stored? | one JSON store under ProgramData | decided: JSON only, no TOML and no database |
| Can one sandbox run twice? | no | decided: one running instance per profile; a second launch focuses the existing instance |
| What happens to existing data after an identity-mode change? | kept in place and reassigned on the next launch, never migrated | decided: data is preserved and not converted; the manager sees a restart-required note |
