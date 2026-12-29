# Virtual filesystem browser and embedded text editor — requirements

## Problem

Managers of isolated profiles can list sandbox storage only by typing a relative path and can
import or delete files, but they cannot walk directories and cannot view or edit environment or
configuration files stored inside a sandbox. The browser must work for both identity modes
(Dedicated user and Shared identity) and stay behind the sandbox administrator password, and a
simple editor must be available inside Husk so no external host application is started.

## Users

| Who | What they need |
|---|---|
| Windows user / manager | browse the virtual filesystem of an isolated profile in either identity mode, after authenticating as sandbox administrator, and edit UTF-8 environment/config files in an embedded editor |
| Auditor | verify that browsing and editing require an administrator grant, remain confined to sandbox storage, never modify host files, and never record file contents in the audit log |

## Requirements

### R1 — Mode-aware virtual filesystem browsing

WHEN a manager opens the virtual filesystem for an isolated profile using either Dedicated user
or Shared identity
THE SYSTEM SHALL display that sandbox's storage entries, the current relative path, and the
profile's identity label.

### R2 — Administrator password gate

WHEN a manager requests any virtual filesystem read or management operation, including listing,
reading, saving, importing, or deleting
THE SYSTEM SHALL require a valid sandbox administrator authentication grant and SHALL refuse the
operation without changing state when the grant is absent or expired.

### R3 — Directory navigation

WHEN a manager selects a directory entry or chooses Up in the virtual filesystem browser
THE SYSTEM SHALL update the current relative path to that child or parent directory and display
its entries, and SHALL keep navigation confined to the sandbox root.

### R4 — Path confinement

WHEN a manager requests a virtual filesystem path for listing, reading, or writing
THE SYSTEM SHALL resolve it only inside that sandbox's storage root and SHALL reject absolute,
drive-qualified, UNC, parent-traversal, reparse-point, and outside-root paths without changing
any file.

### R5 — Open text files in the embedded editor

WHEN a manager opens a regular UTF-8 text file inside the sandbox storage
THE SYSTEM SHALL show its contents in an editor embedded in the Husk launcher without starting
or requiring an external editor process.

### R6 — Save edits

WHEN a manager saves edited content in the embedded editor
THE SYSTEM SHALL replace only the selected sandbox file with that UTF-8 content, and SHALL keep
the original file unchanged if the save fails.

### R7 — Reject non-editable files

IF a selected file is not valid UTF-8 text, contains NUL bytes, exceeds the editing size limit, or
is a directory
THEN THE SYSTEM SHALL refuse to open it in the editor, show a clear error, and leave the file
unchanged.

### R8 — Discard confirmation

WHEN a manager cancels or closes the embedded editor after changing the content
THE SYSTEM SHALL ask for confirmation before discarding the changes.

### R9 — Failed save keeps the editor open

IF a save fails in the embedded editor
THEN THE SYSTEM SHALL keep the editor open with the edited content and display the error.

### R10 — Edit audit

WHEN a manager saves a file through the embedded editor
THE SYSTEM SHALL record a management audit event with the profile identifier and relative path
and result, and SHALL NOT record the file contents.

### R11 — Uninitialized sandbox storage

IF the selected isolated profile has no initialized sandbox storage yet
THEN THE SYSTEM SHALL tell the manager to launch the application before browsing, and SHALL NOT
create or modify storage.

## Non-goals

| Not doing | Because |
|---|---|
| Editing binary files, files larger than the editing limit, or encoding conversion | the embedded editor is for small UTF-8 environment and configuration files |
| Launching `notepad.exe` or another external editor | the request requires an editor embedded in Husk, and an external process would leave the sandbox trust boundary |
| Creating empty files or folders, renaming, or moving entries in this change | existing Import creates files; creation UI is separate scope |
| Syntax highlighting, tabs, undo history, or byte-exact preservation of LF-only line endings | a simple multiline editor is sufficient for env/conf files; upgrade only if a profile needs it |
| Editing the sandbox registry hive through this browser | registry management is separate from the virtual filesystem |

## Open questions

| Question | Recommended answer | Decision |
|---|---|---|
| What is the largest editable file? | 128 KiB of UTF-8 text | decided: 128 KiB UTF-8 only; worst-case JSON escaping stays below the 1 MiB IPC frame cap |
| Can the editor create a new blank file? | No; place it with Import first | decided: no new-file action |
| Must LF-only files stay LF-only after saving? | No; the native multiline edit control may normalize line endings to CRLF | decided: no byte-exact line-ending guarantee |
