# Architecture

## Process layout

- **`SudoletService.exe`** runs as `LocalSystem` under the `Sudolet` service
  name. It owns the local Administrators group membership changes, the encrypted
  user list/expiry timer, session-change handling, and process logging. Process
  ETW/correlation and telemetry health live in `Service/Telemetry/` and
  `Sudolet.Uac/Telemetry/`; telemetry health contains names and counts only.
- **`SudoletUI.exe`** runs as the interactive standard user. It never performs
  privileged work itself. It talks to the service over a local named pipe.
- **`Sudolet.UI.Core`** contains the view-model and adapter interfaces and has no
  Windows dependencies, so it is unit-tested on Linux CI.

## Named-pipe IPC

The pipe name is `Sudolet.AdminGroup`. The transport is newline-delimited JSON
with a version field (`v: 1`) and error codes; exception text is never returned
to the client.

Server (`AdminGroupPipeServer`):
- Creates up to 16 instances, four pre-armed. The first instance uses
  `PipeOptions.FirstPipeInstance`; the service fails to start if the name is
  already squatted.
- DACL grants `SYSTEM` and `BUILTIN\Administrators` full control and
  `NT AUTHORITY\INTERACTIVE` only `ReadData`, `WriteData`, `ReadAttributes`,
  `ReadPermissions`, and `Synchronize` (no instance creation). The client asks
  for exactly those rights so a standard user can open the pipe.
- Reads at most 4096 bytes per request with a 2-second timeout; writes at most a
  bounded response.
- Captures the client identity while impersonating (`ImpersonateNamedPipeClient`),
  copies the SID, name, and group SIDs into an immutable `UserIdentitySnapshot`,
  and calls `RevertToSelf`. `RevertToSelf` failure terminates the process
  (`Environment.FailFast`) instead of continuing with a borrower token.
- Captures all token groups (including deny-only groups) from the impersonation
  token, records whether the token is restricted (`IsTokenRestricted`), and
  rejects non-interactive, remote-interactive (`S-1-5-14`), and restricted
  tokens.
- Dispatches all work after reversion, as `SYSTEM`, using the captured snapshot
  for authorization and the local Administrators group change. The session is
  derived from the authenticated token, not from a client-supplied session ID.
- Allowed methods: `AddUserToAdministratorsGroup` (with a reason validated
  against policy in the service), `RemoveUserFromAdministratorsGroup` (accepts
  only `UserRequest` and only removes tracked users), `UserIsInList`,
  `UserIsAuthorizedLocally`. Add returns an `ElevationStatus`
  (`Granted`, `AlreadyAdmin`, `Denied`, `Failed`, `ReasonRequired`).
- Granting the same user twice is serialized under one store lock: an existing
  tracked user keeps the earlier expiry, an untracked direct administrator is
  reported as `AlreadyAdmin` without being claimed, and a failed group add rolls
  back only the entry created by that call.
- Failed pipe startup leaves the failed server instance disposed cleanly; the
  service retries pipe startup in the background while the expiry timer runs.

Client (`AdminGroupClient`):
- Connects with a 3-second timeout using exact pipe access rights and
  `PipeOptions.Asynchronous` (45-second request timeout).
- Verifies that the pipe owner is `NT AUTHORITY\SYSTEM`
  (`SystemPipeOwnerVerifier`), which a standard user cannot spoof via pipe
  squatting. Tests can inject `IServerVerifier`.
- Reads a bounded response and surfaces only structured error codes.

## Launcher flow (`--run`)

`SudoletUI.exe --run <path> [args...]` is parsed by `CommandLineParser` in
`Sudolet.UI.Core` and validated by `TargetPathValidator` in `Sudolet.Targeting`
(local rooted drive path only; rejects UNC/device paths, alternate data streams,
relative segments, wildcards, and extensions other than `.exe`, `.msi`, `.bat`,
`.cmd`). The UI builds a `LaunchRequest` with an argument list.

`ElevationViewModel` receives the pending request and an `ILauncher`. It prompts
for reason/authentication and requests elevation through the normal pipe path.
It only launches when the service returns `Granted` or `AlreadyAdmin`; `Denied`,
`ReasonRequired`, and `Failed` never launch. On a successful grant the window
closes after launch. On UAC cancellation (Win32 error 1223) the error is shown
and the grant is left to expire; a failed launch shows an error.

`ShellLauncher` builds a `runas` command via `LaunchCommandBuilder`: `.exe`
directly, `.msi` through `msiexec.exe /i`, and `.bat`/`.cmd` through
`cmd.exe /d /s /c`. `cmd.exe`/`msiexec.exe` paths come from
`Environment.SystemDirectory` (not `ComSpec`/`SystemRoot`). To avoid `cmd`
injection ("BatBadBut"-class issues), batch targets reject `%`/`!` in the path
and batch arguments containing `" % ! ^ & | < > ( )` or control characters.
The UI displays the full resolved command (`LaunchCommandBuilder.Describe`) and
auto-starts only when a reason or authentication prompt is configured; otherwise
the user must click Launch. The UI passes the main window handle to
`ShellExecuteEx` so the UAC prompt is owned.

`packaging/Register-SudoletShellVerbs.ps1` registers per-type "Run with Sudolet"
verbs for `.exe`, `.msi`, `.bat`, and `.cmd` (and unregisters with `-Uninstall`)
until the MSI owns this. The launcher runs in the unprivileged UI process.
Before requesting the grant, the UI queues the target path to the service's
`AuditLaunchTarget` pipe method asynchronously/concurrently and does not await
it, so a slow or unavailable audit service cannot delay or fail grant/launch;
audit may be incomplete if the UI exits or the service is unavailable. The
service validates the captured interactive local caller and local authorization
policy before any file inspection or audit write, then applies in-memory rate
limits (10 requests/minute per caller SID, 30/minute global, 256 tracked callers;
SID keys are never logged). Inspection runs on a bounded worker pool (4
concurrent, 5 s timeout): the worker duplicates the client pipe handle,
impersonates the caller only to validate and open the target (respecting caller
file ACLs), reverts fail-fast, then hashes and verifies as SYSTEM. Before
policy/audit work the handler re-asserts service identity and checks that no
thread impersonation token remains. The actual opened handle is checked against
the 512 MB limit before hashing, paths are capped at 512 characters, and
missing/degraded evidence stays `unknown`. Failed inspections are not passed to
policy evaluation (`wouldDecision=unknown`, `reason=inspection_failed`).
WinVerifyTrust receives both the canonical path (required by the API) and the
retained handle opened with `FileShare.Read`, which denies write/delete sharing
and pins the file object for the trust check; it runs after revert as SYSTEM and
supports catalog lookup through the path. Signer certificate metadata extraction
still reads the handle-derived canonical path as SYSTEM (documented residual
limitation below). Successful inspections evaluate the existing `Sudolet.Policy`
rules by canonical path, SHA-256, and trusted publisher/thumbprint with
`enforced=false`; native Windows UAC is unchanged.
Audit records are written as Event ID 204 (`launch_audit=1` plus compact JSON),
which `ApplicationLog` forwards to configured syslog, and to protected
`%ProgramData%\Sudolet\launch-audit.jsonl` (active file plus up to five 5 MB
backups; local-only). Audit file I/O holds a dedicated audit-write lock, not
`EncryptedSettings.SyncRoot`; only the brief `EnsureSecureStorage` verification
may take the membership lock. Write failures are counted and logged at most once
per minute through counters available from
`AdminGroupPipeServer.GetLaunchAuditHealth` (internal/server API, not yet wired
into the Service Event Log health reporter); the pipe returns `Result=false` if
neither sink accepted the record. Target/canonical paths, hash, publisher, and
thumbprint may contain usernames or personal path segments and are exposed in
local Event Log and configured syslog; audit log access is sensitive.
Uncancelable OS calls (file open/WinVerifyTrust) may outlive the timeout on a
bounded worker, but impersonation is always reverted in `finally` (fail-fast on
failure) and service stop cancels queued work.

Important limitation: adding the user to Administrators does not change the
current logon token, so `runas` still raises a Windows UAC credential prompt.
Users without a password (Windows Hello/SSO only) cannot complete that prompt;
a service-created elevated token is the longer-term design (Milestone 4).

## Authorization and expiry

- `Allowed Entities` / `Denied Entities` policy lists are resolved to SIDs and
  matched against the captured user SID and token group SIDs. Denied entries
  always win; an empty allowed list grants nobody access, while an unset allowed
  list (null) permits all non-denied users.
- Denied entries fail closed: an unresolvable deny-list entry denies the request
  rather than being skipped.
- Temporary membership is stored in the encrypted user list (expiry timestamps
  are UTC), written atomically with a `.bak` backup, and removed on timeout,
  logoff (when configured), service stop/shutdown, or user request.
- `%ProgramData%\Sudolet` is created or repaired with a protected ACL granting
  only SYSTEM and Administrators. Directories/files with an untrusted owner or
  reparse point are quarantined by the service rather than trusted. A random
  32-byte entropy file protected by the same ACL is combined with machine-scope
  DPAPI, so a standard user cannot forge a valid user list. If the primary list
  is corrupt, the previous `.bak` is loaded and a warning is logged.
- Group membership lookup failures fail closed: add, remove, and reconciliation
  keep the tracked entry and return an error instead of dropping tracking.
- Text shown in `--run` target notices resolves through the same builder as the
  launcher (including arguments and `cmd.exe`/`msiexec.exe`).
- The expiry timer is non-overlapping and all read-modify-write operations on
  the user list share `EncryptedSettings.SyncRoot`.
- `ValidateAllAddedUsers` reconciles the stored list with actual Administrators
  group membership and removes/re-adds according to policy.
- WTS logoff after timeout only runs for `Timeout` removals and only when a
  valid session ID was found (never session 0).

## Known gaps and runtime risks

- Windows integration tests run on GitHub-hosted `windows-2025` runners (elevated
  `runneradmin`, interactive console session) against an in-process pipe server
  and live local user/Administrators group operations. A real installed service,
  domain controller, non-elevated interactive desktop, RDP, UAC prompt, and
  credential UI still need a Windows 10/11 VM test matrix.
- Authentication (`RequireAuthenticationForPrivileges`) is still enforced in the
  UI process; a direct pipe client can bypass the credential prompt. Reason
  policy is enforced by the service. A protocol-v2 credential proof is planned.
- The extracted process-watch and UAC telemetry sessions have Linux unit tests
  for their correlation/health logic; their Windows ETW/session wiring and
  Application Event Log output still need the interactive Windows VM matrix.
- `ValidateAllAddedUsers` and expiry code retain upstream remote-session logic;
  review handle lifetimes and REMOTE policy semantics when Windows testing
  continues.
- MSI packaging, service installation, Event Log source creation, code signing,
  and release automation are not yet rebuilt for Sudolet/.NET 10.
- Shell launcher MVP is limited to `--run` parsing/validation, `runas` launch,
  shell-verb registration, and service-side audit-only target inspection/policy
  logging. Policy enforcement is still not implemented (Milestone 4); publisher
  inspection is audit metadata only and does not authorize a target.
- Launcher audit residual limitations: trust is verified with WinVerifyTrust on
  the canonical path plus the retained share-pinned handle, and catalog lookup is
  supported through that path, but signer certificate metadata extraction still
  reopens the handle-derived canonical path as SYSTEM, so metadata is not strictly
  handle-only. File open and WinVerifyTrust calls cannot be force-cancelled; the
  5 s timeout bounds pipe handling, and the four-worker cap bounds stuck calls.
  Windows integration tests extend coverage for authorization denial, caller-token
  access, concurrency/rate limiting (including global cap and JSONL rotation),
  both-sinks-fail results, and clean service-identity checks; Windows CI/VM
  evidence remains separate and Linux runs skip them. Invalid-signature publisher
  fixtures remain unverified; catalog/signed behavior is checked against the
  Windows system binary fixture where available.
- UAC audit mode (`Service/Uac`, `Sudolet.Uac`, `Sudolet.Policy`, `Sudolet.Targeting`) is opt-in
  (`UAC Audit Enabled=1`, default off pending real VM capture fixture), observes
  Appinfo-verified Microsoft-Windows-LUA ETW event 15028 read-only, and evaluates
  audit rules by canonical path, hash, and trusted publisher/thumbprint using
  the W3 single-handle inspector; see [UAC-AUDIT-MODE.md](UAC-AUDIT-MODE.md).
  Enforcement, secure-desktop work, path-independent signer certificate
  extraction, kernel consent.exe correlation, and service-launched user UI are
  not implemented.
- Kernel driver work is gated by [ADR 0001](adr/0001-kernel-driver-gate.md) and
  tracked in [WORKSTREAMS.md](WORKSTREAMS.md); the service currently has no
  kernel driver. UAC audit remains user-mode ETW observation only.
