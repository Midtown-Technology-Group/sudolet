# Architecture

## Process layout

- **`SudoletService.exe`** runs as `LocalSystem` under the `Sudolet` service
  name. It owns the local Administrators group membership changes, the encrypted
  user list/expiry timer, session-change handling, and process logging.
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
  `NT AUTHORITY\INTERACTIVE` only `ReadData`, `WriteData`, `ReadAttributes`, and
  `Synchronize` (no instance creation).
- Reads at most 4096 bytes per request with a 2-second timeout; writes at most a
  bounded response.
- Captures the client identity while impersonating (`ImpersonateNamedPipeClient`),
  copies the SID, name, and group SIDs into an immutable `UserIdentitySnapshot`,
  and calls `RevertToSelf`. `RevertToSelf` failure terminates the process
  (`Environment.FailFast`) instead of continuing with a borrower token.
- Rejects non-interactive tokens and remote-interactive (`S-1-5-14`) tokens, so
  RDP sessions cannot use the pipe.
- Dispatches all work after reversion, as `SYSTEM`, using the captured snapshot
  for authorization and the local Administrators group change. The session is
  derived from the authenticated token, not from a client-supplied session ID.
- Allowed methods: `AddUserToAdministratorsGroup`,
  `RemoveUserFromAdministratorsGroup`, `UserIsInList`,
  `UserIsAuthorizedLocally`.

Client (`AdminGroupClient`):
- Connects with a 3-second timeout.
- Verifies the pipe server process is the `SudoletService.exe` located beside the
  client executable, so a standard user cannot squat the pipe with a fake server.
- Reads a bounded response and surfaces only structured error codes.

## Authorization and expiry

- `Allowed Entities` / `Denied Entities` policy lists are resolved to SIDs and
  matched against the captured user SID and token group SIDs. Denied entries
  always win; an empty allowed list grants nobody access, while an unset allowed
  list (null) permits all non-denied users.
- Temporary membership is stored in the encrypted user list and removed on
  timeout, logoff (when configured), service stop, or user request.
- `ValidateAllAddedUsers` reconciles the stored list with actual Administrators
  group membership and removes/re-adds according to policy.

## Known gaps and runtime risks

- No Windows runtime or VM end-to-end test has been executed yet; only the Linux
  cross-build and view-model unit tests are proven. In particular, the client
  server-path check and pipe ACL behavior for standard users need validation on a
  domain-joined Windows 10/11 host.
- `ValidateAllAddedUsers` and expiry code retain upstream behavior; review
  handle lifetimes and REMOTE policy semantics when Windows testing begins.
- MSI packaging, service installation, Event Log source creation, code signing,
  and release automation are not yet rebuilt for Sudolet/.NET 10.
- UAC interception and the shell launcher are roadmap items, not present in this
  milestone.
