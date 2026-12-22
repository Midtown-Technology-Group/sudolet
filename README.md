# Sudolet

Sudolet is a Windows local-administrator elevation tool for domain-joined
workstations that do not have per-app EPM/Intune. A standard user requests
temporary membership in the local Administrators group, provides a reason, and
loses membership when the timeout expires or when they sign out. Requests and
expiry events are recorded in the Windows Event Log and can be forwarded to
syslog.

Sudolet is a fork of [Make Me Admin](https://github.com/pseymour/MakeMeAdmin)
v2.5.0, rebranded and ported to .NET 10. It is not affiliated with or endorsed
by Sinclair Community College or the Make Me Admin maintainers.

## Status

Milestone 1 (modernization and IPC hardening) builds cleanly with zero warnings,
the UI view-model tests pass, and Windows integration tests run on GitHub-hosted
`windows-2025` runners (in-process pipe/ACL/user tests and storage ACL tests).
This is **not yet production-ready**: domain/RDP/UAC flows, a standard-user
interactive desktop, the WiX installer, signing, and release pipeline still
need Windows VM validation. See [docs/ROADMAP.md](docs/ROADMAP.md); kernel driver
work is gated by [ADR 0001](docs/adr/0001-kernel-driver-gate.md) and split into
[workstreams](docs/WORKSTREAMS.md).

Implemented:
- .NET 10 (`net10.0-windows`), x64, SDK-style projects.
- WPF UI (`SudoletUI.exe`) using MVVM with a platform-neutral, unit-tested
  `Sudolet.UI.Core` project. Supports light/dark themes and Windows credential
  prompts.
- Windows service (`SudoletService.exe`, service name `Sudolet`) with named-pipe
  JSON IPC replacing WCF. The remote UI/TCP feature has been removed.
- Pipe hardening: explicit pipe ACL (SYSTEM, Administrators, INTERACTIVE
  minimal read/write/read-permissions), SYNCHRONIZE, `FirstPipeInstance`,
  pre-armed listeners, bounded reads with timeouts, source-generated JSON,
  interactive-local-logon checks (rejects `S-1-5-14` remote-interactive logons
  and restricted tokens), and client verification of the SYSTEM pipe owner.
- Caller impersonation is captured into an immutable `UserIdentitySnapshot`
  (all token groups including deny-only; revert fail-fast if `RevertToSelf`
  fails) before any privileged work runs as SYSTEM. Deny-list entries fail
  closed, grant/remove operations are serialized with rollback, and reason
  policy is enforced by the service.
- Storage ACL hardening and atomic backup writes for `%ProgramData%\Sudolet`,
  expiry timestamps in UTC, non-overlapping expiry timer, startup reconciliation,
  pipe-start retry, and shutdown cleanup.
- Shell launcher MVP (Milestone 2 start): `SudoletUI.exe --run <path> [args...]`
  parses `.exe`, `.msi`, `.bat`, and `.cmd` targets, prompts for a reason, grants
  temporary admin rights, and launches through `ShellExecute`/`msiexec`/`cmd` with
  the `runas` verb. `packaging/Register-SudoletShellVerbs.ps1` registers
  per-type "Run with Sudolet" shell verbs until the MSI owns this. Service-side
  target audit is implemented; launcher policy enforcement remains.
- **UAC audit-mode MVP (opt-in):** the service observes Appinfo-verified
  `Microsoft-Windows-LUA` ETW event 15028 through a bounded worker, evaluates JSON
  audit rules by canonical path/SHA-256 and trusted publisher/thumbprint via the
  single-handle target inspector, and records `UacAuditObserved` (201) plus
  protected `uac-audit.jsonl` when `UAC Audit Enabled=1` is set (default off
  until a real capture fixture is validated). A modern dark
  endpoint-privilege-style consent preview is available
  via `SudoletUI.exe --uac-preview` and `--render-uac-preview`; snapshots from CI
  are in the `sudolet-uac-preview` workflow artifact. Audit mode does not replace,
  block, or manipulate native UAC; see [docs/UAC-AUDIT-MODE.md](docs/UAC-AUDIT-MODE.md).
- US English UI strings; upstream da/de/fr resource files are not yet ported to
  the new WPF UI.
- Dependency-free syslog transport replacing `SyslogNet.Client`.

Not implemented yet:
- MSI-owned shell-verb registration, policy enforcement for the `--run` launcher,
  and UAC brokering/elevation (audit mode only).
- MSI packaging, code signing, release automation, and localized UI strings.

## Build and test

Requires the .NET 10 SDK.

```bash
dotnet restore Sudolet.sln --locked-mode --nologo
dotnet build Sudolet.sln -c Release --no-restore -warnaserror
dotnet test Sudolet.sln -c Release --no-build
```

`EnableWindowsTargeting` is set so Windows-targeted projects also build on Linux
CI; UI-core and targeting tests run on any platform. Windows integration tests
and the installed-service end-to-end test run on the `windows-2025` GitHub
Actions job. The public repository uses organization-managed CodeQL default
code scanning and dependency review.

## Projects

| Project | Purpose |
| --- | --- |
| `Service/` | Windows service: named-pipe server, expiry timer, session handling, process logging. |
| `Sudolet.UI/` | WPF UI (`SudoletUI.exe`): status card, grant/remove actions, reason dialog, credential prompt. |
| `Sudolet.UI.Core/` | Platform-neutral view-model, command-line parser, launcher abstraction, strings, and adapter interfaces. |
| `Sudolet.Targeting/` | Target path validation, SHA-256 hashing, and launch command construction. |
| `Sudolet.Targeting.Tests/` | xUnit tests for target validation and launch command construction. |
| `Sudolet.Policy/` | Pure `net10.0` UAC audit rule model, evaluator, and JSON store. |
| `Sudolet.Policy.Tests/` | xUnit tests for rule precedence, matching, validation, and fail-safe loading. |
| `Sudolet.Uac/` | UAC ETW 15028 payload parser and audit record formatting. |
| `Sudolet.Uac.Tests/` | xUnit tests for payload parsing and audit redaction. |
| `Sudolet.UI.Core.Tests/` | xUnit tests for the UI view-model. |
| `Sudolet.IntegrationTests/` | Windows-only integration tests (pipe ACL/owner, token gating, protocol limits, grant/remove/double-grant, storage ACL/atomic save/backup, installed-service E2E), run on GitHub Actions. |
| `ProcessCommunication/` | Named-pipe server/client, admin-group manipulator, local Administrators group operations. |
| `Settings/` | Registry-backed policy/preference settings and `UserIdentitySnapshot`. |
| `UserList/` | Encrypted list of temporarily elevated users and expiration times. |
| `LsaLogonSessions/` | Session enumeration and token/SID helpers. |
| `Logging/` | Event Log and syslog logging. |
| `Enumerations/` | Shared enums. |
| `packaging/GroupPolicy/` | ADMX/ADML policy templates (service name and registry paths updated to Sudolet). |

## Configuration

Settings live under `HKLM\SOFTWARE\Sudolet` (preferences) and
`HKLM\SOFTWARE\Policies\Sudolet` (policy). Policy values take precedence. The
service event source is `Sudolet`; the pipe name is `Sudolet.AdminGroup`.
Existing Make Me Admin policy keys are not migrated automatically.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security properties, and
reporting instructions, and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the
IPC and privilege-boundary design.

## Licensing

GPLv3 (see `LICENSE`). See `NOTICE` for upstream attribution and a summary of
changes.
