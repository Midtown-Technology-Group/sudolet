# Sudolet roadmap

## Milestone 1 (implemented; GitHub Windows runner tests pass; VM matrix pending)
- Fork and rebrand Make Me Admin 2.5.0 as Sudolet (GPLv3; see NOTICE).
- Port active projects to .NET 10 (`net10.0-windows`, SDK-style projects).
- Replace WCF localhost IPC with a named-pipe JSON server (interactive local logons only,
  caller impersonation/authorization); drop remote TCP/UI feature and stale backup projects.
- Harden IPC: explicit pipe ACL, `FirstPipeInstance`, bounded reads/timeouts, client-side
  server verification, immutable identity snapshot with revert-before-dispatch.
- Replace WinForms UI with WPF + MVVM (`Sudolet.UI` + platform-neutral `Sudolet.UI.Core`),
  light/dark theme support, and xUnit view-model tests.
- Replace `SyslogNet.Client` with an internal dependency-free transport; pin CI
  build/test (Linux + `windows-2025` integration/E2E), dependency review, and
  Dependabot; CodeQL code scanning uses the organization-managed default setup.
- Windows `windows-2025` GitHub Actions tests cover in-process pipe/ACL/token/owner
  tests, local-user grant/remove/double-grant, ProgramData storage ACL/atomic
  save/backup/entropy recovery, pipe framing limits, and an installed LocalSystem
  service end-to-end grant/remove test.
- Remaining for M1 completion: Windows 10/11 VM matrix (non-elevated interactive
  desktop, RDP, UAC, domain), WiX v6 MSI rebuild, code signing, and release workflow.

## Milestone 2: shell launcher MVP (in progress)
- Done: `SudoletUI.exe --run <path> [args...]` parser and launch-after-grant flow
  for `.exe`, `.msi`, `.bat`, `.cmd`; `ILauncher` abstraction, command-line tests,
  and `runas` launch via `ShellExecute`/`msiexec`/`cmd`. Target path validator and
  SHA-256 helper exist in `Sudolet.Targeting`.
- Remaining: register shell verbs for the four file types; move target hashing and
  audit logging into the service (under client impersonation for file access);
  add publisher certificate inspection; add audit-only allow/deny policy keyed by
  publisher, path, and SHA-256. Real enforcement needs Milestone 4 token
  elevation rather than group membership.
- Note: adding the user to Administrators does not change the current logon
  token. The `runas` prompt is a credential prompt where the user may need to
  type their own password; passwordless Windows Hello/SSO users cannot complete
  it, and `ConsentPromptBehaviorUser=0` blocks it. A service-created elevated
  token is the longer-term fix.

## Milestone 3: UAC audit mode (MVP in progress)
- Done: SYSTEM ETW watcher for `Microsoft-Windows-LUA` event 15028 with bounded
  channel/worker, payload parser, SHA-256 inspection, JSON audit rules (path/hash;
  publisher fields pending), Application Event Log 201 (redacted command line),
  protected `uac-audit.jsonl`, ETW session CI check, and Sudolet-branded consent
  preview (`--uac-preview` / rendered PNG artifact).
- Default disabled/opt-in until real Win11/Server 2025 interactive capture
  fixture is validated; Appinfo PID source verification, timeout-isolated
  hashing, keyed HMAC, manifest CI check, and rendered preview artifacts done.
- Deferred: WinVerifyTrust publisher/thumbprint extraction, kernel
  `consent.exe` correlation/outcome (elevated/cancelled) and requester-session
  attribution, kernel/Elevated-start fallback, audit activity viewer/pipe API,
  and Windows 10/11 + Server + Defender/Huntress EDR validation.

## Milestone 4: UAC enforcement/replacement (not started; audit mode only in MVP)
- Hold/dismiss native UAC prompt; show Sudolet reason/approval dialog in the user session.
- Evaluate policy/approval, complete elevation (service-launched elevated process or generated
  one-time credential), clean up membership/credential, and enforce timeout/logoff.
- Log decision, target identity, reason, elevation method, process lifetime; forward to WEF/SIEM.
- Security review: code signing, secure-desktop behavior, named-pipe ACLs, tamper resistance,
  privilege boundaries, offline/domain behavior, EDR compatibility.

## Future: AppLocker integration (not started)

AppLocker is a static execution allow/deny layer, not an elevation broker or approval API.
Keep Sudolet's UAC elevation rules separate from AppLocker launch-control rules; do not
auto-export UAC rules because an AppLocker deny blocks the app even without elevation.

1. **Read-only telemetry first (recommended starting point).** Consume AppLocker
   `EXE and DLL`, `MSI and Script`, and `Packaged app` events (allowed/blocked/audit-only,
   e.g. 8002-8007 and 8020-8025) through a bounded worker modelled on `UacAuditMonitor`.
   Correlate by target path, SHA-256, user/SID, and timestamp with UAC audit records.
   No policy writes, driver, or signing work.
2. **Explicit launch-control policy exporter.** Add a separate AppLocker-eligible policy
   model; map path/hash rules first and publisher rules after WinVerifyTrust extraction.
   Start with EXE/MSI/Script collections, skip `Prompt` and DLL/Packaged app rules, and
   use the AppLocker PowerShell module or local policy path from the LocalSystem service
   after backing up the existing policy. Verify event 8000/8001 apply results, `AppIDSvc`,
   SKU support (event 8008), and local-vs-domain GPO precedence before enforcing.
3. **Approved-exception workflow (later).** Capture a blocked event, let the user request
   an exception, and after admin approval add and later remove a temporary user/group-scoped
   allow rule. This is not instant like elevation approval; only pursue after policy
   application latency, merge/rollback, and GPO precedence are tested.

If domain GPO or Intune already owns AppLocker, Sudolet should only consume telemetry or
produce policy XML for review; it must not overwrite managed policy.

## Windows test matrix
- Windows 10 22H2, Windows 11 23H2/24H2+; Server 2016/2019/2022 if server use is in scope.
- Domain-joined online/offline, standard user, allowed/denied group, already-admin user,
  cancellation/denial/timeout, service stop/restart, upgrade/uninstall, UAC level variations.
- AppLocker SKU/GPO behavior, audit-only vs enforce apply results, policy backup/rollback,
  and blocked-event correlation on supported Windows editions.
- Unit tests for IPC framing, policy matching, expiry/renewal, and IPC rejection cases.
