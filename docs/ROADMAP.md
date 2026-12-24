# Sudolet roadmap

Planning is split by parallel lane in [WORKSTREAMS.md](WORKSTREAMS.md); kernel
driver work is gated by [ADR 0001](adr/0001-kernel-driver-gate.md).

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
  SHA-256 helper exist in `Sudolet.Targeting`; shell verbs are registered by
  `packaging/Register-SudoletShellVerbs.ps1`.
- Done: service-side audit-only target inspection and policy logging keyed by
  canonical path, SHA-256, publisher, and signer thumbprint, using the W3
  handle inspector (caller-token file open, retained-handle hash, and
  path+handle WinVerifyTrust after revert) and existing `Sudolet.Policy` rules.
  The UI queues audit without awaiting it so service latency cannot delay or
  block grant/launch; audit is authorized and rate-limited before any
  inspection/write, failure stays `unknown`, and all decisions remain
  `enforced=false`.
- Remaining: register shell verbs through the MSI/installer lifecycle; enforce
  allow/deny policy on launch. Real enforcement needs Milestone 4 token elevation
  rather than group membership. Residual publisher metadata path-based extraction,
  uncancelable OS-call bounds, and Windows integration/VM validation are tracked
  in `docs/ARCHITECTURE.md`.
- Note: adding the user to Administrators does not change the current logon
  token. The `runas` prompt is a credential prompt where the user may need to
  type their own password; passwordless Windows Hello/SSO users cannot complete
  it, and `ConsentPromptBehaviorUser=0` blocks it. A service-created elevated
  token is the longer-term fix.

## Milestone 3: UAC audit mode (MVP in progress)
- Done: SYSTEM ETW watcher for `Microsoft-Windows-LUA` event 15028 with bounded
  channel/worker, payload parser, W3 single-handle canonical path/SHA-256 and
  Authenticode publisher/thumbprint inspection, JSON audit rules (path/hash and
  trusted publisher/thumbprint), Application Event Log 201 (redacted command
  line), protected `uac-audit.jsonl`, ETW session CI check, and Sudolet-branded
  consent preview (`--uac-preview` / rendered PNG artifact).
- Default disabled/opt-in until the remaining VM matrix (Administrator
  Protection, RDP, Server 2025) is validated; real Win11 15028 fixtures,
  Appinfo PID source verification, timeout-isolated inspection, keyed HMAC,
  manifest CI check, and rendered preview artifacts done.
- Deferred: signer certificate metadata extraction still reopens the
  handle-derived canonical path as SYSTEM (trust uses path+handle), kernel
  `consent.exe` correlation/outcome (elevated/cancelled) and requester-session
  attribution, kernel/Elevated-start fallback, audit activity viewer/pipe API,
  Administrator Protection 15031/15032 validation (Windows 11), and Windows
  10/11 + Server + Defender/Huntress EDR validation.

## Milestone 4: UAC brokering and elevation (redesigned; not started)

The original prompt-dismissal design is superseded by the 2026-12-21 peer
convergence. Preserve native Windows UAC and its secure desktop; do not hook
`consent.exe`, automate or dismiss prompts, or ship a security-control bypass.

- Start with explicit, user-initiated service-brokered elevation (for example a
  "Run with Sudolet" shell verb or UI request). The service validates the
  caller, authenticates when policy requires it, evaluates policy on the
  canonical target identity from one handle, and records the decision.
- Any privileged launch or exemption mechanism must use supported Windows
  mechanisms and undergo a separate security and signing review; no generated
  one-time credentials without that review.
- Service-side authentication (protocol v2) is a prerequisite; UI-only
  `RequireAuthenticationForPrivileges` is not a security boundary.
- Log decision, canonical target identity, reason, elevation method, process
  lifetime; forward to WEF/SIEM; enforce timeout/logoff cleanup.
- Security review: code signing, native UAC/secure-desktop behavior, named-pipe
  ACLs, tamper resistance, privilege boundaries, offline/domain behavior, EDR
  compatibility, and Administrator Protection interaction.

## Windows test matrix
- Windows 10 22H2, Windows 11 23H2/24H2+; Server 2016/2019/2022 if server use is in scope.
- Domain-joined online/offline, standard user, allowed/denied group, already-admin user,
  cancellation/denial/timeout, service stop/restart, upgrade/uninstall, UAC level variations.
- Unit tests for IPC framing, policy matching, expiry/renewal, and IPC rejection cases.
