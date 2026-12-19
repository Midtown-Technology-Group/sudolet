# Sudolet roadmap

## Milestone 1 (implemented; Windows runtime validation pending)
- Fork and rebrand Make Me Admin 2.5.0 as Sudolet (GPLv3; see NOTICE).
- Port active projects to .NET 10 (`net10.0-windows`, SDK-style projects).
- Replace WCF localhost IPC with a named-pipe JSON server (interactive local logons only,
  caller impersonation/authorization); drop remote TCP/UI feature and stale backup projects.
- Harden IPC: explicit pipe ACL, `FirstPipeInstance`, bounded reads/timeouts, client-side
  server verification, immutable identity snapshot with revert-before-dispatch.
- Replace WinForms UI with WPF + MVVM (`Sudolet.UI` + platform-neutral `Sudolet.UI.Core`),
  light/dark theme support, and xUnit view-model tests.
- Replace `SyslogNet.Client` with an internal dependency-free transport; pin CI build/test,
  CodeQL, dependency review, and Dependabot.
- Remaining for M1 completion: Windows VM end-to-end test, WiX v6 MSI rebuild, code signing,
  and release workflow.

## Milestone 2: shell launcher MVP
- Accept `--run <path> [args]` in `Sudolet.UI` and register a shell verb for
  `.exe`, `.msi`, `.bat`, `.cmd`.
- Prompt for reason, grant temporary local-admin group membership, launch the selected target.
- Initial launch uses normal `runas` UAC prompt; log target path/hash/publisher/command line.
- Add an allow/deny policy layer keyed by publisher certificate, path, and SHA-256.

## Milestone 3: UAC interception (audit mode first)
- Service-side watcher for UAC/consent attempts; record target metadata to Event Log/ETW/WEF
  without blocking or altering the prompt.
- Validate detection/attribution on Windows 10/11 and Server 2016+ against EDR (Defender/Huntress).
- Ship audit-only mode; rules default to audit until a pilot proves attribution.

## Milestone 4: UAC interception (enforcement)
- Hold/dismiss native UAC prompt; show Sudolet reason/approval dialog in the user session.
- Evaluate policy/approval, complete elevation (service-launched elevated process or generated
  one-time credential), clean up membership/credential, and enforce timeout/logoff.
- Log decision, target identity, reason, elevation method, process lifetime; forward to WEF/SIEM.
- Security review: code signing, secure-desktop behavior, named-pipe ACLs, tamper resistance,
  privilege boundaries, offline/domain behavior, EDR compatibility.

## Windows test matrix
- Windows 10 22H2, Windows 11 23H2/24H2+; Server 2016/2019/2022 if server use is in scope.
- Domain-joined online/offline, standard user, allowed/denied group, already-admin user,
  cancellation/denial/timeout, service stop/restart, upgrade/uninstall, UAC level variations.
- Unit tests for IPC framing, policy matching, expiry/renewal, and IPC rejection cases.
