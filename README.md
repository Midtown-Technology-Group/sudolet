# KeyWindow

KeyWindow is a Windows local-administrator elevation tool for domain-joined
workstations where per-app EPM/Intune is not available. It is a fork of
[Make Me Admin](https://github.com/pseymour/MakeMeAdmin) v2.5.0, rebranded and
ported to .NET 10.

## Current state (development)

This branch is the first modernization milestone:
- .NET 10 (`net10.0-windows`), SDK-style projects, WiX/SQL/etc. legacy build
  projects removed from the active solution.
- Local IPC is a named-pipe JSON transport restricted to interactive local
  logons (impersonates the connecting client, checks `NT AUTHORITY\INTERACTIVE`,
  and runs authorization as the caller). WCF and the remote UI/TCP feature are
  gone.
- Rebranded service/event-source/registry identifiers to `KeyWindow`
  (`SOFTWARE\KeyWindow`, `SOFTWARE\Policies\KeyWindow`, event source
  `KeyWindow`, pipe `KeyWindow.AdminGroup`).
- The existing WinForms UI and elevation/expiry logic are retained.

The UAC-prompt interception and shell-verb launcher features are next; this is
not yet production-ready and has not been exercised on a Windows host yet.

## Build

```powershell
dotnet build KeyWindow.sln
```
Requires the .NET 10 SDK. `EnableWindowsTargeting` is set so Windows-targeted
projects also compile on a non-Windows build agent; runtime tests must run on
Windows.

## Projects
- `Service/` – Windows service, named-pipe server, expiry/session handling.
- `UserRequestApp/` – WinForms local UI / tray experience.
- `ProcessCommunication/` – local admin group operations and named-pipe client/server.
- `Settings/`, `Logging/`, `UserList/`, `LsaLogonSessions/`, `Enumerations/` – shared libraries.
- `Setup/` – WiX v6 installer (not yet rebuilt for the .NET 10 payloads).

## Licensing

GPLv3 (see `LICENSE`). KeyWindow is an independent fork, not affiliated with or
endorsed by Sinclair Community College or the Make Me Admin maintainers. See
`NOTICE` for upstream attribution and changes.
