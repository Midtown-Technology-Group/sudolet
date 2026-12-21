# Contributing

Sudolet is GPLv3-licensed. By contributing you agree your changes are provided
under the same license.

## Development

- Use the .NET 10 SDK.
- Restore locked dependencies: `dotnet restore Sudolet.sln --locked-mode --nologo`
  (after changing a package reference, run `dotnet restore` without `--locked-mode`
  and commit the updated `packages.lock.json` files).
- Build with zero warnings: `dotnet build Sudolet.sln -c Release --no-restore -warnaserror`
- Run tests: `dotnet test Sudolet.sln -c Release --no-build`
- On Windows, set `SUDOLET_RUN_WINDOWS_INTEGRATION=1` to run the live pipe,
  local-user, Administrators-group, and ProgramData storage tests. The
  installed-service test additionally needs a published `SudoletService.exe`
  registered as service `Sudolet` and `SUDOLET_RUN_SERVICE_E2E=1`; see
  `.github/workflows/ci.yml` for the exact runner sequence. These tests use
  the real `C:\ProgramData\Sudolet` store and create/delete local users and
  Administrators group entries; run them only on a disposable Windows VM or
  runner, never on a workstation with Sudolet installed.
- Keep the UI view-model and other testable logic in platform-neutral projects
  when practical.
- Changes touching IPC, impersonation, ACLs, registry policy, or service
  lifecycle require a security note in the PR description and should update
  `SECURITY.md` or `docs/ARCHITECTURE.md` when the boundary changes.

## Pull requests

- Keep changes focused and preserve unrelated work.
- Describe platform/runtime testing separately from build-only verification.
- Do not commit credentials, environment-specific deployment settings, or
  generated build outputs.
