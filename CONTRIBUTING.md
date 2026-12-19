# Contributing

Sudolet is GPLv3-licensed. By contributing you agree your changes are provided
under the same license.

## Development

- Use the .NET 10 SDK.
- Build with zero warnings: `dotnet build Sudolet.sln -c Release -warnaserror`
- Run tests: `dotnet test Sudolet.sln -c Release`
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
