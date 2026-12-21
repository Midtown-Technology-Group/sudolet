# Sudolet agent guide

Read this before editing or running privileged tests.

## Repository and safety boundaries

- Work in `Midtown-Technology-Group/sudolet`. Pin every GitHub CLI/API call with
  `-R Midtown-Technology-Group/sudolet` or the equivalent owner/repo argument.
  The `upstream` remote (`pseymour/MakeMeAdmin`) is reference-only: never push,
  open issues, or comment there. Disable its push URL locally if present.
- The repository is public. Never commit credentials, tokens, raw ETW captures,
  command lines, usernames/SIDs/hostnames, tenant data, signing keys, EV
  certificates, or VM images. Sanitize fixtures and have a second reviewer check
  them.
- Sudolet is defensive security software. Stop and escalate instead of
  implementing anything that would dismiss/automate UAC, inject into
  `consent.exe` or the secure desktop, bypass a Windows security control, hook
  undocumented kernel structures, weaken an ACL, or add a privileged IPC/IOCTL
  with unclear authorization.
- No driver source or production driver device until
  [docs/adr/0001-kernel-driver-gate.md](docs/adr/0001-kernel-driver-gate.md) is
  approved by the owner. Keep test signing in isolated offline VMs only; do not
  enable test signing on a workstation or shared runner.
- No signing keys, certificates, Partner Center credentials, or EV material are
  given to agents. The human owner handles signing and release approval.

## Start here

Read [docs/WORKSTREAMS.md](docs/WORKSTREAMS.md),
[SECURITY.md](SECURITY.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/UAC-AUDIT-MODE.md](docs/UAC-AUDIT-MODE.md), and
[docs/ROADMAP.md](docs/ROADMAP.md). Pick one workstream issue, respect its owned
paths, and use one PR per lane. Shared project files, lockfiles, and
`.github/workflows/**` need the integration owner.

## Verification and evidence

- Build/test with locked restore: `dotnet restore Sudolet.sln --locked-mode`,
  `dotnet build Sudolet.sln -c Release --no-restore -warnaserror`, and
  `dotnet test Sudolet.sln -c Release --no-build`.
- Integration tests change local Administrators membership and
  `%ProgramData%\Sudolet`; run them only on disposable, snapshotted VMs.
- Label evidence separately: source-reviewed, built, CI-tested, VM-tested,
  signed. An unrun check is not a pass.
- Security-boundary PRs need an independent reviewer who did not write them.
  Report residual risks and explicit unknowns; never infer completion from a
  status check or bot name alone.
