# Security policy

## Supported versions

Sudolet `3.x` (development on `main`) is the only supported line. It is not yet
recommended for production deployment until Windows end-to-end testing and MSI
packaging are complete.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub Security
Advisories ("Report a vulnerability") on the Sudolet repository. Do not open a
public issue with exploit details. Include affected version, reproduction steps,
and impact; allow time for a fix before disclosure. If the repository is not yet
public, contact the maintainers through the private channel used to share this
source.

## Security model

- The UI runs as the invoking standard user and has no elevated code paths.
- The service runs as `LocalSystem`; it exposes admin-group methods and an
  audit-only target-inspection method over the local named pipe
  `Sudolet.AdminGroup`. `AuditLaunchTarget` checks the captured interactive
  local caller and local authorization policy before inspection or audit writes,
  and applies per-caller/global in-memory rate limits (SID keys are not logged).
- The pipe is restricted to interactive local logons (remote-interactive
  `S-1-5-14` tokens are rejected). The remote UI/TCP feature from Make Me Admin
  has been removed.
- Caller identity is snapshotted while impersonating and impersonation is always
  reverted before privileged work; failure to revert fails fast.
- Authorization uses SID matching from `Allowed Entities` / `Denied Entities`
  policy; denied always takes precedence over allowed.
- Temporary membership expiry and logoff cleanup are enforced by the service.

## Known limitations

- Windows integration and installed-service end-to-end tests run on GitHub-hosted
  `windows-2025` runners, but there is no non-elevated interactive desktop/RDP/
  domain VM security validation, pipe protocol fuzzing, or EDR testing yet.
- Server verification in the client checks that the named pipe is owned by
  `NT AUTHORITY\SYSTEM` (`SystemPipeOwnerVerifier`); it does not verify a signed
  binary, token SID, or the service executable path. The service executable is
  expected to be installed in an administrator-only directory.
- Installer ACLs, service hardening (e.g. SID type), signing, and key management
  are not yet implemented.
- `RequireAuthenticationForPrivileges` is currently enforced by the UI process
  only; a direct named-pipe client can bypass the credential prompt (reason
  policy is enforced by the service). A service-validated credential proof is
  planned.
- UAC audit mode is read-only ETW observation plus rules preview; it does not
  block or replace native UAC. Target metadata uses the same single-handle W3
  inspection as the launcher: canonical path and hash come from the retained
  handle, WinVerifyTrust receives canonical path plus handle, and only trusted
  metadata supplies publisher/thumbprint rules. Catalog-signed files report
  `catalog_signed` without embedded publisher metadata, signer certificate
  extraction still reopens the canonical path as SYSTEM, and target/canonical
  paths plus publisher metadata are sensitive in local Event Log, syslog, and
  protected `uac-audit.jsonl`. UAC brokering/elevation is not implemented.
- The `--run` launcher validates local targets, rejects unsafe batch arguments
  and environment-derived `cmd`/`msiexec` paths, shows the full resolved command,
  and launches through `ShellExecuteEx("runas")` owned by the main window. The UI
  starts the service audit request concurrently/without awaiting it, so audit is
  advisory and cannot delay or block grant/launch; an audit may be dropped if the
  UI exits or the service is slow. The service performs bounded audit-only target
  inspection: it opens the target under captured caller impersonation on a
  bounded worker, reverts and re-checks service identity fail-fast, enforces the
  512 MB limit on the opened handle, hashes the retained handle, and runs
  WinVerifyTrust as SYSTEM with both the canonical path and the retained handle
  (opened `FileShare.Read` to pin the file object; catalog lookup uses the path).
  Policy decisions are logged with `enforced=false`; for this launcher path,
  failed inspections are recorded as unknown without policy evaluation. UAC
  audit mode intentionally still evaluates path-only rules against the observed
  Appinfo event path when hashing/publisher inspection fails. Policy enforcement
  is still pending. Residual limitations: signer certificate metadata extraction still
  reopens the handle-derived canonical path as SYSTEM; uncancelable OS
  open/WinVerifyTrust calls can outlive the 5 s timeout while remaining bounded by
  the four-worker cap and finally-revert behavior.
- Launch audit Event ID 204 is written to the local Application Event Log and
  forwarded by `ApplicationLog` to configured syslog. The compact JSON includes
  target/canonical paths, SHA-256, publisher, signer thumbprint, decision, and
  rule metadata; raw command lines and caller identity are not recorded. The
  protected `%ProgramData%\Sudolet\launch-audit.jsonl` file keeps the active file
  plus up to five 5 MB backups and is local-only. Target/canonical paths and
  publisher metadata can contain usernames or personal path segments, so Event
  Log, syslog, and JSONL access are all sensitive.
- Launch audit health counters are available through
  `AdminGroupPipeServer.GetLaunchAuditHealth` (internal/server API) and
  rate-limited failure messages are logged; they are not yet wired into the
  service Event Log health reporter.
- The service event log and syslog forwarding may include usernames and request
  reasons; treat log access as sensitive.
