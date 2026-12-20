# UAC audit mode (MVP)

This milestone adds **audit-only UAC observation and rules evaluation** plus a
Sudolet-branded consent UI preview. It is deliberately read-only: Windows UAC
still decides every elevation. Nothing in this milestone hooks `consent.exe`,
injects into AppInfo, manipulates the secure desktop, changes UAC registry
values, or starts an elevated process.

## What runs

- `SudoletService` starts an ETW real-time session `Sudolet UAC Audit` when
  `HKLM\SOFTWARE\Sudolet` / `Policies\Sudolet` value `UAC Audit Enabled` is not
  zero (default enabled).
- The session enables the `Microsoft-Windows-LUA` provider
  (`GUID 93c05d69-51a3-485e-877f-1806a8731346`) and reads ETW event `15028`
  (Consent UI request detail, raw UserData). The parser scans bounded UTF-16LE
  strings for the drive-rooted target path and quoted command line, so it does
  not depend on version-specific binary offsets or localised message text.
- A bounded channel drops oldest events under load. A single worker hashes the
  target (fixed local drive only, <= 512 MB, 5 s timeout, share read/write/delete),
  evaluates the rule set, and records an audit event.
- Attribution is best-effort: the active console session user/SID via WTS and
  logon-session APIs; `sourceVerified` is true only when the ETW event writer PID
  matches the `Appinfo` service PID. ETW providers are not authenticated, so
  treat unverified records as telemetry, not proof.
- Audit events are written to:
  - Windows Application Event Log, event ID `201` (`UacAuditObserved`), with a
    sanitized summary: target path, SHA-256, command-line length and SHA-256,
    publisher (if present), user/session, would-be decision and matched rule.
    Raw command lines are never written to the Application log/syslog.
  - `%ProgramData%\Sudolet\uac-audit.jsonl` (protected by the existing
    SYSTEM/Administrators ACL; rotated at 5 MB with one `.1` backup), including
    the capped raw command line for local investigation.

## Rules

Rules live in `%ProgramData%\Sudolet\uac-rules.json` (see
[`packaging/uac-rules.example.json`](../packaging/uac-rules.example.json)).
The file is re-read on startup and when its timestamp/length changes (checked on
each observed event); an invalid file keeps the last known-good rules and logs
`UacAuditError` (202).

Model (JSON uses string enums):

- `mode`: `audit` (MVP; `rules`/`off` are accepted by the model but everything is
  reported with `enforced=false` and rule mode is still audit-only).
- `defaultDecision`: `prompt` (default), `allow`, or `deny`.
- `rules[]`: `id` (unique, <= 100 chars), optional `name`, `action`
  (`allow`, `deny`, `prompt`), `enabled`, and `match` with one or more criteria:
  - `path`: Windows path glob (`*`, `?`) with `\` or `/` normalised, ordinal
    case-insensitive.
  - `sha256`: 64 hex characters.
  - `publisher`: publisher CN/name glob (best-effort; currently no WinVerifyTrust
    extraction is wired in, so live records have no publisher and publisher
    rules do not match yet).
  - `signerThumbprint`: 40–128 hex characters (same caveat).
- Precedence: any matching enabled **Deny** wins, then **Allow**, then
  `defaultDecision`. All non-empty criteria in a rule must match (AND). Disabled
  and `prompt` rules are ignored. Up to 500 rules and 1 MB file; malformed JSON,
  duplicate IDs, invalid hashes or rules fail safe to the default audit rule set.
- Only the decisions are logged (`WouldDecision`). The service never acts on
  `allow`/`deny` in this MVP.

## Idemeum-style consent preview (not active enforcement)

`SudoletUI.exe --uac-preview [--demo allow|deny|prompt]` opens a modern
Sudolet-branded consent card showing app name, publisher, path, resolved command,
would-be rule decision (green allow, red deny, violet prompt), audit banner, and
a reason field. It is a preview of the future replacement prompt; every window
carries the ribbon `Audit mode preview: native Windows UAC is unchanged and no
rule is enforced yet.`

`SudoletUI.exe --render-uac-preview <png> --demo <allow|deny|prompt>` renders the
same card to PNG for CI review. The `windows-2025` GitHub Actions job uploads
`sudolet-uac-preview` artifacts and verifies the ETW session exists while the
installed service is running.

## Coverage and deliberate limits

Observed (best effort): prompt-required UAC requests that emit Microsoft-Windows-LUA
15028, target path/command line, hash if readable, would-be rule decision, audit
record.

Not observed or enforced in this MVP:

- Auto-elevating binaries, silent elevation when `ConsentPromptBehaviorAdmin=0`,
  elevated parents spawning children, services, scheduled tasks, WMI, PsExec and
  `msiserver`/`AlwaysInstallElevated`, or `EnableLUA=0`.
- Denied/cancelled prompts when no 15028 event is emitted (no kernel consent.exe
  correlation yet; planned).
- Publisher/certificate extraction (WinVerifyTrust/CryptoAPI).
- Blocking, dismissing, replacing `consent.exe`, secure-desktop UI, UAC registry
  changes, or service-launched user-session UI.
- Name-to-SID rule criteria and per-user policy (rules are machine policy).

## Demo

```powershell
# Preview the future consent card for each rule outcome
SudoletUI.exe --uac-preview --demo allow
SudoletUI.exe --uac-preview --demo deny
SudoletUI.exe --uac-preview --demo prompt

# Render snapshots for review
SudoletUI.exe --render-uac-preview .\uac-allow.png --demo allow
```

Copy `packaging/uac-rules.example.json` to
`C:\ProgramData\Sudolet\uac-rules.json` to try policy evaluation; the service's
protected ACL lets SYSTEM/Administrators edit it.
