# UAC audit mode (MVP)

This milestone adds **audit-only UAC observation and rules evaluation** plus a
Sudolet-branded consent UI preview. It is deliberately read-only: Windows UAC
still decides every elevation. Nothing in this milestone hooks `consent.exe`,
injects into AppInfo, manipulates the secure desktop, changes UAC registry
values, or starts an elevated process.

## What runs

- `SudoletService` starts an ETW real-time session `Sudolet UAC Audit` when
  `HKLM\SOFTWARE\Sudolet` / `Policies\Sudolet` value `UAC Audit Enabled` is not
  zero. It remains **opt-in (default disabled)**; Windows 11 26H2 console
  captures and sanitized fixtures are now validated for event 15028, while
  Administrator Protection and RDP validation stay open. Enable with the DWORD
  value `1`.
- The session enables the `Microsoft-Windows-LUA` provider
  (`GUID 93c05d69-51a3-485e-877f-1806a8731346`) for event `15028` only, using
  raw `EventData()` because the provider manifest has no template for 15028.
  The parser scans bounded UTF-16LE strings for a target path that appears twice
  in a row in the same alignment plus a quoted command line starting with that
  target. Real MSI payloads use product metadata plus two distinct `.msi` paths
  and no command line; the parser selects the final/source package path and
  synthesizes a quoted command line marked `commandLineObserved=false`. It does
  not depend on binary offsets or localised text; unparsed payloads produce a
  minimal `reason=unparsed_payload` audit record instead of being dropped
  silently.
- **Source verification happens before queueing.** ETW providers are not
  authenticated, so any process can register the LUA GUID and write fake 15028
  events. Events whose ETW header writer PID does not match the `Appinfo`
  service PID are dropped before hashing/rules (with a rate-limited error count).
  The Appinfo PID is cached and refreshed on mismatch at most every 30 seconds.
- A bounded channel drops new events on overflow and counts drops. A single
  worker inspects the target in an isolated task using the W3 single-handle
  `TargetIdentityInspector` (fixed local drive only, <= 512 MB, 5 s cancellation
  timeout, `FileShare.Read` pinning, at most 8 abandoned inspections). The
  opened handle supplies the canonical path and SHA-256; the service opens it as
  SYSTEM and WinVerifyTrust verifies the canonical path plus retained handle.
  `hashStatus` records `ok`, `timeout`, `busy`, `not_fixed_drive`,
  `not_found`, `too_large`, `unsupported_path`, `target_unreadable`, etc. The
  record includes `canonicalPath`, `hashStatus`, `publisherStatus`
  (`trusted`, `unsigned`, `invalid_signature`, `catalog_signed`, `unavailable`,
  `ambiguous`, or `unknown`), and publisher/thumbprint metadata only when
  `publisherStatus=trusted`. A failed inspection leaves hash/canonical/publisher
  evidence unknown while still evaluating path-only rules against the observed
  Appinfo event path. Signer certificate metadata extraction still reopens the
  handle-derived canonical path as SYSTEM; catalog-signed files report
  `catalog_signed` without embedded publisher metadata. It evaluates the rule
  set and records an audit event with the would-be decision.
- Attribution is best-effort and explicitly named `consoleUserName` /
  `consoleUserSid`: active console session via WTS/logon-session APIs, not
  necessarily the requester on RDP/fast-user-switch. When no console user/SID is
  resolved, `attribution` is `unknown`. `sourceVerified` is true only for
  Appinfo-PID-verified events.
- The 15028 request signal does not contain the prompt outcome: records carry
  `outcome: "unknown"` until an independent outcome source is validated. An
  unparsed payload records `targetPath` / `wouldDecision` as `unknown` with a
  null `commandLineLength`; a command line synthesized by the parser is not
  recorded as observed (empty command line, null length/HMAC).
- Audit events are written to:
  - Windows Application Event Log, event ID `201` (`UacAuditObserved`), with a
    sanitized summary: target path, canonical path, SHA-256, hash status,
    command-line length and keyed HMAC (`entropy.bin` key), publisher status,
    publisher (if trusted), attribution, console user/session, would-be decision
    and matched rule. Raw command lines are never written to the Application
    log/syslog, and the command-line HMAC is keyed to prevent brute-forcing short
    arguments from the world-readable log. Target/canonical paths and publisher
    metadata are sensitive because they can contain usernames or personal path
    segments.
  - `%ProgramData%\Sudolet\uac-audit.jsonl` (protected by the existing
    SYSTEM/Administrators ACL; verified before each write; rotated at 5 MB with
    one `.1` backup), including the capped raw command line for local
    investigation. If storage verification fails the JSONL write is skipped
    (the redacted Event Log record still happens).

### Telemetry health and loss accounting

Process logging and UAC audit share bounded correlation/health primitives in
`Sudolet.Uac/Telemetry/` (`ProcessCorrelationBuffer`, `TelemetryHealth*`).
`Service/Telemetry/ProcessWatchMonitor.cs` owns the kernel ETW session while
`Service/Uac/UacAuditMonitor.cs` owns the LUA audit session. Health snapshots
contain source name, state (`notstarted`, `running`, `stopped`, `failed`),
`etwEventsLost` and named counters (`droppedEvents`, `unverifiedEvents`,
`parseFailures`, `callbackFailures`, `processingFailures`,
`eventLogWriteFailures`, `auditFileWriteFailures`, `discardedOnStop`, and
correlation queue counters). An unread ETW loss count is `unknown`; a session
that ends without a final reading reports a lower bound (`>=N`) and marks the
snapshot degraded. `state=failed` or any non-zero loss/failure degrades health.
Snapshots are written to the Application Event Log as names and counts only
(no raw paths/users/command lines): immediately on state change, at most every
5 minutes while counts change, and on stop. Event IDs reuse `DebugMessage`,
`UacAuditError` (202) for failed/error health, and `UacAuditInfo` (203) for
normal health; these are operator health signals, not proof of per-event
delivery.

## Rules

Rules live in `%ProgramData%\Sudolet\uac-rules.json` (see
[`packaging/uac-rules.example.json`](../packaging/uac-rules.example.json)).
The file is re-read on startup and when its timestamp/length changes (checked on
each observed event). At startup an invalid file yields the empty default audit
rule set (all decisions `prompt`) and logs `UacAuditError` (202); at runtime an
invalid reload keeps the last known-good rules and logs (rate-limited). Unknown
JSON members are rejected, and undefined enum values (including integer enums)
are invalid. Successful loads log `UacAuditInfo` (203). `mode=off` records
`mode=off` with `reason=rules_mode_off`; all modes remain unenforced audit.

Model (JSON uses string enums):

- `mode`: `audit` (MVP; `rules`/`off` are accepted by the model but everything is
  reported with `enforced=false` and rule mode is still audit-only).
- `defaultDecision`: `prompt` (default), `allow`, or `deny`.
- `rules[]`: `id` (unique, <= 100 chars), optional `name`, `action`
  (`allow`, `deny`, `prompt`), `enabled`, and `match` with one or more criteria:
  - `path`: Windows path glob (`*`, `?`) with `\` or `/` normalised, ordinal
    case-insensitive.
  - `sha256`: 64 hex characters.
  - `publisher`: publisher CN/name glob; only `publisherStatus=trusted` supplies
    publisher metadata, so unsigned, invalid, catalog-signed, unavailable, or
    ambiguous files never match publisher rules.
  - `signerThumbprint`: 40–128 hex characters; like publisher, only trusted
    metadata matches.
- Precedence: any matching enabled **Deny** wins, then **Allow**, then
  `defaultDecision`. All non-empty criteria in a rule must match (AND); path and
  publisher globs use a linear `*`/`?` matcher (no regex backtracking). Disabled
  and `prompt` rules are ignored. Up to 500 rules and 1 MB file; malformed JSON,
  unknown members, duplicate IDs, invalid hashes/enums, or invalid rules fail
  safe as described above.
- Only the decisions are logged (`WouldDecision`). The service never acts on
  `allow`/`deny` in this MVP.

## Modern consent preview (not active enforcement)

`SudoletUI.exe --uac-preview [--demo allow|deny|prompt]` opens a modern
Sudolet-branded consent card showing app name, publisher, path, resolved command,
would-be rule decision (green allow, red deny, violet prompt), audit banner, and
a reason field. It is a preview of a future user-initiated Sudolet approval card;
every window
carries the ribbon `Audit mode preview: native Windows UAC is unchanged and no
rule is enforced yet.`

`SudoletUI.exe --render-uac-preview <png> --demo <allow|deny|prompt>` renders the
same card to PNG for CI review. The `windows-2025` GitHub Actions job uploads
`sudolet-uac-preview` artifacts and verifies the ETW session exists while the
installed service is running.

## Coverage and deliberate limits

Observed (best effort): Appinfo-verified UAC requests that emit
Microsoft-Windows-LUA 15028, target path/command line (or `unparsed_payload`),
hash if readable within 5 s, would-be rule decision, audit record.

Not observed or enforced in this MVP:

- **Real 15028 captures are console-only on Windows 11 26H2 (build
  26300.9457).** Real executable layout (target twice + quoted command line) and
  real MSI layout (metadata + cached/source package paths, no command line) are
  covered by sanitized fixtures. Administrator Protection 15031/15032 and RDP
  attribution remain unverified; do not add parser support from assumption.
- Auto-elevating binaries, silent elevation when `ConsentPromptBehaviorAdmin=0`,
  elevated parents spawning children, services, scheduled tasks, WMI, PsExec and
  `msiserver`/`AlwaysInstallElevated`, or `EnableLUA=0`.
- Prompt outcome correlation: real allow, deny, and cancel captures all emit
  15028 as a request signal without an outcome. Missing/lost events remain
  `unknown`; there is no kernel `consent.exe` correlation yet.
- UNC targets and paths over 512 characters are parsed as unparsed/unsupported
  rather than hashed; files over 512 MB or slow/oplocked files time out or skip
  hashing with `hashStatus`; inspections are taken after the request and can
  differ from what actually ran. `FileShare.Read` can also reject a target with
  an existing writer/deleter handle as `target_unreadable` while path-only rules
  still evaluate. Successful inspections resolve canonical paths from the opened
  handle (`GetFinalPathNameByHandle`), so 8.3 short names, junctions, and
  mapped/subst drives match the canonical path; failed inspections fall back to
  the observed path for path-only rules.
- Publisher/certificate metadata uses the W3 WinVerifyTrust path+handle
  inspection. Catalog-signed files report `catalog_signed` without embedded
  publisher/thumbprint metadata; signer certificate extraction still reopens the
  canonical path as SYSTEM, and invalid-signature fixtures remain unverified.
- Attribution is console-session based and can blame the wrong user on RDP/fast
  user switching; evidence is telemetry, not proof.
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
`C:\ProgramData\Sudolet\uac-rules.json` and set
`HKLM\SOFTWARE\Policies\Sudolet\UAC Audit Enabled` (DWORD `1`) to try audit
collection; the service's protected ACL lets SYSTEM/Administrators edit it.
