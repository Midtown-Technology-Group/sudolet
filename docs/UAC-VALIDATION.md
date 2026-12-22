# UAC validation fixtures and Windows capture plan

Status: synthetic fixture harness landed; real Windows captures pending an
owner-provided disposable Windows 11 VM. Audit mode remains disabled by default
and native Windows UAC is unchanged.

Related: [UAC-AUDIT-MODE.md](UAC-AUDIT-MODE.md),
[WORKSTREAMS.md](WORKSTREAMS.md) (W1), [ADR 0001](adr/0001-kernel-driver-gate.md).

## What is proven now

- `Sudolet.Uac.Tests/Fixtures/cases/*.json` contains sanitized **synthetic**
  fixtures covering executable and MSI requests, missing command line,
  unparsed payload, and timeout/missing-event behavior.
- `FixtureReplayTests` replays every fixture through
  `UacConsentPayloadParser` and enforces schema, unique IDs, provenance labels,
  and expected parse results.
- Synthetic fixtures are explicitly labeled `"kind": "synthetic"` and are not
  evidence from a real Windows UAC prompt.

## Fixture format

Each file is one JSON object:

```json
{
  "schemaVersion": 1,
  "id": "synthetic-15028-exe-install",
  "eventId": 15028,
  "scenario": "interactive_exe_request",
  "provenance": {
    "kind": "synthetic",
    "source": "constructed from documented event 15028 UTF-16LE layout",
    "osBuild": null,
    "sessionType": null,
    "capturedAtUtc": null
  },
  "expected": {
    "parse": "parsed",
    "targetPath": "C:\\Program Files\\Contoso\\Setup.exe",
    "commandLine": "\"C:\\Program Files\\Contoso\\Setup.exe\" --install /quiet"
  },
  "payloadBase64": "...",
  "notes": "Synthetic baseline, not a real Windows capture."
}
```

Rules:

- `provenance.kind` is `synthetic` or `real`. Real fixtures must include the
  exact Windows OS build, session type (`console`, `rdp`, etc.), and UTC capture
  time; synthetic fixtures must not claim VM evidence.
- `expected.parse` is `parsed`, `unparsed`, or `no_event`. Parsed fixtures
  require `targetPath` and `commandLine`. Unparsed fixtures retain non-empty
  sanitized payload bytes that reproduce a parser failure and must parse to
  `null`, never a guessed target. Missing-event fixtures set `payloadBase64` to
  `null` and use `no_event`; they must not fabricate payload bytes.
- Never include raw usernames, SIDs, hostnames, tenant names, command-line
  arguments, credentials, or raw ETL data. Use synthetic placeholder paths and
  arguments in committed fixtures. A second reviewer checks sanitization.

## Validation matrix

| Case | Current fixture/evidence | Status |
|---|---|---|
| Interactive `.exe` request, allow | `synthetic-15028-exe-install` | Synthetic replay only; real capture pending VM |
| Interactive `.msi` request, allow | `synthetic-15028-msi-install` | Synthetic replay only; real capture pending VM |
| Command line missing | `synthetic-15028-missing-command-line` | Synthetic replay only |
| Unparsed payload | `synthetic-15028-unparsed-payload` (`unparsed`, sanitized bytes) | Synthetic replay only; real malformed capture pending VM |
| Prompt cancelled/timeout with no 15028 event | `synthetic-15028-timeout-or-missing-event` (`no_event`, null payload) | Synthetic negative case; real observation pending VM |
| Prompt denied/cancelled with 15028 present | Not yet captured | Pending VM; do not assume payload differs from allow |
| RDP / remote session attribution | Not yet captured | Pending VM; attribution is best-effort console-session |
| Windows 11 Administrator Protection | Not yet verified | Pending: confirm whether LUA 15031 (approved) and 15032 (denied/failed) are emitted; do not add parser support from assumption alone |
| Windows Server 2025 | Not yet captured | Pending if in scope |

Unknown outcomes must remain `unknown`; do not convert absent events or
unparsed payloads into an allow/deny outcome.

## Disposable Windows 11 VM capture procedure

Use only an owner-approved, offline, disposable Windows 11 VM with a clean
snapshot. No customer endpoints, production tenants, real credentials, or
domain data.

1. Start the VM from a clean snapshot with network disabled where practical.
   Create a local standard test user and a local administrator recovery path.
   Record the exact Windows build (`winver`), edition, and UAC settings.
2. Start the capture script from an elevated PowerShell prompt:
   `lab/uac-capture/Capture-LuaEvents.ps1 -Action Start -OutputDirectory C:\uac-capture`.
3. Perform one scenario at a time:
   - launch a benign synthetic `.exe`/`.msi` and approve UAC;
   - repeat and cancel/deny UAC;
   - repeat and let the prompt time out where configured;
   - repeat over RDP if in scope.
   Record the observed outcome independently (for example whether the process
   started) without pasting sensitive command lines into the report.
4. Stop the capture:
   `lab/uac-capture/Capture-LuaEvents.ps1 -Action Stop -OutputDirectory C:\uac-capture`.
5. Extract the relevant LUA event payloads locally, sanitize identifiers and
   command lines, and write fixtures with `provenance.kind = "real"` and the
   exact OS build/session metadata. Keep raw ETL files out of git, CI artifacts,
   and PR comments. Have a second reviewer verify sanitization before committing.
6. For Administrator Protection, follow Microsoft's Windows 11 lab guidance to
   toggle the feature in the disposable VM, rerun the matrix with it on, and
   record whether 15031/15032 are observed. If unavailable or unclear, mark the
   rows `unknown` and do not wire support yet.

The capture script is an operator aid only; it has not been run in this Linux
workspace and must be validated by the owner on the disposable VM before use.
