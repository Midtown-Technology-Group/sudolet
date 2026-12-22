# UAC validation fixtures and Windows capture plan

Status: real Windows 11 26H2 console captures and sanitized replay fixtures have
landed for LUA event 15028. Audit mode remains disabled by default and native
Windows UAC is unchanged.

Related: [UAC-AUDIT-MODE.md](UAC-AUDIT-MODE.md),
[WORKSTREAMS.md](WORKSTREAMS.md) (W1), [ADR 0001](adr/0001-kernel-driver-gate.md).

## What is proven now

- `Sudolet.Uac.Tests/Fixtures/cases/*.json` contains both **synthetic**
  fixtures and sanitized **real** fixtures from an offline disposable Windows 11
  Enterprise Evaluation VM (build `10.0.26300.9457`, 26H2, console session).
- Real executable captures confirm event 15028 has a binary header followed by
  the target path twice and the quoted command line. Real MSI captures have a
  different layout: product name, version, language, manufacturer, cached
  package path (`C:\Windows\Installer\...msi`), and source package path, with no
  quoted command line. `UacConsentPayloadParser` now parses that layout by
  requiring two distinct `.msi` paths and selecting the final/source package
  path; the synthesized quoted command line is marked
  `commandLineObserved=false`.
- Real allow, deny, and cancel prompts all emitted event 15028 when the UAC
  prompt appeared. Event 15028 is a request signal and does not carry the
  outcome; missing outcomes remain `unknown`.
- A real negative observation (`real-msi-qn-no-prompt.json`): launching
  `msiexec /i <package> /qn` non-elevated from Run produced no UAC prompt, no
  15028 event, and Windows Installer error 1925. Use `/qb` or an interactive
  MSI launch to exercise the MSI UAC path.
- The lab capture script now enables the full 64-bit provider keyword mask.
  `Microsoft-Windows-LUA` uses high-bit keywords; the earlier 32-bit
  `0xFFFFFFFF` mask enabled no events.
- Administrator Protection 15031/15032 remains **unknown**: enabling
  `TypeOfAdminApprovalMode=2` (with both enhanced prompt values and repeated
  reboots) on this offline VM did not change the classic consent prompt or emit
  15031/15032. Do not add parser support from assumption alone.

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
  arguments in committed fixtures. Real fixtures sanitize strings in place with
  same-length placeholders and replace request tokens, so binary offsets and
  total lengths remain identical to the real payload. A second reviewer checks
  sanitization.

## Validation matrix

| Case | Current fixture/evidence | Status |
|---|---|---|
| Interactive `.exe` request, allow | `real-15028-exe-allow` | Real Windows 11 26H2 console capture; 15028 parsed; approved prompt ran probe |
| Interactive `.exe` request, deny | `real-15028-exe-deny` | Real console capture; 15028 emitted before outcome; probe did not run |
| Interactive `.exe` request, cancel | `real-15028-exe-cancel` | Real console capture; 15028 emitted; Esc cancelled; probe did not run |
| Interactive `.msi` request, allow | `real-15028-msi-allow` | Real console capture with `/qb`; 15028 parsed from MSI layout; install succeeded after approval |
| Interactive `.msi` request, cancel | `real-15028-msi-cancel` | Real console capture; 15028 emitted before outcome; Esc cancelled |
| Quiet non-elevated `.msi` without prompt | `real-msi-qn-no-prompt` (`no_event`, null payload) | Real negative: `/qn` from Run produced no prompt/15028 and installer error 1925 |
| Command line missing | `synthetic-15028-missing-command-line` | Synthetic replay only; not produced by real Windows capture |
| Unparsed payload | `synthetic-15028-unparsed-payload` (`unparsed`, sanitized bytes) | Synthetic replay only; real malformed payload not observed |
| Prompt cancelled/timeout with no 15028 event | `synthetic-15028-timeout-or-missing-event` (`no_event`, null payload) | Synthetic negative; real cancel/deny emitted 15028, so this models loss/missing capture, not cancellation |
| Prompt denied/cancelled with 15028 present | `real-15028-exe-deny`, `real-15028-exe-cancel`, `real-15028-msi-cancel` | Real capture confirms 15028 is present for deny and cancel; no outcome field |
| Windows 11 Administrator Protection | No 15031/15032 fixture | Unknown: registry enablement on offline build 26300.9457 still showed classic consent and emitted no 15031/15032; Windows Hello not enrolled. Recheck on an updated/Hello-enrolled disposable VM before parser support |
| RDP / remote session attribution | Not captured | Pending: this VM had no network adapter; console-only evidence |
| Windows Server 2025 | Not captured | Out of scope for this Windows 11 lab |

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
   - launch a benign synthetic `.exe` and approve UAC;
   - repeat and cancel/deny UAC;
   - launch a benign `.msi` interactively or with `/qb` and approve UAC;
   - repeat the `.msi` and cancel/deny UAC;
   - for a real no-prompt negative, confirm a non-elevated failure produces no
     15028 event (do not treat it as a cancelled prompt).
   Record the observed outcome independently (for example whether the process
   or installer ran) without pasting sensitive command lines into the report.
4. Stop the capture:
   `lab/uac-capture/Capture-LuaEvents.ps1 -Action Stop -OutputDirectory C:\uac-capture`.
5. Extract the relevant LUA event payloads locally, sanitize identifiers and
   command lines in place, and write fixtures with `provenance.kind = "real"`
   and the exact OS build/session metadata. Keep raw ETL files out of git, CI
   artifacts, and PR comments. Have a second reviewer verify sanitization before
   committing.
6. For Administrator Protection, follow Microsoft's Windows 11 lab guidance to
   toggle the feature in a fresh disposable VM, verify the prompt actually
   changes to the Administrator Protection flow, then rerun the matrix and
   record whether 15031/15032 are observed. If unavailable or unclear, mark the
   rows `unknown` and do not wire support yet.

The capture script is an operator aid only. In this lab it successfully
captured real 15028 events after the 64-bit keyword fix; validation of the
Administrator Protection and RDP rows is still pending.
