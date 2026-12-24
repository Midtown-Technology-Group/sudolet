# Application-control coverage and driver gate evidence

Status: evidence review / recommendation (2026-12-21)  
Workstream: W5 (issue #8)  
Related: [ADR 0001](adr/0001-kernel-driver-gate.md),
[ROADMAP.md](ROADMAP.md), [WORKSTREAMS.md](WORKSTREAMS.md),
[UAC-AUDIT-MODE.md](UAC-AUDIT-MODE.md), [ARCHITECTURE.md](ARCHITECTURE.md)

## Recommendation

**Do not start driver implementation (W6). Keep the kernel driver gate closed.**

The current repository and review evidence do not identify a named requirement
that fails in user mode or requires kernel-only enforcement. Sudolet already
combines temporary elevation, user-mode UAC ETW audit, kernel process ETW for
its logging path, and planned target-identity/IPC improvements. AppLocker and
App Control for Business (WDAC) already own application execution policy.

Revisit the gate only when W1–W4 produce a reproduced Windows VM gap that
cannot be met by existing ETW/Event Log, AppLocker, WDAC, or a user-initiated
service-brokered launch. The gate checklist remains in
[ADR 0001](adr/0001-kernel-driver-gate.md).

## Capability matrix

Legend: **Yes** = supported in current source/OS mechanism; **Partial** = limited
by current implementation or missing evidence; **No** = not provided;
**Unknown** = requires lab/owner verification before relying on it.

| Capability | Existing Sudolet user mode | Security Event Log / ETW | AppLocker | WDAC / App Control | Kernel driver (if later justified) |
|---|---|---|---|---|---|
| Observe UAC consent request (LUA 15028) | **Partial**: Appinfo-PID-verified ETW 15028 parser, hash, rules, redacted Event Log + protected JSONL (`Service/Uac/UacAuditMonitor.cs`, `docs/UAC-AUDIT-MODE.md`); real VM fixture pending W1 | **Partial**: LUA provider event source; Logman/Kernel ETW already used; no built-in UAC policy decision integration | **No**: execution policy, not UAC consent | **No**: execution policy, not UAC consent | **No reason yet**: process callbacks cannot establish consent outcome alone |
| Observe UAC approval/denial outcome | **Unknown/Partial**: 15028 is a request signal; denied/cancelled/no-event correlation not implemented | **Partial/Unknown**: Security log/elevation events need lab mapping; not wired as authoritative outcome | **No** | **No** | **Unknown**: would require new evidence and likely security-policy-sensitive work |
| Administrator Protection LUA events 15031/15032 | **Unknown**: peer-reported Windows 11 events not yet verified in Sudolet lab; parser currently subscribes to 15028 only | **Unknown**: verify provider manifest and fields on Windows 11 with feature on/off | **No** | **No** | **No**: verify whether event coverage removes any stated gap |
| Process creation/termination telemetry | **Partial**: `Service/SudoletService.cs` `StartTracing()` subscribes to kernel ETW `Sudolet Process Watch` and `Microsoft-Windows-Kernel-Process` for elevated-process logging | **Yes**: kernel process ETW/Event Log 4688 provide PID/parent/image/command-line data with differing attribution and retention | **Partial**: allow/block events (e.g. 8002–8007) for app control, not full process telemetry | **Partial**: policy/audit events for execution control | **Possible**: process notify callbacks can add fields/coverage, but must first show a measured gap vs existing ETW |
| Process image, command line, user, session attribution | **Partial**: ETW + user-mode session attribution; RDP/fast-user-switch attribution is best effort (`docs/UAC-AUDIT-MODE.md`) | **Partial**: fields vary by event; 4688 command line depends on audit policy | **Partial**: rule match and affected file/user SID in events | **Partial**: policy events; app identity via policy rules | **Possible**: can capture creator/parent/session metadata, but user-mode enrichment race remains and must be documented |
| Canonical target identity and publisher/hash verification | **Partial/Planned (W3)**: `Sudolet.Targeting/TargetInspector.cs` validates local path and SHA-256; handle-based canonical path and Authenticode/publisher abstraction are W3 deliverables | **Partial**: event fields may include image path; signature/hash must be independently verified | **Yes**: publisher/path/hash rules are AppLocker primitives | **Yes**: publisher/file/path policy primitives if configured | **No**: not a reason for kernel mode; identity verification belongs in user mode to avoid PEB parsing and file races |
| Allow/deny application execution | **No** (audit-only rules report decisions; `enforced=false` in `Sudolet.Policy`) | **No**: auditing only | **Yes**: intended execution-control engine; enforce/audit modes; SKU/GPO caveats | **Yes**: stronger application control; supported editions/management need verification | **No**: do not build a second execution-control engine |
| User-initiated temporary elevation / brokered launch | **Partial/Planned (W4)**: existing temporary Administrators membership + `runas` launcher; UI-only `RequireAuthenticationForPrivileges` is not a service security boundary; W4 protocol v2/broker design pending | **Partial**: audit events/4688 can record launch; not an elevation broker | **No** | **No** | **No**: driver must not grant elevation or bypass UAC; broker remains user-mode |
| File/registry/network access control | **No** | **Partial**: audit telemetry only | **Partial**: executables/scripts/MSI/DLL/packaged app execution; not general file/registry/network policy | **Partial**: executable control; broader policy depends on feature configuration | **Potential only if justified**: minifilter/WFP/registry callbacks would need new ADR, threat model, performance/signing work |
| Audit retention and redaction | **Partial**: Application Event Log 201 redacts command line, protected `uac-audit.jsonl` keeps capped raw command line; rotation/ACL documented (`docs/UAC-AUDIT-MODE.md`) | **Partial**: Event Log retention/forwarding configured by host/WEF; raw fields may be sensitive | **Partial**: AppLocker logs are verbose; collection policy needed | **Partial**: policy/event retention configured externally | **No**: driver output must flow through service redaction/storage; avoid kernel raw command-line secrets |
| Tamper resistance / privilege boundary | **Partial**: SYSTEM service, pipe ACL/owner checks, impersonation snapshot, protected storage; protocol v2/auth gap open (W4) | **Partial**: Event Log/WEF can be forwarded; host admin remains trusted | **Partial**: GPO/Intune managed policy; local admins can change local policy if unmanaged | **Partial**: managed policy/signing; host admins remain trusted | **Potential**: higher boundary only after signed/tested driver; host administrators still trusted |
| Offline/domain behavior | **Partial**: service works offline; UAC audit fixture/domain VM matrix pending | **Yes**: local logs work offline; forwarding depends on network | **Yes**: local policy works offline if configured; domain GPO precedence must be tested | **Yes**: local/Intune policy behavior must be verified per edition | **Unknown**: no lab proof, VPN/domain/offline behavior untested |
| Supported Windows editions/architectures | **Partial**: currently targets .NET 10 x64 Windows 10/11; VM matrix pending | **Yes**: OS-dependent event availability | **Partial**: AppLocker availability varies by SKU/GPO; event 8008 indicates unsupported SKU; verify target editions | **Partial**: App Control availability/management depends on edition and policy | **Unknown**: no in-scope OS/architecture approval; x64-first lab spike only if gate opens |

## What the matrix shows

1. **Execution control is already owned by Windows.** AppLocker and WDAC are
   the right tools for "may this program run"; Sudolet should not duplicate
   them in a driver. Sudolet's differentiator is UAC/elevation policy and
   auditable approvals.
2. **The existing process telemetry baseline is real.** The service already
   consumes kernel process ETW in `StartTracing()`. The driver specification
   must state what fields, loss, latency, or enforcement capability are missing
   before proposing a second telemetry path.
3. **The immediate gaps are user-mode security engineering.** Service-side
   authentication (W4), canonical one-handle target identity/publisher (W3),
   real Windows 11 fixtures/outcome evidence (W1), and telemetry extraction/loss
   accounting (W2) are higher-value and lower-risk than kernel code.
4. **Administrator Protection is an unknown that may shrink the gap.** Verify
   15031/15032 in W1 on a Windows 11 VM before changing parser assumptions or
   claiming a need for kernel `consent.exe` correlation.
5. **Kernel enforcement is not justified by this review.** If W1–W4 later
   reproduce a specific gap (for example a required callback or blocking point
   that ETW/WDAC/AppLocker/broker cannot meet), open a new ADR with that
   evidence and the full driver gate checklist.

## Signing, privacy, and owner prerequisites (for any future driver)

- Production signing is a human-owned process: Partner Center holder, EV code
  signing certificate, HLK lab, and WHCP/HLK signing plan. Microsoft treats
  attestation as testing-only under current policy; confirm at signing time.
- GPLv3/WDK linking and redistribution review must be recorded before
  production.
- No signing keys, certificates, or Partner Center credentials go to agents or
  into the repository.
- Do not collect every process path by default; retain only what the product
  requirement needs. UAC audit raw command lines stay in protected local
  storage; logs/artifacts and fixtures must be sanitized.
- Test signing is confined to disposable offline VMs; never on workstations or
  shared runners.

## Evidence sources

- Repository source and docs at `main` (`1ce81af`): `Service/SudoletService.cs`,
  `Service/Uac/UacAuditMonitor.cs`, `Sudolet.Uac/`,
  `Sudolet.Targeting/TargetInspector.cs`, `Sudolet.Policy/`,
  `docs/UAC-AUDIT-MODE.md`, `docs/ARCHITECTURE.md`, `SECURITY.md`.
- Peer reviews from Opus 5.6 and Astra 6.3 (2026-12-21), summarized in
  [ADR 0001](adr/0001-kernel-driver-gate.md).
- Microsoft documentation referenced by the peer reviews:
  - AppLocker overview and event IDs (Microsoft Learn).
  - App Control for Business / AppLocker guidance.
  - Windows 11 Administrator Protection (verify in lab before relying on
    event IDs 15031/15032).
  - Microsoft driver signing offerings (attestation vs HLK/WHCP).

## Next actions

- W1 (#4): capture real sanitized fixtures and verify Administrator Protection
  behavior on a disposable Windows 11 VM.
- W2 (#5): finish extraction and loss/health accounting; compare against existing
  ETW baseline.
- W3 (#6): land canonical target identity and publisher result contract.
- W4 (#7): review the broker/IPC threat model and implement protocol v2 only
  under owner approval.
- W6 (#9): remain blocked. Re-open only with a reproduced gap and owner
  approval under ADR 0001.
