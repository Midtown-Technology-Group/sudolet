# Sudolet workstreams

Converged plan from the Opus 5.6 and Astra 6.3 peer reviews (2026-12-21).
See [ADR 0001](adr/0001-kernel-driver-gate.md) for the kernel driver gate and
[RUST-KERNEL-DRIVER-SPEC.md](RUST-KERNEL-DRIVER-SPEC.md) for the gated driver
contract.

## Operating rules

- Each workstream owns the listed paths; do not edit shared solution files,
  `Directory.Build.props`, lockfiles, `.github/workflows/**`, or another lane's
  files without the integration owner. Batch shared-file changes in one PR.
- One PR per workstream/lane; keep security-boundary changes independently
  reviewed. Source-reviewed, built, CI-tested, VM-tested, and signed evidence
  are reported separately.
- Repo is public. Never commit credentials, raw ETW captures, command lines,
  usernames/SIDs/hostnames, tenant data, signing keys, or VM images. Sanitize
  fixtures and have a second reviewer check them.
- Pin every GitHub call to `Midtown-Technology-Group/sudolet`; the upstream
  `pseymour/MakeMeAdmin` remote is reference-only and must not be mutated.
- Stop and escalate for UAC prompt dismissal/automation, secure-desktop or
  `consent.exe` injection, undocumented kernel structures, ACL weakening,
  privileged IPC/IOCTL additions, or anything that bypasses Windows security.

## Parallel lanes

### W1 — Windows UAC evidence and fixtures
- **Issue:** #4 (see repository issues)
- **Starts:** capture harness now; real captures need an owner-provided
  disposable Windows 11 VM.
- **Paths:** `Sudolet.Uac.Tests/Fixtures/**`, `docs/UAC-VALIDATION.md`, capture
  scripts under `lab/uac-capture/**`.
- **Deliverable:** sanitized 15028 fixtures with provenance metadata and
  deterministic replay tests; coverage matrix for approve, deny/cancel,
  timeout/missing-event, RDP, and Administrator Protection on/off (verify
  whether 15031/15032 are emitted before adding parser support).
- **Acceptance:** fixtures are clearly marked synthetic vs real capture, include
  OS build/session/provenance, parse deterministically, and never contain raw
  command lines or user secrets. Native UAC stays unchanged.

### W2 — Audit telemetry and health
- **Issue:** #5 (see repository issues)
- **Starts:** extraction now; real-fixture parser work waits on W1.
- **Paths:** `Service/Telemetry/**` (new), `Service/Uac/**`, `Sudolet.Uac/**`,
  `Sudolet.Uac.Tests/*.cs` (not `Fixtures/**`), `Service/SudoletService.cs`
  (sole owner of this file).
- **Deliverable:** extract the existing `Sudolet Process Watch`/kernel ETW path
  out of `SudoletService.cs` without behavior change; add explicit loss/drop
  counters, health reporting, unknown attribution/outcome fields, and bounded
  audit enrichment; integrate W1 fixtures and W3 target identity results.
- **Acceptance:** missing data is `unknown`, never guessed; loss is observable;
  audit remains `enforced=false`; existing UAC tests and redaction guarantees
  pass; no change to pipe/ACL behavior.

### W3 — Canonical target identity and publisher inspection
- **Issue:** #6 (see repository issues)
- **Starts:** now.
- **Paths:** `Sudolet.Targeting/**`, `Sudolet.Targeting.Tests/**`,
  `Sudolet.Policy/**`, `Sudolet.Policy.Tests/**`.
- **Deliverable:** one-handle canonical path, hash, and Authenticode publisher
  abstraction; explicit status for trusted, unsigned, invalid, catalog-signed,
  unavailable, replaced, and ambiguous targets. Publish the result contract
  before W2/W4 consume it. No automatic authorization.
- **Acceptance:** tests cover junction/reparse, short name, mapped/subst,
  replacement race, unsigned/invalid/catalog-signed files; no raw secrets or
  command-line leakage; existing policy/wildcard tests remain green.

### W4 — IPC v2 authentication and broker design
- **Issue:** #7 (see repository issues)
- **Starts:** design/threat model now; privileged code changes need owner
  approval and W3's identity contract.
- **Paths:** `ProcessCommunication/**`, `Sudolet.IntegrationTests/Pipe*`,
  `docs/BROKER-DESIGN.md` (new), plus security notes in `SECURITY.md` only with
  coordination.
- **Deliverable:** protocol-v2 threat model and implementation plan for
  service-validated authentication (no UI-only bypass), single-use request
  binding, replay/expiry/wrong-session failure, and a user-initiated
  service-brokered launch flow that preserves native UAC. Do not dismiss/replace
  UAC or inject the secure desktop/`consent.exe`.
- **Acceptance:** direct pipe clients cannot skip authentication; replay and
  wrong-session tests fail closed; existing ACL/token/owner tests remain green;
  independent security review before any privileged behavior change.

### W5 — Application-control coverage and driver gate evidence
- **Issue:** #8 (see repository issues)
- **Starts:** now; final recommendation consumes W1–W4 evidence.
- **Paths:** `docs/APPLICATION-CONTROL.md` (new), updates to
  `docs/ROADMAP.md` wording through the owner; does not edit `RUST-KERNEL-DRIVER-SPEC.md`
  without owner review; no source/CI changes.
- **Deliverable:** capability matrix comparing existing ETW, Event Log,
  AppLocker, WDAC, and brokered launch; explicit gaps, supported Windows
  editions, Administrator Protection interaction, and a driver go/no-go
  recommendation against ADR 0001. Include an audit-retention/privacy note.
- **Acceptance:** every capability cell has an evidence source or is labeled
  unknown; recommendation is explicit ("not justified" or named gap); no driver
  source added.

### W6 — Lab-only Rust driver spike (BLOCKED)
- **Issue:** #9 (see repository issues)
- **Starts:** blocked on ADR 0001 gate, W1/W5 evidence, and owner approval.
- **Paths:** `drivers/sudolet-kernel/**`, `drivers/README.md` only.
- **Deliverable:** minimal `no_std` Rust KMDF/WDF test-signed driver with
  `QUERY_ABI`, load/unload in an isolated Windows 11 x64 VM, Driver Verifier
  baseline, pinned toolchain/WDK, and missing-binding report. No telemetry
  callbacks, configuration/reset IOCTLs, service integration, enforcement, or
  signing purchase.
- **Acceptance:** ADR gate checklist satisfied; reproducible build; clean
  load/unload and Verifier baseline; documented Rust/C shim decision. Production
  sign-off is out of scope for this lane.

## Suggested first two-week slice

1. Merge this convergence PR (gate, spec corrections, roadmap/SECURITY fixes,
   agent guardrails, workstream map).
2. Start W1 capture harness (owner supplies Windows 11 VM), W2 telemetry
   extraction, W3 canonical target identity, W4 threat model, and W5 capability
   matrix in parallel.
3. First code PRs: W1 `test(uac): establish interactive 15028 evidence and
   replay coverage`, W3 canonical-handle target identity, W2 extract process
   monitor without behavior change, W4 broker threat model.
4. At the end of week 2, owner reviews W1–W5 evidence against ADR 0001 and
   either closes W6 as not justified or approves a bounded Phase 0 spike.
