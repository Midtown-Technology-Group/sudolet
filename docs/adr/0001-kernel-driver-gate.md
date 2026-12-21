# ADR 0001: Gate kernel driver work on demonstrated user-mode gaps

- Status: Accepted for planning (2026-12-21)
- Deciders: Sudolet repository owner
- Peer review: Opus 5.6 and Astra 6.3 (2026-12-21); both recommended deferring
  driver implementation until user-mode evidence and privileged IPC hardening
  are complete.

## Context

Sudolet currently ships no kernel driver. The service already uses kernel
process ETW (`Sudolet Process Watch` and `Microsoft-Windows-Kernel-Process`) for
elevated-process logging and reads `Microsoft-Windows-LUA` event 15028 for UAC
audit mode. AppLocker, App Control for Business (WDAC), and the Windows Event
Log cover parts of the EPM space without additional kernel code.

The [Rust kernel driver specification](../RUST-KERNEL-DRIVER-SPEC.md) describes
a possible future driver. Both peer reviews found that the initial telemetry
phase overlaps existing user-mode coverage, that the device/ABI contract needed
correction, and that the production signing path must plan for HLK/WHCP rather
than attestation. They also agreed that native UAC must not be dismissed or
replaced as part of the next milestone.

## Decision

Do not implement driver source, a production control device, or a Windows
service-to-driver ABI until all gate criteria below are met and the repository
owner explicitly approves a lab-only Phase 0 spike.

The next phase is user-mode work split across the workstreams in
[WORKSTREAMS.md](../WORKSTREAMS.md):

1. Establish real Windows 11 UAC evidence and sanitized fixtures (15028; verify
   Administrator Protection 15031/15032 before relying on them).
2. Extract and harden the existing process telemetry into a dedicated monitor
   with explicit loss/health accounting and unknown-value semantics.
3. Implement canonical target identity (path, hash, Authenticode/publisher)
   from a single handle, with adversarial path tests.
4. Design and implement service-side IPC authentication/protocol v2 and a
   user-initiated, service-brokered launch flow that preserves native UAC.
5. Complete an application-control coverage matrix comparing existing ETW,
   Event Log, AppLocker, WDAC, and broker capabilities.

## Driver go/no-go gate

A driver workstream may enter Phase 0 only when all of the following are true:

- [ ] A named product requirement is documented and cannot be met by existing
      ETW/Event Log telemetry, AppLocker, WDAC, or a user-mode/UAC broker flow.
- [ ] The failure or coverage gap is reproduced on an isolated Windows VM with
      OS build, session type, policies, and evidence retained.
- [ ] A comparison against the existing `Sudolet Process Watch` baseline shows
      the concrete gap (fields, attribution, loss, latency, or enforcement).
- [ ] The owner has approved a bounded lab-only spike and named the human
      signing owner, EV certificate/Partner Center holder, HLK lab, and budget
      for any production path (no signing material goes to agents).
- [ ] Rust feasibility is checked against `windows-drivers-rs` support and
      maintenance; if bindings require substantial custom code, use a reviewed
      minimal C/kmdf shim or postpone. Production Rust needs a second gate.
- [ ] The specification's Phase 0 lab-only scope, device ACL/symlink design,
      polling-first transport, and unload/Driver Verifier criteria are accepted.
- [ ] A GPLv3/WDK linking and redistribution review is recorded.
- [ ] Production signing plan targets HLK/WHCP (attestation is testing-only
      under current Microsoft policy; confirm at signing time).
- [ ] The owner accepts that UAC prompt dismissal, `consent.exe` injection, or
      any security-control bypass remains prohibited.

If the gate does not pass, record the decision as "not justified" and keep the
kernel workstream closed. Any future enforcement/file-registry phase requires a
new ADR and threat model.

## Consequences

- The repository prioritizes Windows evidence, service authentication, target
  identity, and brokered launch safety over kernel code.
- `docs/RUST-KERNEL-DRIVER-SPEC.md` remains a gated specification, not an
  implementation plan.
- Agents may start the user-mode workstreams independently; the driver spike
  issue stays blocked until the gate is approved.
