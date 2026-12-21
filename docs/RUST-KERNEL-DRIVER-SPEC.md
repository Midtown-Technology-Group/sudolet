# Sudolet kernel driver (Rust) specification

Status: proposed, **gated** — no implementation approved
Audience: implementing engineers or delegated agents working on Sudolet  
Related: [ARCHITECTURE.md](ARCHITECTURE.md), [UAC-AUDIT-MODE.md](UAC-AUDIT-MODE.md),
[ROADMAP.md](ROADMAP.md), [ADR 0001](adr/0001-kernel-driver-gate.md),
[WORKSTREAMS.md](WORKSTREAMS.md)

## 1. Purpose and current decision

Sudolet is currently a user-mode .NET 10 elevation and UAC-audit tool: a
`LocalSystem` service, a standard-user WPF UI, named-pipe IPC, and read-only
`Microsoft-Windows-LUA` ETW observation. The service also already runs kernel
process ETW (`Sudolet Process Watch` plus `Microsoft-Windows-Kernel-Process`)
for its elevated-process logging path.

Some future EPM capabilities may require kernel visibility or enforcement that
user-mode ETW, Windows Event Log, WDAC, and AppLocker cannot provide. This
specification is the safety and engineering contract for a possible Rust kernel
component. **It is not authorization to start driver code.**

The driver gate and its evidence requirements are in
[ADR 0001](adr/0001-kernel-driver-gate.md). Both peer reviews (Opus 5.6 and
Astra 6.3, 2026-12-21) agreed that the next milestone should prove and harden
user-mode UAC evidence, target identity, IPC authentication, and brokered
launch behavior before adding kernel complexity. Rust remains the preferred
language for a lab feasibility spike; production Rust needs a second gate.

## 2. Safety and authorization boundaries

This is a defensive endpoint privilege management (EPM) component for Sudolet,
a GPLv3 Windows administration tool. Work on this specification is defensive
security engineering, not exploit development. All testing must use isolated,
disposable offline Windows VMs.

The driver and its service MUST NOT:

- provide arbitrary kernel memory read/write, arbitrary process/token/handle
  operations, process injection, or privilege escalation;
- bypass UAC, Secure Boot, HVCI, driver signature enforcement, Defender, AMSI,
  EDR, AppLocker, WDAC, or any other Windows security control;
- hook SSDT/IDT/IRP dispatch, patch kernel code, disable PatchGuard, use
  undocumented structures or hard-coded offsets, or hide files/processes/registry
  keys from administrators or security products;
- capture credentials, keystrokes, screen content, or network traffic payloads;
- install persistence outside the documented service/driver lifecycle;
- load executable code at runtime, execute user-supplied code in kernel mode,
  or write executable memory;
- exfiltrate data; all telemetry goes only to the local Sudolet service.

The driver MUST NOT grant elevation, dismiss or replace the native UAC prompt,
or inject into `consent.exe` or the secure desktop. UAC brokering stays in
user-mode components and preserves native Windows security controls; see the
revised Milestone 4 in [ROADMAP.md](ROADMAP.md).

If a task appears to require any prohibited capability, stop and escalate to the
repository owner rather than implementing it.

## 3. Why a driver might be needed later

Before any driver source is approved, a named requirement must be measured and
reproduced on an isolated Windows VM, and user-mode or built-in alternatives
must be shown insufficient:

- existing service kernel ETW process coverage (`Sudolet Process Watch`,
  `Microsoft-Windows-Kernel-Process`)
- Security Event Log process creation (4688) and existing UAC ETW events
- AppLocker for application execution control
- App Control for Business (WDAC) for stronger application control
- user-initiated service-brokered launch flows that leave native UAC untouched

The driver is not a replacement for UAC, AppLocker, or WDAC. If the evidence
does not show a concrete gap, close the driver workstream as not justified.

## 4. Architecture and trust boundaries

```
Sudolet.UI (standard user)
        |
Sudolet.Service (LocalSystem) -------- audit / policy / brokered launch
        |
        | DeviceIoControl, SDDL restricted to SYSTEM
        v
SudoletKernel.sys (Rust, no_std) ---- documented kernel callbacks
```

Components:

- **`SudoletService`** (existing C# service): the only intended driver client;
  owns policy, driver session, audit records, and user-mode enrichment.
- **`SudoletKernel.sys`** (future Rust driver): registers only the documented
  callbacks required by the approved phase, copies fixed-size telemetry into a
  bounded ring buffer, and serves a small versioned control device.
- **`Sudolet.Kernel.Contracts`** (future C# library): explicit, versioned,
  fixed-width `repr(C)` wire DTOs shared with the service.

Trust assumptions:

- Standard local users are untrusted and cannot open the driver device or send
  IOCTLs.
- The device SDDL grants access only to `SYSTEM` (the service account).
  Administrators retain normal Windows administration rights to install, stop,
  or remove the driver; that administrative trust is explicit and separate from
  device access. Document that distinction in the INF/README.
- The service is trusted, but the driver validates every message as untrusted:
  lengths, versions, counts, alignment, and flags.
- Device reachability uses an explicit DOS device symlink (for the service's
  Win32 handle) with `FILE_DEVICE_SECURE_OPEN`; the symlink is convenience, not
  access control.
- If the service disconnects or stops, the driver remains stable and releases
  resources. Telemetry phases never block on the service.
- Future enforcement must define fail-open vs fail-closed behavior explicitly.
  Default is fail-open on service loss; no enforcement is implemented by the
  first driver phases.

## 5. Scope by phase

### Phase 0: lab-only feasibility spike (requires gate approval)

- Build a minimal Rust `no_std` KMDF/WDF lab driver with the pinned WDK and Rust
  toolchain, load/unload it in a test-signed offline Windows 11 x64 VM, and
  answer only `IOCTL_SUDOLET_QUERY_ABI`.
- This is an isolated lab proof, not a production device or a final event ABI.
  Do not add telemetry callbacks, configuration IOCTLs, enforcement, or a
  service integration in Phase 0.
- Confirm `windows-drivers-rs` coverage for every required callback and WDF API,
  pin its version/build, and document gaps. Microsoft describes the project as
  early-stage and not yet recommended for production; production Rust requires
  a second maintainability/support gate.
- A small isolated C ABI shim is acceptable only for an API the Rust bindings
  cannot express, and only after explicit review; no business logic in the shim.
- No signing purchase, EV certificate, or Partner Center work in Phase 0.

### Phase 1: read-only process telemetry (only after gate + transport approval)

- Register documented process creation/termination notifications.
- Publish fixed-size process events to the service through a bounded ring buffer
  using batched polling with sequence numbers and drop accounting. Add a pended
  request/inverted-call path only if measured latency requires it.
- Process records must include, at minimum: ABI version, record type, sequence,
  event timestamp, process ID, creator PID (where available, distinct from the
  parent process), parent PID, process creation time, session ID if safely
  available, token elevation type if safely available, and a bounded explicit
  UTF-16 image path with truncation flag. Unresolved fields remain `unknown`.
- Resolve user/SID/session, signature/publisher, and hashes in user mode using
  safe patterns; do not parse the PEB in the kernel. Accept that post-event
  enrichment can be raced by short-lived processes or file replacement and
  label the evidence accordingly.
- No blocking, no enforcement, no file/registry/network callbacks. Driver is
  opt-in and disabled by default.

### Phase 2: qualification and operational readiness

- Expand compatibility, performance, and security qualification beyond the
  first usable implementation: supported OS matrix (Windows 10 22H2, Windows 11
  23H2+, supported Server editions; x64 first, ARM64 only if explicitly in
  scope), servicing/rollback behavior, HLK/WHCP qualification, and production
  signing approval.

### Phase 3: enforcement or additional callback classes (separate approval)

Process blocking, file/registry minifilters, network filtering, or
`consent.exe` correlation are **not** part of the initial implementation. Each
requires a new threat model, performance review, explicit product approval, and
its own tests. Prefer AppLocker/WDAC or existing Windows mechanisms where they
cover the requirement. Never call user-mode code synchronously from a process
creation callback; any future enforcement must evaluate an immutable policy
snapshot in kernel mode with bounded work, no deadlock path, and a documented
fail-safe policy.

## 6. Rust implementation requirements

Repository layout (added only when Phase 0 is approved):

```text
drivers/
  sudolet-kernel/
    Cargo.toml
    rust-toolchain.toml
    build.rs
    sudolet-kernel.inf
    src/
      lib.rs          # no_std entry, driver lifecycle
      device.rs       # control device, SDDL, IOCTL dispatch
      protocol.rs     # fixed-size ABI structs and validation
      process.rs      # documented process callbacks and ring events
    README.md         # build/load/test commands and WDK version
```

Required properties:

- `#![no_std]`, no unwinding, no dynamic code, no allocations in hot callbacks
  unless a bounded allocation is proven necessary and reviewed. Prefer no heap.
  If allocation is unavoidable, use tagged bounded WDK allocations and free on
  every error path.
- Define panic behavior explicitly: `panic = "abort"` alone is not a kernel
  policy. Establish a reviewed panic handler/fatal behavior for the driver,
  verify it under WDK/Rust support, and never allow unwinding across FFI.
- No `static mut`; use kernel spinlocks/interlocked operations with documented
  lock ordering. Document IRQL for every path and never call blocking APIs at
  DISPATCH_LEVEL.
- Every `unsafe` block carries a `// SAFETY:` invariant explaining validity,
  lifetime, alignment, and IRQL assumptions. Keep `unsafe` in small wrappers.
- `#[repr(C)]` ABI structs use explicit integer widths, reserved fields, and
  explicit validation. Validate all input/output lengths and reject unknown
  flags/versions.
- Fixed-size event records only. No kernel pointers in shared buffers. Zero
  initialize output buffers; copy with validated lengths.
- No floating point, recursion, large stack buffers, or unbounded loops in
  callbacks. Cap every queue/work item and expose a numeric event-loss budget;
  silently dropped events are not acceptable. Set the budget before enabling
  enforcement.
- Use only documented, version-independent WDK APIs. Do not depend on
  unexported symbols, OS build-specific struct layouts, or PatchGuard
  assumptions. Verify linker requirements such as `/INTEGRITYCHECK` for the
  chosen process callback APIs in Phase 0.
- Unload/teardown order is explicit: stop accepting IOCTLs, unregister
  callbacks, wait for in-flight callback/IO work to drain, flush/free queues,
  release resources, delete the device/symlink. Test unload under load.
- Logging goes through the service. The driver must not write secrets or raw
  command lines into kernel buffers.

### Device and IOCTL contract

- Control device `\Device\SudoletKernel` exposed by a DOS symlink only when
  needed for the service's Win32 handle, with SDDL granting access only to
  `SYSTEM` and `FILE_DEVICE_SECURE_OPEN`. The service opens the device as
  `LocalSystem`; administrators do not get direct device access.
- Use `METHOD_BUFFERED` IOCTLs with explicit input/output sizes. Reject zero,
  short, oversized, and mismatched buffers.
- Initial allowlist:
  - `IOCTL_SUDOLET_QUERY_ABI`: returns ABI version, capability flags, and
    struct sizes (Phase 0 lab only).
  - After Phase 1 approval: `IOCTL_SUDOLET_GET_EVENTS` returns a bounded batch
    of fixed-size records, sequence number, and drop counters.
- `SET_CONFIG` and `RESET_STATE` are deferred until a concrete requirement
  exists; never add a telemetry-wipe or arbitrary-control primitive by default.
- Explicitly forbidden IOCTLs: read/write kernel memory, read/write arbitrary
  process memory, open/protect/terminate arbitrary processes, duplicate or
  modify tokens, load drivers/images, set callbacks by address, or execute
  supplied code.
- The service must handle `STATUS_BUFFER_TOO_SMALL`, `STATUS_INVALID_PARAMETER`,
  and device removal without crashing. The driver must handle service closure
  and cancellations without leaks or hangs.

### Process event record (finalized only after Phase 1 requirements)

Each record must be fixed-size and bounded, with explicit length/truncation
flags; it must not include raw user command lines or secrets. User-mode
enrichment supplies user/SID/session, signature/publisher, and hashes where
required. If an image path or identity cannot be resolved safely, record
`unknown` rather than guessing.

## 7. Existing Windows features and future interaction

- The service already enables kernel process ETW; use it as the baseline and
  measure coverage/loss/latency before proposing another telemetry source.
- Windows 11 **Administrator Protection** (off by default, enabled in newer
  security baselines) may emit LUA events 15031 (approved) and 15032
  (denied/failed). These events may reduce or remove the need for kernel
  `consent.exe` correlation where the feature is enabled; verify on a Windows 11
  VM and update the parser matrix before relying on them.
- AppLocker and WDAC decide what may run; Sudolet decides what may elevate or
  be brokered. Do not build a second execution-control engine.

## 8. Testing and acceptance

Phase 0 acceptance:

- [ ] Gate in ADR 0001 approved and owner approval recorded.
- [ ] Rust + WDK build is reproducible on a Windows build host/VM with pinned
      toolchain.
- [ ] Lab-only driver loads, answers `QUERY_ABI`, and unloads cleanly in a
      test-signed offline VM.
- [ ] Driver Verifier baseline and toolchain/binding gaps are documented.

Phase 1 acceptance (only after Phase 0 + gate approval):

- [ ] Driver is default-off and read-only; no process creation is blocked.
- [ ] Process create/exit records arrive with correct ordering, bounded size,
      and overflow accounting; existing ETW baseline was compared.
- [ ] A standard user cannot open the device or issue IOCTLs; administrators
      have no direct device access.
- [ ] Malformed/short/oversized IOCTL buffers are rejected without crash or
      memory exposure; fuzz/property tests cover protocol and ring arithmetic.
- [ ] Service stop/restart and driver unload during traffic are clean; teardown
      order is tested under load.
- [ ] Driver Verifier memory/IRQL/handle/low-resource checks pass repeated
      load/unload and traffic runs without bugcheck.
- [ ] Audit/event output is written through protected service storage and avoids
      secret leakage.

Before any production release:

- [ ] Owner has named the Partner Center holder, HLK lab, budget, and human
      signing owner. No signing keys or certificates are given to agents.
- [ ] Plan for **HLK/WHCP production signing**, not attestation; Microsoft
      treats attestation as testing-only for retail drivers. Confirm current
      Microsoft policy at signing time.
- [ ] GPLv3/WDK linking and redistributable review completed.
- [ ] Supported Windows 10/11/Server matrix passes; signed package has a
      documented rollback/uninstall path; test signing is never shipped.

## 9. Open decisions (resolve before Phase 0 implementation)

- Is there a named kernel feature with a reproduced user-mode failure? Default
  answer remains no until evidence proves otherwise.
- If yes, is `windows-drivers-rs` sufficiently maintained and does it cover the
  required callbacks? Otherwise choose a reviewed minimal C KMDF shim or
  postpone; production Rust needs a second gate.
- Confirm supported OS editions/architectures and Administrator Protection /
  15031/15032 behavior in the lab.
- Confirm fail-open behavior on service loss for any future enforcement phase.
- Confirm signing owner, EV certificate budget, Partner Center holder, and
  HLK/WHCP plan before committing to production work.

## 10. Agent handoff checklist

1. Read `AGENTS.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`,
   `docs/UAC-AUDIT-MODE.md`, `docs/ROADMAP.md`, `docs/adr/0001-kernel-driver-gate.md`,
   and `docs/WORKSTREAMS.md`.
2. Preserve existing user-mode behavior, ACLs, named-pipe checks, and UAC
   audit guarantees; the driver must not weaken them.
3. Do not add driver code until Phase 0 is separately approved and scoped.
4. Keep test drivers and VM images local/offline; never commit signing keys,
   EV certificate material, tenant data, or customer endpoints.
5. Report source changes, local build/test evidence, Windows VM evidence
   (test-signed only), and signing status separately. Do not claim driver
   signing or enforcement that was not exercised.
