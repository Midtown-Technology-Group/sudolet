# Sudolet kernel driver (Rust) specification

Status: proposed, not implemented  
Audience: implementing engineers or delegated agents working on Sudolet  
Related: [ARCHITECTURE.md](ARCHITECTURE.md), [UAC-AUDIT-MODE.md](UAC-AUDIT-MODE.md),
[ROADMAP.md](ROADMAP.md)

## 1. Purpose

Sudolet is currently a user-mode .NET 10 elevation and UAC-audit tool: a
`LocalSystem` service, a standard-user WPF UI, named-pipe IPC, and read-only
`Microsoft-Windows-LUA` ETW observation. UAC enforcement/elevation remains
user-mode work (Milestone 4).

Some future EPM capabilities may require kernel visibility or enforcement that
user-mode ETW, Windows Event Log, WDAC, and AppLocker cannot provide. This
specification defines the first Rust kernel component for that need: a small,
defensive, auditable, default-off driver with a deliberately narrow contract.

**Do not build this driver until a concrete use case cannot be met with
user-mode telemetry, AppLocker, WDAC, or an existing Windows primitive.**
Building a driver adds signing, compatibility, performance, and attack-surface
costs that must be justified before implementation.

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

The driver MUST NOT grant elevation or replace the native UAC prompt. UAC
brokering, reason collection, temporary membership/token handling, and secure
desktop behavior stay in user-mode components and keep their existing review
requirements.

If a task appears to require any prohibited capability, stop and escalate to the
repository owner rather than implementing it.

## 3. Architecture and trust boundaries

```
Sudolet.UI (standard user)
        |
Sudolet.Service (LocalSystem) -------- audit storage / policy / UAC audit
        |
        | DeviceIoControl, SDDL restricted to SYSTEM/Administrators
        v
SudoletKernel.sys (Rust, no_std) ---- documented kernel callbacks
```

Components:

- **`SudoletService`** (existing C# service): owns policy, the driver session,
  audit records, and user-mode enrichment. It is the only intended driver
  client.
- **`SudoletKernel.sys`** (new Rust driver): registers only the documented
  callbacks needed for the approved phase, copies fixed-size telemetry into a
  bounded ring buffer, and serves a small versioned control device.
- **`Sudolet.Kernel.Contracts`** (future C# library): versioned DTOs and
  constants shared with the service. Keep the wire format explicit,
  fixed-width, and `repr(C)`.

Trust assumptions:

- Standard local users are untrusted. They cannot open the driver device or
  send IOCTLs.
- Local administrators are trusted for installation, uninstallation, and
  service administration, matching Windows administration trust. The driver
  still must not expose general-purpose kernel code execution.
- The service is trusted, but the driver must validate every message as if it
  were untrusted: lengths, versions, counts, and buffer alignment.
- If the service disconnects or stops, the driver must remain stable and
  release resources. Telemetry-only phases never block on the service.
- Future enforcement must define fail-open vs fail-closed behavior explicitly.
  Default is fail-open on service loss to preserve endpoint availability, with
  an opt-in policy for stricter deployments.

## 4. Scope by phase

### Phase 0: feasibility and toolchain proof (required first)

- Prove a minimal Rust `no_std` KMDF/WDF driver builds with the pinned WDK and
  Rust toolchain and loads/unloads in an isolated test-signed Windows 11 VM.
- Confirm `windows-drivers-rs` (or the selected WDK bindings) covers every
  required callback and WDF API. Record missing bindings before choosing a
  fallback.
- A small isolated C ABI shim is acceptable only for an API the Rust bindings
  cannot express; no business logic in the shim.
- No production device, no service integration, no signing purchase yet.

### Phase 1: read-only process telemetry (first usable scope)

- Register documented process creation/termination notifications.
- Publish fixed-size process events to the service through a bounded ring buffer.
- Service enriches events in user mode (user/SID/session, image metadata,
  signature/publisher, SHA-256) using existing safe patterns.
- No blocking, no enforcement, no file/registry/network callbacks.
- Driver is opt-in and disabled by default.

### Phase 2: hardening and operational readiness

- Versioned ABI negotiation, queue overflow counters, health/status query,
  clean unload under load, service stop/restart behavior.
- Windows CI compilation/static checks; Driver Verifier and load/unload stress
  in a disposable Windows VM.
- Performance baseline and documented event-loss behavior under load.
- Prepare EV certificate + Microsoft Hardware Developer Program signing path;
  keep test signing confined to lab VMs.

### Phase 3: enforcement or additional callback classes (separate approval)

Process blocking, file/registry minifilters, network filtering, or
`consent.exe` correlation are **not** part of the initial implementation. Each
requires a new threat model, performance review, explicit product approval, and
its own tests. Prefer AppLocker/WDAC or existing Windows mechanisms where they
cover the requirement. Never call user-mode code synchronously from a process
creation callback; any future enforcement must evaluate an immutable policy
snapshot in kernel mode with bounded work, no deadlock path, and a documented
fail-safe policy.

## 5. Rust implementation requirements

Repository layout (to be added only when Phase 0 starts):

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

- `#![no_std]`, panic = abort, no unwinding, no dynamic allocation in hot
  callbacks unless a bounded allocation is proven necessary and reviewed.
- Prefer no heap at all. If a kernel allocation is unavoidable, use tagged,
  bounded WDK allocations and free on every error path.
- No `static mut`; use kernel spinlocks/interlocked operations with documented
  lock ordering. Do not call blocking APIs at DISPATCH_LEVEL.
- Every `unsafe` block carries a `// SAFETY:` invariant explaining validity,
  lifetime, alignment, and IRQL assumptions. Keep `unsafe` in small wrappers.
- `#[repr(C)]` ABI structs use explicit integer widths and reserved fields;
  reject unknown flags/versions rather than guessing.
- Fixed-size event records only. No kernel pointers in shared buffers. Zero
  initialize output buffers; copy with validated lengths.
- No floating point, recursion, large stack buffers, or unbounded loops in
  callbacks. Cap every queue and work item.
- Kernel event path must be non-blocking: enqueue or increment a drop counter;
  never wait for user mode while holding a lock or in a process callback.
- Use only documented, version-independent WDK APIs. Do not depend on
  unexported symbols, OS build-specific struct layouts, or patch guards.
- Logging goes through the service. The driver should not write secrets or
  user command lines into kernel buffers.

### Device and IOCTL contract

- Control device: `\Device\SudoletKernel` with a security descriptor granting
  full control only to `SYSTEM` and `BUILTIN\Administrators`. Do not expose a
  DOS device symlink unless the service requires one; open the device directly
  from the `LocalSystem` service.
- Use `METHOD_BUFFERED` IOCTLs with explicit input/output sizes. Reject zero,
  short, oversized, and mismatched buffers.
- Initial allowlisted IOCTLs:
  - `IOCTL_SUDOLET_QUERY_ABI`: returns ABI version, capability flags, and
    struct sizes.
  - `IOCTL_SUDOLET_SET_CONFIG`: telemetry enable/disable and bounded queue
    limits; validates all fields.
  - `IOCTL_SUDOLET_GET_EVENTS`: returns a bounded batch of fixed-size records
    plus dropped-event counter and sequence number.
  - `IOCTL_SUDOLET_RESET_STATE`: clears queued telemetry for tests/service
    restart (no security-impacting state).
- Explicitly forbidden IOCTLs: read/write kernel memory, read/write arbitrary
  process memory, open/protect/terminate arbitrary processes, duplicate or
  modify tokens, load drivers/images, set callbacks by address, or execute
  supplied code.
- The service must handle `STATUS_BUFFER_TOO_SMALL`, `STATUS_INVALID_PARAMETER`,
  and device removal without crashing. The driver must handle service closure
  while requests are pending.

### Process event record (Phase 1 minimum)

The exact ABI is finalized in Phase 0, but each record must include:

- ABI version and record type
- sequence number
- event timestamp (kernel UTC)
- process ID and parent process ID
- process creation time (to reduce PID-reuse ambiguity)
- bounded fixed-size image path (UTF-16, explicitly length-prefixed; truncated
  paths marked as truncated)
- event flags (created/exited/truncated/dropped context)

User-mode enrichment, never kernel PEB parsing, supplies user/SID/session,
signature, publisher, and hashes where required. If an image path cannot be
resolved safely, record `unknown` rather than guessing.

## 6. Testing and acceptance

Phase 0 acceptance:

- [ ] Rust + WDK build is reproducible on a Windows build host/VMs.
- [ ] Driver loads, serves `IOCTL_SUDOLET_QUERY_ABI`, and unloads cleanly in a
      test-signed offline VM.
- [ ] Toolchain, WDK, and missing-binding decisions are documented.

Phase 1 acceptance:

- [ ] Driver is default-off and read-only; no process creation is blocked.
- [ ] Process create/exit records arrive in the service with correct ordering,
      bounded size, and overflow accounting.
- [ ] A standard user cannot open the device or issue IOCTLs.
- [ ] Malformed/short/oversized IOCTL buffers are rejected without crash or
      memory exposure.
- [ ] Service stop/restart and driver unload during traffic are clean.
- [ ] Driver Verifier (memory, IRQL, handle, low-resources where applicable)
      passes repeated load/unload and traffic runs without a bugcheck.
- [ ] Unit/property tests cover protocol validation and ring arithmetic; a
      fuzz harness covers malformed telemetry/IOCTL parsing.
- [ ] Audit/event output is written through the existing protected service
      storage and avoids secret leakage.

Before any production release:

- [ ] EV code-signing certificate and Microsoft Hardware Developer Program
      registration are available.
- [ ] Driver package is signed through Microsoft attestation or WHQL/HLK as
      appropriate; test signing is never shipped.
- [ ] Windows 10 22H2 / Windows 11 23H2+ / supported Server builds are covered
      by the test matrix.
- [ ] Source remains GPLv3-compatible and published with corresponding source;
      no tenant credentials or private artifacts are committed.

## 7. Open decisions (resolve before Phase 0 implementation)

- Confirm the first concrete kernel feature is process telemetry, not file or
  registry filtering or enforcement.
- Confirm whether `windows-drivers-rs` supports the required callbacks well
  enough; otherwise decide on a minimal reviewed C shim or postpone.
- Confirm minimum supported Windows versions and target architectures (x64
  first; ARM64 only if explicitly in scope).
- Confirm fail-open behavior on service loss for any future enforcement phase.
- Confirm budget and ownership for EV certificate, Partner Center registration,
  and attestation/WHQL validation.

## 8. Agent handoff checklist

1. Read `SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/UAC-AUDIT-MODE.md`,
   `docs/ROADMAP.md`, and this specification.
2. Preserve existing user-mode behavior, ACLs, named-pipe checks, and UAC
   audit guarantees; the driver must not weaken them.
3. Do not add driver code until Phase 0 is separately approved and scoped.
4. Keep test drivers and VM images local/offline; never commit signing keys,
   EV certificate material, tenant data, or customer endpoints.
5. Report source changes, local build/test evidence, Windows VM evidence
   (test-signed only), and signing status separately. Do not claim driver
   signing or enforcement that was not exercised.
