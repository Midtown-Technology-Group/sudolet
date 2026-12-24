# IPC v2 and user-initiated elevation

**Proposed for owner review · W4 · Refs #7.** This document changes no
runtime behavior. [Security limitations](../SECURITY.md) still apply. Today
the service checks the reason for an administrator grant, while only the UI
enforces `RequireAuthenticationForPrivileges`. The [current launcher](ARCHITECTURE.md)
requests membership before calling Windows. These are separate decisions in v2.

## Security boundary

Treat every local client, including the installed UI, as untrusted. An eligible
interactive user can write arbitrary frames, run concurrent clients, switch
sessions, substitute files and abandon requests. Protect membership, the
service's authority, the user's authentication proof and the exact launch
intent. Trust the Windows token boundary, LocalSystem service, protected policy
and an independently approved authentication provider. A compromised OS,
administrator or provider is outside this model.

| Threat | Required result |
| --- | --- |
| Direct client skips UI, fabricates a success flag or selects an older protocol | Service applies current policy on every grant path. No legacy grant escape. |
| Another session, recycled session number or changed token presents a pending request | Reject before dispatch, even for the same account. |
| Concurrent completion, delayed proof, restart or lost reply | At most one dispatch. No automatic retry or recovery of a pending grant. |
| Client changes the operation, arguments or executable after confirmation | Only the stored intent can be dispatched. Fail closed on uncertain file continuity. |
| Misleading UI, forged telemetry or unrelated native elevation | Never infer consent from client state, process ancestry or [audit events](UAC-AUDIT-MODE.md). |

A compromised process in the same logon can misrepresent a prompt. Token
matching alone cannot prove user intent. Require trusted transaction display
for claims of informed approval. Sudolet cannot restrict independent Windows
launches or confine temporary administrator membership to one program.

## Keep the pipe boundary

Retain `Sudolet.AdminGroup`, first-instance protection, the SYSTEM and
Administrators full-control ACL and the exact existing INTERACTIVE client
rights without instance creation. Verify SYSTEM ownership on every client
connection before sending anything. Ownership does not attest a signed service
binary. Keep bounded instances, newline JSON, one exchange per connection,
4,096-byte frame limits, two-second server I/O deadlines and structured errors.
Reject malformed, duplicate, unknown or oversized fields and unsupported
versions. Never wait for a human while holding a pipe instance or store lock.

For **each** exchange, after reading the request, use the server's existing
impersonation and `UserIdentitySnapshot.Capture` path. Capture token session ID
and logon authentication ID (LUID) alongside that snapshot from the same token.
Keep all group SIDs including deny-only entries for denial checks. Preserve
group attributes so deny-only membership cannot confer permission. Reject
missing evidence, restricted, network, non-interactive, remote-interactive and
session-zero callers. Require an active unlocked local session. Always revert
before policy, provider or privileged work. Preserve fail-fast on reversion
failure. Never retain an impersonation token across exchanges.

Keep the initial immutable snapshot for authorization and dispatch. Compare
the fresh completion snapshot against it, including user SID, session, logon,
restriction and authorization-relevant group attributes. Deny any mismatch.
Never select a beneficiary using a supplied identity, PID, console user or
account-name lookup. Deny rules win. Queries confer no authority.

## Two exchanges, one decision

1. **Begin** carries explicit version 2, operation (`GrantSelf` or
   `Launch`), reason and, for launch only, target and ordered argument vector.
   Check caller, effective policy, eligibility, reason and operation schema.
   Resolve the target as described below. Reject before issuing a challenge
   on any failure.
2. **Challenge** returns a random opaque request ID, provider challenge,
   required method, service-resolved summary and remaining lifetime. The
   service stores the immutable intent and caller in memory. Bind a fresh
   256-bit random nonce to the service instance and audience, version, ID,
   caller tuple, operation, validated reason, grant duration or W3 identity
   and exact argument boundaries, policy revision, method and deadline.
   Use a versioned, unambiguous length-prefixed encoding for the provider's
   challenge digest. Never hash client JSON as the authoritative intent.
3. **Complete** carries version, ID and provider assertion only. Reconnect
   and verify both endpoints again. Atomically claim the pending record once
   before proof verification. Only the winner can proceed. Verify the assertion
   against the stored challenge and caller, then recheck active logon, deadline,
   effective policy, reason and target immediately before dispatch. Serialize
   invalidation and the final decision so a concurrent cancellation or policy
   change that wins first prevents dispatch. Any failure burns the claim.
4. **Result** returns a coarse outcome and correlation ID. A grant uses the
   existing serialized self-add path, including earlier expiry, untracked
   administrator handling and rollback. A launch decision cannot call self-add.
   After dispatch, loss of the reply means outcome unknown. Query existing
   state where possible. Never repeat the action from a cached assertion.

Proposed limits for review are 60 seconds on a service monotonic clock,
one pending request per logon and 64 globally, with per-caller rate limits.
Reject at or after deadline. Bound verification work too. Cancel by ID with
the same caller checks. Invalidate on lock, disconnect of the Windows session,
logoff, suspend, policy change or service stop. A normal pipe close between
exchanges is expected. Release handles and discard proof material on every
terminal path. Restart starts empty. Unknown, consumed and expired IDs all
return a generic rejection. Cancellation after dispatch cannot undo an action.

### Proof and rollout

Require fresh verification for every broker launch and whenever grant policy
requires authentication. Only an explicit service policy permitting a grant
without step-up can omit its assertion. Still require both exchanges. Policy
read failure denies. A candidate is a user-verifying platform authenticator
with a previously enrolled, protected account-to-key mapping. The service
must validate the provider signature, trust and revocation state, audience,
challenge, user verification and binding to the captured SID. Enrollment and
key replacement require separate administrative controls. Never accept a
client-selected verification key, reusable password, UI boolean, ambient
logon or an unrelated Hello success. No credential collection over the pipe.

Provider choice remains open. Require evidence of supported Windows client
and service integration, trusted display, offline behavior, recovery and
bounded assertion size before enabling it. Unsupported providers, unavailable
trust data or proofs that cannot fit the frame deny without fallback.

Upgrade clients before cutover. Preserve v1 read queries and tracked
self-removal with `UserRequest` only. At cutover reject all v1 adds with an
upgrade-required error, including omitted versions that default to v1. Route
every grant entry through the same service gate. A v2 client must refuse a
v1-only server for privileged requests. Rollback disables new grants and
launches while preserving removal, expiry and logoff cleanup. Never silently
restore UI-only authentication.

## Launch and native Windows consent

A user explicitly chooses Run with Sudolet and confirms the service-resolved
intent. Start with policy-approved local executables only, no arguments,
scripts, interpreters, installers or arbitrary working directories. Reject
unsupported inputs. No background triggers or ETW-driven launches.

Depend on the published [W3 contract](WORKSTREAMS.md#w3--canonical-target-identity-and-publisher-inspection)
(#6). Require one service-inspected handle with caller access checked,
canonical path, stable volume/file identity, SHA-256 and publisher verdict.
Retain the handle through handoff. Deny ambiguous, replaced, unsigned,
invalid or unavailable results. Require explicit catalog verification and
policy support for catalog signatures. Trust alone never authorizes a file.
Revalidate identity and policy at completion. Avoid privileged client-directed
path lookups and network access.

The service brokers a decision for that exact request. The interactive,
unelevated client invokes the existing owned Windows `runas` flow once on
approval. Windows alone controls credentials, consent and the resulting
identity. No SYSTEM child, generated credentials, token manufacture, prompt
dismissal or automation, hooks, injection into `consent.exe`, secure-desktop
interaction or UAC policy changes. On denial, cancellation or timeout, stop.
Never retry automatically or fall back to granting membership.

**Release blocker:** a path-based shell call can reopen a different object.
A retained handle and a last-minute comparison alone do not guarantee which
image Windows starts. An untrusted client can also ignore the decision.
Keep launch disabled until an independently reviewed Windows handoff proves
the required continuity through image selection, or the owner explicitly
limits the feature to advisory decisions with no additional privilege.
Single-use applies to service dispatch. It cannot constrain arbitrary calls
to Windows. Standard users may still need administrator credentials.

[Administrator protection](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection/)
can use a separate managed account for elevation. Keep requester and observed
execution identity separate. Never treat the elevated identity as proof for
the original caller. Validate on/off by OS build. Can the handoff preserve
file identity across the profile change? Which identities and process lifetime
are observable after cancellation, account switching or Hello failure?
Leave unsupported combinations disabled and missing outcomes unknown.

Record correlation ID, policy revision, operation, reason category, approved
target digest, decision, method and separately observed outcome/lifetime in
protected, retention-limited audit storage. Omit raw reasons, arguments,
credentials, proofs, challenges and personal identifiers. Approval alone
never establishes process start or exit.

## Implementation and acceptance gates

1. **Before privileged edits**, obtain owner approval of the provider,
   enrollment, version transition, policy defaults and launch boundary,
   W3's published interface and independent security review of this design.
   Coordinate UI, Settings, service and security documentation with their
   owners. No driver dependency.
2. **Pure protocol tests** with a fake clock, verifier and dispatch counter
   must show zero calls for missing or invalid proof, changed fields, wrong
   audience, stale policy, exact expiry, cancellation and restart. Race two
   completions and require at most one call, including a failed first attempt.
   Test quotas, cleanup and lost responses.
3. **Disposable snapshotted Windows VMs only** for privileged tests. Extend
   `PipeProtocolIntegrationTests` and `PipeIntegrationTests` with direct v1/v2
   clients, omitted versions, same SID in another session, recycled session ID,
   RDP, lock/logoff and token changes. Assert unchanged membership, store and
   launch count on rejection. Keep existing framing, timeout, ACL, owner,
   network/restricted token, authorization, expiry and removal cases green.
4. **Before activation**, exercise the [roadmap matrix](ROADMAP.md#windows-test-matrix),
   including domain online/offline, standard and existing admins, native UAC
   approve/deny/cancel, Administrator Protection, replacement and reparse
   races, upgrade and rollback. Require sanitized evidence, independent code
   review, coordinated architecture/security updates and owner sign-off on
   signing, handoff and supported configurations. Unverified cases stay off.
