# Open Issues Integration Design

## Delivery Boundary

The parent task coordinates five child pull requests. Each child starts from the newly merged `master`; no compatibility shim or stacked unmerged dependency remains. Merge order is #1, #2, #4, #5, then #3. Issue #3 is last because it hardens the final integrated contract.

## Architecture

```text
Browser
  -> fixed-origin HTTP API
  -> SystemService
  -> SQLite Store
  -> durable operation job
  -> OperationExecutor
  -> target registry
  -> pinned NewAPI adapter
  -> safe observation + audit
  -> reconciliation job when outcome is ambiguous
```

### Query capability boundary (#1)

Unwired list routes return one stable `CAPABILITY_UNAVAILABLE` problem contract. The console maps that code to a dedicated unavailable presentation; a successful empty array remains an empty state and other failures remain observation/request failures.

### Deployment boundary (#2)

Runtime configuration owns the trusted origin and cookie mode. Loopback HTTP receives a deterministic configured origin. Non-loopback binding is legal only behind an explicitly declared trusted reverse proxy with TLS termination, production mode, HTTPS origin, and Secure cookies. Request `Host` and arbitrary forwarded headers never establish origin trust.

### Session recovery boundary (#4)

The server authenticates the opaque session cookie, issues a new opaque CSRF token, and performs compare-and-swap from the authenticated `csrf_hash` to the new hash. A racing request loses the CAS and receives a conflict without token material. Logout and authentication failures retain their existing semantics.

### Execution boundary (#5)

Target configuration is compiled into immutable address policies, capability profiles, clients, and adapters at startup. SQLite stores only target identity/capability metadata; Admin tokens remain in bounded process memory and provider credentials remain request-scoped.

Operation apply persists a secret-free deduplicated job and operation dispatch intent before network I/O. The immediate credential-bearing executor owns the provider-key buffer and clears it in `finally`. Adapter results persist a safe normalized observation, external channel ID, member lifecycle, operation state, and audit event in short local transactions.

Pre-send failures are terminal `FAILED_SAFE`. Any mutation failure whose request bytes may have been sent becomes `OUTCOME_UNKNOWN`; the original mutation is never retried. A reconciliation job reads by the persisted channel ID or deterministic channel name and converges the operation based on observed state. Expired leases on a dispatching credential operation also become reconciliation because process death cannot prove that no bytes were sent.

### Contract verification boundary (#3)

A local mock NewAPI uses an explicit test-only address policy and a complete test capability profile. It records requests, applies deterministic state, and exposes controlled pre-send, post-commit disconnect, timeout, oversized, malformed, and non-2xx behaviors. Tests assert domain state, durable jobs/observations, audit evidence, and secret absence rather than source text.

## Data Contracts

- Problem details: `501`, `application/problem+json`, code `CAPABILITY_UNAVAILABLE`, safe capability identifier.
- Runtime transport: fixed normalized `origin`, derived `sessionCookieSecure`, and explicit reverse-proxy TLS declaration for non-loopback.
- Job rows: closed kind, operation/member/instance IDs, unique dedupe key, state, lease owner/generation/deadline, attempt count, and safe error class only.
- Observations: operation/member/instance/channel identifiers, normalized safe projection, capability hash, source, and observation time. No raw upstream body or credential-derived display value.
- Reconciliation result: observed success, proven no effect, or unresolved/manual intervention. It never dispatches the original create again.

## Compatibility and Rollback

SQLite schema additions are additive and migration-checksummed. Each PR is independently reversible before later dependent PRs merge. Rolling back application code never triggers compensating NewAPI writes; ambiguous operations remain durable reconciliation work. Existing loopback development configuration remains valid.
