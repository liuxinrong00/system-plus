# Implement all open system-plus issues

## Goal

Resolve GitHub issues #1 through #5 so System Plus reports unavailable capabilities honestly, enforces a safe deployment boundary, restores a usable rotating CSRF proof, executes approved NewAPI operations durably, and proves the complete behavior with offline end-to-end tests.

## Background

- The supplied GitHub search contains five open issues and no pull requests. The repository has no current or historical pull request and only the `master` branch.
- The original System Plus design requires explicit unavailable UI states, a fixed trusted origin, secure production cookies, durable fenced jobs, failure classification, reconciliation, and a mock-NewAPI contract suite.
- Current evidence: query routes return `[]` (`src/server/app.mjs:34`); session recovery returns a literal unusable token (`src/server/app.mjs:26`); runtime transport safety is represented only by `production` and optional `origin` (`src/config/runtime.mjs:17`); startup does not assemble NewAPI or worker components (`src/main.mjs:10-17`); credential consumption moves directly to `OUTCOME_UNKNOWN` without dispatch (`src/services/system.mjs:67`).

## Requirements

### R1 — Honest query capability semantics (#1)

- `GET /api/v1/instances`, `/health`, `/drift`, and `/jobs` must return real traceable data or a stable capability-unavailable problem response, never a fabricated empty collection.
- The console must distinguish empty, unavailable, and observation-failed states.

### R2 — Safe transport and cookie deployment (#2)

- Non-loopback listening must be rejected unless production TLS termination, a fixed trusted origin, secure-cookie behavior, and trusted-proxy handling are explicitly configured.
- Production session cookies must always use `Secure; HttpOnly; SameSite=Strict`; loopback HTTP development must continue to work.

### R3 — Executable NewAPI lifecycle (#5)

- Startup must assemble configured target policies, capability profiles, NewAPI clients/adapters, a durable executor, scheduler, and reconciliation processing.
- Approved and reauthenticated operations must persist jobs before execution and map success, known pre-dispatch failure, and ambiguous post-dispatch outcome to `SUCCEEDED`, `FAILED_SAFE`, and `OUTCOME_UNKNOWN` respectively.
- Restart recovery, deduplication, leases/fencing, optimistic versions, and reconciliation must prevent blind duplicate side effects and converge observable outcomes.
- Provider credentials must remain bounded in memory, be best-effort zeroed in `finally`, and never enter durable state, audit, errors, or logs.

### R4 — Rotating CSRF recovery (#4)

- Authenticated session recovery must atomically rotate the persisted CSRF hash and return the new opaque token.
- The previous token must immediately fail; missing, revoked, and expired sessions must not disclose a token.
- Concurrent recovery must not leave multiple valid CSRF proofs.

### R5 — Offline end-to-end contract coverage (#3)

- A local mock NewAPI must cover create/update/enable/disable, destination and authentication behavior, response limits and malformed responses, timeout/non-2xx/send-state failure classes, durable jobs, restart recovery, dedupe/version conflicts, reconciliation, CSRF recovery, and one-use/expired reauthentication.
- At least one test must exercise HTTP → operation → executor → mock NewAPI → persisted observation → reconciliation without external credentials or network access.

## Acceptance Criteria

- [ ] AC1: Every acceptance criterion in GitHub issues #1 through #5 is covered by an observed automated or browser smoke scenario.
- [ ] AC2: Existing build, clean-state, and production verification commands pass after the five changes are integrated.
- [ ] AC3: Each merged change closes its linked issue and leaves `master` with no open implementation PR from this batch.
- [ ] AC4: No provider-key or Admin-token canary appears in SQLite/WAL/SHM, jobs, audit, logs, API responses, or rendered browser content.

## Out of Scope

- NewAPI Root, deletion, bulk mutation, user management, billing, or generic proxy capabilities.
- Connecting to a real NewAPI deployment or inventing unconfirmed capability-profile wire fields.
- High availability beyond the existing single-process SQLite deployment model.

## Delivery Decision

- Follow the issues directly: one branch and one independently verified pull request per issue, merged in dependency order. Issue #3 is last because it proves the execution chain delivered by #5.
