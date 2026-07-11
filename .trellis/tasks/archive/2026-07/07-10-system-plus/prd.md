# Build and deploy System Plus

## Goal

Deliver a standalone operator control plane for NewAPI that observes and safely maintains channel pools through documented management APIs only. It must preserve NewAPI as the data plane, keep upstream keys out of System Plus persistence, require independent approval for changes, survive restarts without duplicating side effects, pass repeated automated and browser verification, and run as a production build on the current Windows host.

## Background and Scope

- Source requirements: `C:/tmp/NewAPI_管理员接口_外置运维号池方案.md`.
- Confirmed upstream source: `https://github.com/talex-touch/mesh-api` (public fork of `QuantumNous/new-api`). Its current `router/api-router.go` confirms `/api/status`, channel route registration, Admin log access, and Root-only `/api/option`; its source is used only to pin management API contracts, never as a database or code dependency.
- The repository has no application code. The delivery therefore includes the backend, durable store, scheduler/worker, operator console, tests, production build, and local deployment assets.
- Available deployment runtimes are Node.js 24 and Python 3.13; Docker is unavailable.
- This release implements the document's Phase 1 read-only observability and Phase 2 approved channel lifecycle. Phase 3 automated user/Token governance is intentionally out of scope because the source document marks it as later/optional.
- A real NewAPI base URL, version, Admin user ID, and Admin Access Token were not supplied. The deployed service must be safe and useful in an unconfigured state; integration behavior must be proven against a faithful contract server, and real-instance activation must require explicit runtime configuration rather than a fake fallback.

## Requirements

### R1 — Architecture Boundary

- System Plus shall be a separate application and shall never read or write the NewAPI database.
- All NewAPI interaction shall go through an allowlisted management base URL and documented HTTP APIs.
- The service shall use an `Admin` bearer token plus optional `New-Api-User`; it shall not require or expose `Root` capability.
- The automated write surface shall be limited to channel creation, approved channel updates, single-channel tests, per-channel balance refresh, and enable/disable transitions. Root options, user deletion, log deletion, channel bulk deletion, and destructive cleanup shall not exist in the application API or UI.

### R2 — Identity, Authorization, and Approval

- Operators shall authenticate with stable user IDs, scrypt-protected passwords, TOTP MFA, opaque server-side sessions, and default-deny roles that distinguish requester, approver, operator, auditor, and administrator access. No shared or default credential is allowed.
- Every state-changing channel operation shall follow immutable `plan → independent approval → apply` stages.
- The approver shall be a different authenticated subject from the requester. Approval shall bind to the exact canonical plan hash, target, preconditions, capability snapshot, and expiry; any edit, re-plan, target change, or expiry invalidates prior approval. Apply requires an authorized operator and fresh action-bound MFA proof.
- API mutations shall enforce current authorization, exact Origin, session-bound CSRF proof, optimistic version/precondition checks, and replay protection independently of UI controls.

### R3 — Secret Handling

- NewAPI Admin tokens and webhook secrets shall enter the process only through runtime secret injection; the database stores references, never plaintext values.
- An upstream provider key shall be accepted only when applying an already-approved provisioning/rotation plan, used synchronously to create a disabled NewAPI channel, then discarded.
- System Plus persistence, structured logs, durable jobs, alerts, error responses, audit records, and browser state shall never contain an upstream key, Admin token, full `Authorization` header, or unredacted provider response that may echo credentials.
- Only an irreversible keyed fingerprint and safe mask suffix may be retained for an upstream key.

### R4 — Domain and Durable State

- Persist instances, pools, pool members/channel mappings, channel snapshots, operations, approvals, durable jobs, health checks, alerts, and append-only audit events.
- Member lifecycle shall support `DRAFT`, `PENDING_APPROVAL`, `PROVISIONING`, `VERIFYING`, `ACTIVE`, `QUARANTINED`, `DRAINING`, `DISABLED`, and `RETIRED`; configuration drift shall be represented explicitly.
- Audit events shall be hash chained, ordered, attributable, and verifiable. Signed checkpoints and export shall support off-host preservation; the local database alone is explicitly tamper-evident rather than host-administrator-proof.
- Schema initialization and migrations shall be deterministic and restart-safe.

### R5 — NewAPI Adapter

- Implement status, channel list/query/create/update, group list, log list, task list, model discovery, single-channel test, and per-channel balance refresh capabilities behind one validated adapter. Exact method/path/body/status/profile mappings shall be captured from the deployed `talex-touch/mesh-api` revision and stored in the external capability profile.
- Normalize documented response envelopes while preserving unknown fields only as redacted summaries. Record a version/capability snapshot and stop writes on incompatible or structurally unknown responses.
- Classify authentication/authorization failures, rate limits, upstream channel failures, low balance, NewAPI unavailability, invalid responses, and configuration drift distinctly.
- Base URLs shall be selected from deployment configuration, normalized, HTTPS-enforced outside explicit local/test mode, and blocked from redirects or address changes outside the configured origin.

### R6 — Observability and Automation

- Durable scheduled jobs shall perform NewAPI liveness, channel/group/log/task snapshots, usage/error aggregation, model capability observation, and drift detection at configurable intervals. Single-channel tests and balance refreshes may be scheduled only after the target capability profile proves and explicitly enables their operational side effects; collection-wide forms are never used.
- Observational failures shall create auditable health/alert state without enqueuing a NewAPI mutation. Health/balance probes that generate upstream traffic or update NewAPI cached state remain isolated, rate-limited capabilities rather than being mislabeled as pure reads.
- `401/403` and repeated channel failures shall quarantine the System Plus member and alert by default; automatic NewAPI disablement requires a separately approved policy.
- `429` shall cause bounded backoff and alerting only; it shall never rotate or switch keys to evade provider limits.
- Ambiguous write timeouts shall not be blindly retried. The operation shall enter reconciliation, inspect actual NewAPI state, and require safe resolution before another external mutation.

### R7 — Channel Lifecycle and Rotation

- Provisioning shall create a uniquely named, disabled channel; discover models; test only that channel; validate the target group; enable it only after verification; then re-read and compare its approved configuration summary.
- Idempotency keys and transactional leases shall prevent duplicate in-process execution. External side effects shall use deterministic names/fingerprints and reconciliation because NewAPI does not document idempotent POST semantics.
- Failed provisioning shall retain a disabled channel and audit evidence and shall never auto-delete it.
- Rotation shall provision and verify a new disabled channel, copy only allowlisted approved policy fields, enable it, move the old channel through `DRAINING`, disable it after the configured stable window, and preserve rollback until separately approved retirement.

### R8 — Operator Console

- Provide accessible, desktop-first screens for login, dashboard, instances, pools and members, operation plans/approvals, alerts, health/drift details, jobs, and audit verification.
- Every dangerous action shall show target, exact diff, approval identity, expiry, preconditions, and resulting state. Secret inputs shall be one-time, non-persistent, non-prefilled, and cleared after submission.
- Loading, empty, stale-data, permission-denied, NewAPI-unavailable, reconciliation-required, and partial-success states shall be explicit.

### R9 — Deployment and Operations

- Produce a reproducible production build and single-node startup path suitable for the current Windows host without Docker.
- Production startup shall validate configuration, create no insecure default users, bind to the configured interface, expose liveness/readiness endpoints, use graceful shutdown, and persist data outside build artifacts.
- Provide setup commands for two initial operators, secret injection, audit verification/export, database backup, schema migration, start/stop, and rollback to the previous build/database backup.

## Acceptance Criteria

- [ ] AC1: A production build starts on the current host, serves the console and health endpoints, survives a restart with its durable state intact, and clearly reports `not configured` rather than attempting fake NewAPI calls when no instance secret is supplied.
- [ ] AC2: Contract tests prove all R5 read capabilities, authentication headers, response normalization, timeout/error classification, origin pinning, redirect rejection, and incompatible-response write lockout.
- [ ] AC3: End-to-end provisioning creates a disabled channel first, tests only that channel, enables only after success, re-reads configuration, and records an attributable audit chain; a failed test leaves the channel disabled.
- [ ] AC4: End-to-end rotation verifies the new channel before cutover, supports rollback during draining, disables the old channel only after the stable window, and never auto-deletes either channel.
- [ ] AC5: Repeated/parallel apply requests with the same idempotency key produce at most one planned execution and reconcile ambiguous external outcomes without blindly repeating `POST`.
- [ ] AC6: Approval tests reject self-approval, replayed MFA proof, stale/expired approval, altered plan payloads, changed capability/target/preconditions, unauthorized roles, and mutation requests without valid Origin/CSRF proof.
- [ ] AC7: Secret-leak tests use canary values and prove those values are absent from the database, logs, jobs, alerts, audit exports, API responses, and rendered browser DOM after success and failure paths.
- [ ] AC8: Scheduler tests distinguish NewAPI downtime, channel failure, low balance, rate limiting, invalid responses, and drift; capability-gated probes never use collection-wide routes, and `429` produces backoff/alert behavior with no rotate/enable/disable call.
- [ ] AC9: The write API and console expose no Root option, user/log deletion, channel bulk deletion, or destructive cleanup capability.
- [ ] AC10: The console supports the R8 screens and critical approval/apply flows with keyboard-accessible controls and explicit safety/error states.
- [ ] AC11: Audit verification detects mutation or deletion in an exported chain, and backup/restore plus restart preserve operation, alert, and pool state.
- [ ] AC12: Three separate verification passes succeed after implementation: full automated suite, clean-state regression/build suite, and production-mode API/browser pre-deployment suite.
- [ ] AC13: The production build is launched on the target host and post-deployment smoke checks confirm liveness, readiness, authentication, dashboard rendering, authorization, and persistence across one restart.

## Out of Scope

- Modifying NewAPI source code, schema, database, routing, or deployment.
- Root system settings, ratios, billing/recharge, user deletion, credential-reset flows, historical log deletion, or bulk channel deletion.
- Distribution or display of provider keys to team members.
- Automated creation/freezing of NewAPI users or downstream Tokens, per-member billing, and broader Phase 3 governance.
- High availability, multi-region scheduling, and a claim of tamper-proof audit on one local SQLite host; the design must keep a clear migration path for those requirements.
