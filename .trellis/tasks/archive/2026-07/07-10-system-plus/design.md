# System Plus Technical Design

## 1. Decision Summary

Build a dependency-free Node.js 24 application because the workstation cannot reach the package registry and Docker is unavailable. One supervised production process serves the HTTP API, static operator console, durable scheduler, and worker. SQLite through Node's built-in `node:sqlite` is the single-node state store. Transient CLI commands handle runtime initialization, users, migrations, backup/restore, and audit export/verification.

The design is production-shaped but honest about single-node limits: local transactions are atomic, external NewAPI effects are not exactly once, and a local hash chain is tamper-evident rather than independently immutable. The adapter and repository boundaries preserve a later move to PostgreSQL, OIDC, and an off-host append-only audit sink without changing HTTP/domain contracts.

## 2. System Boundary

```text
Browser operator console
  ↕ same-origin JSON API, opaque session, CSRF + Origin
System Plus process
  ├─ HTTP router/static assets
  ├─ auth + policy + plan/apply services
  ├─ SQLite repositories, jobs, hash-chain audit
  ├─ scheduler + fenced worker
  └─ target-pinned NewAPI adapter
       ↕ HTTPS, Admin bearer, optional New-Api-User
Configured NewAPI instance
```

System Plus never connects to the NewAPI database and has no generic proxy. A closed operation/endpoint catalog is the only path to outbound requests. Root, deletion, multi-key, bulk, and user-management endpoints have no route or dispatcher entry.

## 3. Runtime and Repository Layout

```text
package.json
.gitignore
config/
  targets.example.json
scripts/
  build.mjs
src/
  server/           # main, app composition, router, static/JSON transport
  config/           # strict runtime/target loading and capability profiles
  db/               # connection, migrations, repositories, audit, jobs
  security/         # scrypt, derived TOTP, sessions, CSRF, redaction, egress
  domain/           # states, canonical plans, transition tables, projections
  newapi/           # pinned client, normalizers, safe errors, profile execution
  services/         # auth, pools, operations, monitoring, dashboard
  worker/           # scheduler, leasing loop, handlers, reconciliation
  cli/              # init, users, migrate, backup, audit, config check
  web/              # semantic HTML, CSS tokens, dependency-free ES modules
 tests/
  helpers/          # temporary runtime, mock NewAPI, fixtures, canary scan
  unit/
  integration/
  security/
  production/
```

Source and tests are ECMAScript modules with JSDoc contracts. The build script copies only runtime source/assets into a fresh `dist/`, verifies syntax/import closure, writes a content manifest, and never copies tests, `.runtime`, Trellis data, or secrets.

## 4. Configuration and Secrets

`SYSTEM_PLUS_CONFIG` points to a non-secret JSON file. The config defines listen host/port, data/log directories, schedule/timeout limits, session policy, target file, and paths to owner-only secret files. Values are validated with exact-key schemas; unknown keys fail startup.

The target file is out-of-band deployment configuration:

- immutable target `id` and display `alias`;
- canonical `baseUrl`;
- Admin token file path and optional Admin user ID;
- explicit allowed resolved addresses/CIDRs when private networking is required;
- explicit `allowHttp` only for local/test targets;
- a versioned capability profile containing only deployment-confirmed routes, methods, envelopes, pagination, field mappings, and enabled/disabled status values;
- `writesEnabled`, default false.

The browser selects target IDs only. No API plan accepts a URL, token path, capability override, method, or upstream path.

Secret files:

- `auth-root.key`: HMAC root for deterministic per-user TOTP seeds; rotating it intentionally requires re-enrollment;
- `fingerprint.key`: HMAC for provider-key fingerprints;
- `audit-signing-private.pem` and public key: Ed25519 signatures for exported checkpoints;
- per-target Admin Access Token file.

All are read at startup with size/mode checks, excluded from logs/health/config responses, and retained only in the owning process. Rotation is a controlled restart. The CLI creates runtime keys and two random bootstrap operators, writes one-time credentials/TOTP enrollment data to an owner-only file, and never prints them. No insecure default user exists.

## 5. Database Model

SQLite pragmas: `foreign_keys=ON`, `journal_mode=WAL`, `synchronous=FULL`, bounded `busy_timeout`, and secure temp storage. Transactions are short and never span network I/O.

Core tables:

- `schema_migrations(version, checksum, applied_at)`
- `users(id, username, display_name, password_salt, password_hash, scrypt_params_json, roles_json, last_totp_counter, disabled_at, version, created_at, updated_at)`; the TOTP seed is derived as HMAC of the runtime auth root and user ID and is never stored
- `sessions(token_hash, user_id, csrf_hash, expires_at, absolute_expires_at, created_at, last_seen_at)` and `reauth_tickets(ticket_hash, session_id, operation_id, action, plan_hash, operation_version, expires_at, used_at)`
- `instances(id, target_key, alias, capability_version, capability_hash, version_hint, shape_summary_json, writes_locked_reason, last_probe_at)`
- `pools(id, instance_id, name, owner_user_id, target_group, status, policy_version, policy_json, created_at, updated_at)`
- `pool_members(id, pool_id, successor_of, channel_id, deterministic_name, provider, key_fingerprint, key_mask_suffix, weight, allowed_models_json, lifecycle, desired_enabled, config_hash, drain_until, version, created_at, updated_at)`
- `channel_snapshots(id, instance_id, member_id, channel_id, normalized_status, models_json, balance, safe_projection_json, config_digest, observed_at)`
- `observation_snapshots(id, instance_id, kind, safe_summary_json, source_cursor, observed_at)` for group/log/task/usage summaries
- `operations(id, type, target_type, target_id, requester_id, state, stage, plan_json, plan_hash, precondition_hash, capability_hash, expires_at, idempotency_key, attempt, external_channel_id, outcome_class, version, created_at, updated_at)`
- `approvals(id, operation_id, approver_id, plan_hash, decision, reason, approved_at)`
- `jobs(id, kind, instance_id, member_id, operation_id, dedupe_key, state, run_at, lease_owner, lease_generation, leased_until, attempts, max_attempts, last_error_class, created_at, updated_at)`; closed job kinds reference typed rows and have no generic payload column
- `health_checks(id, instance_id, member_id, check_kind, result, latency_ms, failure_class, consecutive_failures, observed_at)`
- `alerts(id, instance_id, member_id, rule_key, severity, status, summary_code, first_seen_at, last_seen_at, acknowledged_by, acknowledged_at, recovered_at)`
- `audit_events(seq, event_id, actor_id, action, target_type, target_id, operation_id, plan_hash, correlation_id, safe_payload_json, prev_hash, event_hash, created_at)`
- `audit_checkpoints(seq, event_hash, signature, created_at, exported_at)`

Foreign keys and uniqueness enforce one deterministic channel name per instance and one idempotency key per requester/operation intent. Audit events are inserted by one repository inside the same transaction as state changes. SQLite triggers reject audit update/delete. Startup, export, backup restore, and the Audit screen verify the chain.

Provider fingerprint and suffix exist only for reconciliation/ownership detection. They are never returned by normal API view models or rendered in the console.

## 6. Domain State Machines

### Member lifecycle

```text
DRAFT → PENDING_APPROVAL → PROVISIONING → VERIFYING → ACTIVE
                                        ↘ QUARANTINED
ACTIVE → DRAINING → DISABLED → RETIRED
ACTIVE|DISABLED → QUARANTINED
```

Drift is an orthogonal observation state, not a lifecycle mutation. This release reports drift and never automatically overwrites it.

### Operation lifecycle

```text
PLANNED → AWAITING_APPROVAL → APPROVED
APPROVED + credential-required → AWAITING_SECRET
APPROVED + no credential       → READY
AWAITING_SECRET + valid apply  → DISPATCHING
READY + worker lease           → DISPATCHING
DISPATCHING → VERIFYING → SUCCEEDED | FAILED_SAFE | OUTCOME_UNKNOWN
OUTCOME_UNKNOWN → RECONCILING → SUCCEEDED | FAILED_SAFE |
                                  AWAITING_SECRET | MANUAL_INTERVENTION
PLANNED|AWAITING_APPROVAL → REJECTED | EXPIRED | CANCELLED
APPROVED|AWAITING_SECRET|READY → STALE | EXPIRED | CANCELLED (pre-dispatch only)
```

One transition reducer is the only owner of legal edges. Every transition is compare-and-swap on `version` in one transaction with an audit append. Approval is invalid if the canonical plan hash, capability hash, target, precondition digest, expiry, requester, or approver status changes.

### Job lifecycle

`READY → LEASED → SUCCEEDED | RETRY_WAIT | DEAD | CANCELLED`.

Lease acquisition increments a fencing generation. Expired leases may be recovered only if their operation is known pre-dispatch or read-only. Work whose request may have been transmitted becomes reconciliation, never a retry.

## 7. Authentication and Browser Security

- Local operator identities use random unique IDs, scrypt password hashes with stored salt/parameters, RFC 6238 TOTP seeds derived from a runtime auth root, replay-protected accepted counters, and default-deny roles `REQUESTER`, `APPROVER`, `OPERATOR`, `AUDITOR`, and `ADMIN`.
- Login requires password plus TOTP. Approval/apply consume a one-use, five-minute reauthentication ticket bound to actor, session, action, operation ID/version, and plan hash.
- Sessions are opaque random 256-bit tokens; SQLite stores SHA-256 hashes only. Cookies are `HttpOnly`, `SameSite=Strict`, scoped to `/`, and `Secure` whenever TLS is expected. Session IDs rotate after login/role change and are revoked on logout, password reset, disablement, or privilege change.
- Mutations require exact allowed Host/Origin, an `X-CSRF-Token` whose hash belongs to the session, `If-Match` optimistic version, and an `Idempotency-Key` where applicable. The server checks current authorization/account state for every route.
- Request bodies are never logged. JSON size/depth/string limits are enforced before domain validation. Exact-key parsers reject unknown and prototype-pollution fields. The apply credential is not JSON: it is one bounded `application/octet-stream` body accepted only after the server reserves an immediate execution slot.
- Authenticated responses and secret/apply pages use `Cache-Control: no-store`. Security headers include restrictive same-origin CSP, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and explicit permissions policy.
- Errors expose only safe codes, bounded messages, and correlation IDs. No stack, target body, header, path secret, or raw provider error is returned.

An OIDC adapter is the recommended future production identity source; local TOTP allows this isolated deployment to be complete without an unavailable IdP.

## 8. Internal HTTP API

Success JSON: `{ "ok": true, "data": ..., "meta": { "requestId": "..." } }`. Failures use `application/problem+json` with a safe code, status, message/title, instance, request ID, and optional field errors.

All authenticated application routes are versioned under `/api/v1`. State resources return an `ETag` derived from their local version; transitions require matching `If-Match`. Command creation requires a UUID `Idempotency-Key`; reusing it with the same canonical request returns the existing command and with a different digest returns `409`.

Representative routes:

- `/health/live`, `/health/ready`
- `/api/v1/auth/login`, `/api/v1/auth/logout`, `/api/v1/auth/session`, `/api/v1/auth/reauth`
- `/api/v1/dashboard`
- `/api/v1/instances`, `/api/v1/instances/:id`, `/api/v1/instances/:id/probe`
- `/api/v1/pools`, `/api/v1/pools/:id`, `/api/v1/pools/:id/members`
- `/api/v1/members`, `/api/v1/members/:id`, `/api/v1/members/:id/health`
- `/api/v1/operations`, `/api/v1/operations/:id`, `/api/v1/operations/:id/approve`, `/reject`, `/apply`, `/reconcile`, `/cancel`
- `/api/v1/alerts`, `/api/v1/alerts/:id`, `/api/v1/alerts/:id/acknowledge`
- `/api/v1/health-checks`, `/api/v1/drift`, `/api/v1/jobs`
- `/api/v1/audit`, `/api/v1/audit/verify`, `/api/v1/audit/checkpoint`

Operation creation is a closed endpoint or exact `type` enum for `PROVISION_MEMBER`, `ROTATE_MEMBER`, `ENABLE_MEMBER`, `DISABLE_MEMBER`, `ROLLBACK_ROTATION`, and `RETIRE_MAPPING`. `RETIRE_MAPPING` changes local mapping only after the member is disabled; it never deletes the NewAPI channel. Observation and alert acknowledgment are audited but do not require dual approval. There is no generic NewAPI request route.

List endpoints implement bounded page/page-size/filter/sort contracts and return normalized view models. The console never receives raw NewAPI payloads, provider fingerprints, masks, tokens, secret paths, or encrypted seeds.

## 9. NewAPI Adapter

A capability profile compiles into a closed set of adapter methods. Only source-confirmed default read paths are prefilled; version-sensitive create/update/query/search/model routes and all wire field/status mappings remain write-locked until deployment configuration confirms them.

The outbound client:

1. Resolves the configured hostname and validates every A/AAAA address against the target's explicit address policy.
2. Connects to one validated address while preserving TLS SNI and exact Host.
3. Disables redirects and proxies and limits response bytes/time.
4. Adds bearer/Admin-user headers only after destination validation.
5. Tracks whether request bytes were sent so failures classify as safe pre-send or ambiguous post-send.
6. Parses JSON as unknown, then applies the profile's bounded normalizer. Unknown shapes lock writes.
7. Returns domain results or a closed error class; it never returns/logs a raw response body.

Read capabilities: status, channels, groups, logs, tasks, optional models, one-channel test, and one-channel balance refresh. Write capabilities: create disabled channel and allowlisted update/enable/disable only. Every write uses a deterministic channel name, approved allowlisted projection, precondition/capability digest, and read-after-write verification.

## 10. Plan, Approval, Apply, and Reconciliation

Canonical plans contain version, operation type, immutable target ID, concrete resource IDs, safe desired diff, capability hash, upstream precondition digest, deterministic channel name, failure policy, stable/drain window, credential-required boolean, requester, creation/expiry, and idempotency key. Canonical JSON sorting plus SHA-256 produces `plan_hash`. No key, token, secret reference, URL, raw payload, or unsafe provider text appears in a plan.

Provisioning:

1. Create a DRAFT member and PLANNED operation from non-secret metadata.
2. Generate exact plan and move to AWAITING_APPROVAL.
3. A distinct approver submits a one-use action-bound MFA ticket that binds approval to the hash.
4. Operation becomes AWAITING_SECRET. Apply reserves one immediate execution slot before reading a bounded raw-byte credential body, consumes a second action-bound ticket, validates current preconditions, calculates the HMAC fingerprint, and commits DISPATCHING plus attempt intent before network I/O.
5. Issue one create-disabled request, record whether bytes may have been sent, and best-effort overwrite the owned credential buffer in `finally`. A client disconnect does not produce an automatic retry.
6. Persist returned/reconciled channel ID, discover models if profiled, test only that channel, validate group, and enable only when the approved plan includes it.
7. Re-read the channel and compare approved projection. Success marks ACTIVE/SUCCEEDED. A known test/config failure leaves it disabled and QUARANTINED/FAILED_SAFE.

Rotation creates and verifies a successor before enabling it. The predecessor then enters DRAINING and an approved fenced job disables it after the stable window if preconditions still match. Rollback during draining is a new approved operation. No path deletes either channel.

If create/update may have reached NewAPI but no conclusive result was recorded, set `OUTCOME_UNKNOWN`. Reconciliation searches/reads by deterministic name and safe projection. It may prove success, prove no effect and return to AWAITING_SECRET, or require manual intervention. A generic retry is impossible.

## 11. Scheduler and Monitoring

Startup idempotently seeds recurring secret-free jobs per configured instance:

- liveness;
- channel/group/log/task safe snapshots;
- usage/error summaries;
- model capability observation;
- drift comparison;
- capability-gated, staggered per-member health tests and balance refreshes only when the profile explicitly permits their upstream/cache side effects;
- alert evaluation;
- audit checkpoint.

The scheduler writes due jobs; the worker leases and handles them. Ordinary snapshot handlers receive a read-only adapter that cannot dispatch channel tests, balance refreshes, or mutations. Capability-gated probes use their own rate-limited port. Read network failures use bounded exponential backoff with jitter. `401/403`, `429`, NewAPI unavailable, invalid response, channel failure, low balance, and drift are separate result classes. `429` creates/updates an alert and backoff timestamp; no operation or channel mutation is enqueued. Repeated channel failure quarantines only the System Plus member by default. Automatic NewAPI disablement requires a separate approved operation.

## 12. Console

The dependency-free ES-module console follows the research artifact:

- semantic shell and routes for Overview, Instances, Pools, Members, Health, Drift, Alerts, Operations, Jobs, and Audit;
- lifecycle/health/drift/operation shown independently;
- server-driven capabilities and denial reasons;
- dedicated plan review, approval, apply, and reconciliation views;
- one-time key input only on approved apply;
- explicit loading, empty, stale, unavailable, forbidden, conflict, rate-limit, and outcome-unknown states;
- keyboard operation, visible focus, WCAG 2.2 AA contrast, reduced motion, and contained responsive tables.

The client stores no auth or secret in local/session storage. It keeps the CSRF value in memory, clears the key before processing the response, escapes all external text through DOM text nodes, and contains no raw-HTML or analytics path.

## 13. Deployment, Backup, and Rollback

The CLI supports:

- `init-runtime`: directories, three keys, empty targets, two operators, one-time owner-only enrollment file;
- `config check` and `migrate`;
- `user add/disable/roles`;
- `backup create` using SQLite's consistent backup API plus manifest/checkpoint signature;
- `backup verify` and `restore --to <new path>` (never overwrite a live DB);
- `audit verify/export/checkpoint`;
- `doctor` for permissions, secrets, target profiles, port, and write locks.

Deployment sequence: build to a versioned release directory, initialize/validate runtime, migrate, run production preflight, start bound to loopback, verify health/login/authorization/UI/persistence, then supervise the same command with a reviewed Windows Scheduled Task configured for startup and restart-on-failure. The release uses external `.runtime` data and secrets; LAN exposure requires a trusted TLS certificate, management-interface binding, and source-restricted firewall rules.

Rollback: stop the process, preserve current DB/WAL and logs, verify the pre-deploy backup, restore into a new data directory only if the schema is not backward compatible, repoint config to the prior release/data path, start, and verify audit chain/readiness. No rollback command mutates NewAPI. External outcome-unknown operations remain reconciliations after application rollback.

## 14. Compatibility and Known Limits

- No real NewAPI instance or exact version was supplied. Deployment is complete in safe setup-required/read-only mode; writes remain locked until a real target capability profile and secret are installed and its contract suite passes.
- Official docs were unreachable during implementation. Only source-confirmed paths are defaults; illustrative field names/status integers are prohibited from code defaults.
- SQLite is for one supervised node. Multi-node/HA requires PostgreSQL advisory/row locks, a separate worker deployment, and an independent audit sink.
- Local password+TOTP is deployable now; enterprise deployment should replace it with OIDC/MFA while preserving stable subject IDs and role checks.
- Secret zeroization in JavaScript is best effort. The stronger guarantees are non-persistence, no body capture, bounded request lifetime, protected host/swap/core settings, and canary scanning.
