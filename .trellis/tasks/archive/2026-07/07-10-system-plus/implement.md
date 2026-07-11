# System Plus Implementation Plan

## Delivery Rules

- Implement the requirements and interfaces in `prd.md` and `design.md`; do not infer extra NewAPI wire fields or endpoints.
- Use Node.js 24 standard-library modules only. Do not install packages or require Docker.
- Every durable payload and audit payload is secret-free by construction. No logger accepts request bodies.
- All state constants, transition tables, API envelopes, validation helpers, and safe NewAPI error classes have one owner.
- Run no formatter or broad test suite until the complete behavioral path exists. Focused module tests may be used while implementing.

## Ordered Implementation

### 1. Runtime foundation

- Add `package.json`, `.gitignore`, deterministic build script, version metadata, source/test layout, and production start/CLI commands.
- Implement strict exact-key runtime/target configuration loading, owner-only secret-file checks, setup-required state, and liveness/readiness model.
- Define shared domain constants, canonical JSON/hash functions, safe API envelopes, validation limits, clock/ID abstractions, and route registry.
- Gate: production source can be syntax-checked and `node:sqlite` opens a temporary database.
- Rollback point: no durable schema or external calls yet; remove the new application files if the runtime is unsupported.

### 2. Security and identity foundation

- Implement scrypt password hashing/verification, runtime-root-derived RFC 6238 TOTP with replay counters, random opaque sessions, one-use action-bound reauthentication tickets, CSRF/Origin/Host checks, recursive redaction, safe structured logging, and response security headers.
- Implement the owner-only runtime/bootstrap CLI without printing credentials or keys.
- Add focused tests for password/TOTP vectors and replay, session expiry/rotation, reauthentication binding/replay, CSRF/Origin, redaction, and security headers.
- Gate: two generated users can authenticate independently; self-approval identity cannot be confused by username/display name/session.

### 3. Persistence, audit, and durable jobs

- Implement SQLite connection/pragmas, checksum migrations, schema from the design, repositories, short transaction helper, compare-and-swap versions, audit append/hash verification/triggers/checkpoint signing, job leasing/fencing, and consistent backup/restore helpers.
- Define views/projections that never expose TOTP derivation material, provider fingerprints/suffixes, target token paths, or unsafe snapshot content.
- Add focused tests for restart persistence, migration replay/checksum mismatch, transaction rollback, concurrent CAS, lease recovery/fencing, audit tamper detection, and backup/restore.
- Gate: local mutations and their audit append commit or fail together; audit UPDATE/DELETE is rejected.

### 4. NewAPI target policy and adapter

- Implement target-origin normalization, DNS/address validation, TLS/Host/SNI pinning, redirect/proxy rejection, time/size limits, request-byte dispatch tracking, safe response parsing, bounded shape summaries, and closed error classification.
- Compile versioned capability profiles into only the allowed read/write methods. Source-confirmed read paths may be defaults; version-sensitive routes/fields/status values require explicit profile configuration.
- Implement status/channels/groups/logs/tasks, optional models, single-channel test/balance refresh, create-disabled, and allowlisted update methods with read-after-write comparison.
- Add a deterministic local mock NewAPI and contract/security tests for headers, origins, redirects, address variants, envelopes, size/timeout limits, incompatible profiles, and post-send ambiguity.
- Gate: writes are impossible when profile/capability/status mappings are absent or changed.

### 5. Domain services and lifecycle

- Implement users/sessions, instances/probes, pools/members, canonical plan generation, approval binding, operation reducer, provisioning, enable/disable, rotation/draining, rollback operation, local retirement, and reconciliation.
- Provisioning must persist intent/dispatch state before one secret-bearing create, clear the owned buffer best-effort, create disabled, test only the returned/reconciled channel, enable only when approved, then re-read/compare.
- Rotation must verify/enable the successor before draining the predecessor; its fenced job disables the predecessor only after the approved stable window. No path deletes a NewAPI channel.
- Add failure-injection tests before connect, during upload, after mock commit, after response, before local commit, and after restart.
- Gate: known failure leaves a disabled/quarantined member; ambiguous failure has no retry and reconciles before any re-entry.

### 6. Monitoring, alerts, and scheduler

- Implement recurring job seeding, liveness, channel/group/log/task snapshots, usage/error summaries, model observation, drift reports, alert evaluation, audit checkpoints, and separately capability-gated/rate-limited member health and balance probes.
- Normalize NewAPI down, auth failure, invalid channel, low balance, 429, incompatible response, and drift separately.
- Implement bounded read-only backoff. Prove 429 never enqueues rotate/enable/disable or changes a key/channel selection.
- Gate: monitoring can run repeatedly and after restart without duplicate recurring jobs or writes in read-only/setup-required mode.

### 7. HTTP API

- Compose the server and closed route registry for auth, dashboard, instances, pools, members, operations/approval/apply/reconcile, alerts, health/drift/jobs, and audit.
- Apply authentication, current-role checks, one-use action-bound MFA tickets, Origin/CSRF/Host, `If-Match`, idempotency, exact-body validation, raw-byte apply limits, safe errors, correlation IDs, rate/size limits, and `no-store` consistently.
- Add route-enumeration tests proving generic proxy, Root, destructive, bulk-delete, user-delete, log-delete, raw payload, arbitrary URL, and token routes do not exist.
- Gate: direct HTTP tests reject self-approval, altered/stale/expired plans, unauthorized roles, target substitution, missing CSRF/Origin, and duplicate/conflicting applies.

### 8. Operator console

- Build the semantic, dependency-free ES-module console with login, overview, instances, pools/members, health, drift, alerts, operations/approval/apply/reconciliation, jobs, and audit verification views.
- Use the visual tokens and independent lifecycle/health/drift/operation badges from the UI research. Implement explicit loading/empty/stale/partial/permission/rate-limit/outcome-unknown states and server-driven capabilities.
- Keep the one-time key only in the approved apply password input; clear it before response processing; use no storage, raw HTML, external script, analytics, reveal, copy, mask, or fingerprint display.
- Gate: keyboard navigation, focus, semantic tables, error summaries, status text/icons, reduced motion, and 200% zoom/reflow remain usable.

### 9. End-to-end contract and secret verification

- Exercise login/MFA, pool/member planning, independent approval, provisioning success/failure, rotation/draining/rollback, stale preconditions, reconciliation, scheduling, alerts, audit export, backup/restore, and restart against the mock NewAPI.
- Run provider-key and Admin-token canaries through success, validation failure, upstream echo, timeout, and process restart; scan database, WAL/SHM, backups, logs, jobs, alerts, audit exports, API responses, and production DOM.
- Verify the approved channel sequence and that no forbidden route/control appears.
- Gate: every PRD acceptance criterion has an observable test or production smoke scenario.

## Verification and Deployment

### Verification pass 1 — complete automated suite

```text
npm test
```

Must cover unit, persistence, adapter contract, lifecycle, HTTP integration, scheduler, security, and canary scanning from a fresh temporary runtime.

### Verification pass 2 — clean-state regression and build

```text
npm run clean-test
npm run build
npm run verify-build
```

Must rebuild from no `dist`, initialize a new runtime, run the complete suite with randomized ports/data, verify the production manifest/import closure, run backup/restore, and repeat restart recovery.

### Verification pass 3 — production-mode pre-deployment

```text
npm run test:production
```

Must run the built server with generated two-operator credentials and mock target, exercise production HTTP flows and browser-facing assets, validate secret scans/security headers/forbidden routes, stop cleanly, restart from the same data, and recheck persistence/audit.

### Deploy current Windows host

1. Build into a versioned release directory and create a signed pre-deploy SQLite backup if an existing runtime is present.
2. Initialize/validate `.runtime` without printing credentials; keep data/secrets outside `dist`.
3. Start `node dist/server/main.mjs` with `SYSTEM_PLUS_CONFIG` pointing to the production config, bound to loopback, then install the same command as a reviewed Windows Scheduled Task with startup and restart-on-failure supervision.
4. Verify liveness, readiness/setup-required state, login/MFA, dashboard/static assets, denied self-approval/forbidden route behavior, audit integrity, and state persistence across one supervised restart.
5. Record the process/job identifier and exact local URL. Do not configure a fake production NewAPI target; real write readiness remains locked until the operator installs a real target profile and Admin token and passes its contract probe.

### Deployment rollback

- Stop the new process; preserve its data/logs and any `OUTCOME_UNKNOWN` operations.
- Verify the prior release and backup/audit checkpoint.
- Repoint `SYSTEM_PLUS_CONFIG` to the prior versioned release/data directory; restore only into a new path, never over the live database.
- Start and verify health, audit chain, and pending reconciliation. Application rollback must never issue compensating NewAPI writes automatically.
