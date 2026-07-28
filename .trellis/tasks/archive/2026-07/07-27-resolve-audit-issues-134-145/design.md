# Audit Remediation Design

## 1. Delivery boundary

This is an integrated hardening change on the current Node 24/SQLite control plane. It implements portable contracts that a future Next.js/KumoUI/Cloudflare runtime can consume, but it does not fabricate a Worker, D1, Queue, R2, Cron, hosted release, or hosted security setting.

All external NewAPI mutation invariants remain mandatory:

1. plan
2. independent approval
3. action-bound reauthentication
4. durable dispatch intent
5. one fenced mutation attempt
6. read-after-write verification
7. observation-only reconciliation after ambiguity
8. secret-free audit evidence

## 2. Shared contracts and dependency order

```text
append-only migration registry
  -> runtime/config and deployment identity
  -> session/read/login security
  -> CLI artifacts and diagnostics
  -> writer freeze/epoch + restore isolation
  -> backup/cutover evidence
  -> health/release provenance
  -> governance policy
```

Consumers import shared owners. No second migration list, runtime key list, read policy, diagnostic finding taxonomy, artifact envelope, or release metadata parser is allowed.

## 3. Persistence and migrations

### 3.1 Registry

Replace ad-hoc migration constants with one ordered immutable registry. Each entry owns `version`, canonical SQL/apply function, and checksum. Existing version-1 and version-2 SQL text/checksums remain byte-for-byte compatible.

Expose:

- `Store.schemaVersion()`
- `Store.supportedSchemaRange()`
- migration checksum verification without applying migrations
- a diagnostic open path that never mutates schema

Application startup may apply pending migrations only in normal deployment mode. Doctor and restore-verification paths inspect but never migrate.

### 3.2 Migration 3 — reauthentication tickets

Migration 3 canonicalizes `reauth_tickets` and supports both source states:

- table absent on a v2 database
- legacy request-created table already containing live, used, or expired tickets

The migration creates explicit columns, foreign keys to session and operation records, and indexes by session/live state, operation/action/version/live state, and expiry. Legacy rows are copied with named columns inside one transaction. Invalid references fail and roll back the migration; they are never silently dropped.

`SystemService` calls only `Store.insertReauthTicket`, `Store.consumeReauthTicket`, and bounded cleanup. Request paths execute no DDL and no direct `store.db` SQL.

### 3.3 Migration 4 — operational control and durable Node limiter

Add:

- singleton operational control row: `mode`, monotonic `writer_epoch`, deployment identity, reason code, actor, version, timestamps
- durable login limiter buckets/reservations storing only versioned HMAC keys, counters/deadlines, and bounded audit-safe metadata

The operational control row is the authoritative local writer fence. Runtime `executionMode` and configured `writerEpoch` are additional fail-closed gates; all three must permit mutation.

## 4. Runtime configuration and deployment identity

### 4.1 Versioned exact schema

`src/config/schema.mjs` owns `RUNTIME_CONFIG_VERSION = 1`, allowed keys, primitive/range/enum validation, and cross-field validation. The runtime JSON document includes:

- `version`
- transport fields
- path fields
- session/reauth/plan/worker durations
- `executionMode: active | frozen | restore-verify`
- `writerEpoch`

Unknown fields, malformed JSON, wrong/missing version, coercion, invalid paths/origins, unsafe transport, idle greater than absolute lifetime, and invalid modes/epochs fail before filesystem, database, secret, or network side effects.

`SYSTEM_PLUS_CONFIG` remains the document locator. Any `PORT` compatibility projection maps only to the known `port` key before the same parser and has documented precedence. CLI-generated config includes `version: 1`.

### 4.2 Assembly-only capabilities

Secrets, clock, adapters, release metadata, and Cloudflare bindings are not user JSON fields. Assembly adapters project only the System Plus capabilities they own and validate that projection with stable codes. They never exact-validate a provider-owned environment object.

A Cloudflare projection may include D1, login limiter Durable Object, Queue, R2, version metadata, Cron declaration, and secret capabilities only when those bindings actually exist. Missing/wrong capabilities fail readiness; absent platform adapters emit no false green diagnostics.

### 4.3 Release metadata

Build output contains immutable `release.json` with a versioned schema: package version, full source SHA or explicit development identity, artifact format, source epoch, and supported migration range. Startup parses this file once. Production rejects missing/malformed SHA or package/migration mismatch.

## 5. Authentication and authorization

### 5.1 Read policy

`SystemService.requireRead(user, resource)` uses one frozen default-deny matrix. Unknown resources deny.

| Resource | REQUESTER | APPROVER | OPERATOR | AUDITOR | ADMIN |
|---|---:|---:|---:|---:|---:|
| own session / logout | yes | yes | yes | yes | yes |
| dashboard | no | no | yes | yes | yes |
| pools / members | yes | yes | yes | yes | yes |
| operations | yes | yes | yes | yes | yes |
| alerts / instances / health / drift / jobs | no | no | yes | yes | yes |
| audit / audit verify | no | no | no | yes | yes |

The HTTP route maps every protected GET to a closed resource key and checks it after authentication but before Store/service/capability work. Store queries remain actor-agnostic for internal CLI and service use. The browser renders server denial using the existing problem classifier and never copies the matrix.

### 5.2 Request security ordering

Every state-changing route first validates configured origin, exact request Origin, and Host. It then parses cookies, resolves the session, validates CSRF, and performs role/body/precondition work. Cross-origin requests do not touch sliding session state.

Logout has a terminal-state branch:

1. exact Origin and Host
2. strict cookie parse
3. non-sliding session lookup
4. dead/absent session: clear cookie and succeed
5. live session: require current CSRF, CAS revoke, clear cookie

Missing/wrong CSRF on a live session neither revokes nor clears the cookie. Concurrent/repeated revocation converges to signed-out success.

### 5.3 Sliding idle expiry

No session-column migration is needed. `expires_at` is the current idle deadline, `absolute_expires_at` is immutable, and equality means expired.

Login persists:

```text
absolute = now + sessionAbsoluteMs
idle = min(now + sessionIdleMs, absolute)
```

Authenticated activity conditionally updates `last_seen_at` and `expires_at` only while both previous deadlines and user/session state remain live. Recovery combines sliding with the existing CSRF compare-and-swap and returns the new deadline. Logout uses non-sliding lookup. API/browser session projections include both effective and absolute expiry; CSRF stays only in module memory.

### 5.4 Distributed anti-lockout limiter

`LoginAttemptLimiter` is injected into `SystemService`; no implicit Map fallback exists.

```text
reserve({ accountKey, networkKey, now })
  -> { reservationId, allowed, retryAfterMs }
finish({ reservationId, outcome, now })
```

The route derives a network cohort only from trusted socket/platform context, never forwarded headers. Account+network, network, and global keys are domain-separated HMAC values under a dedicated secret. Raw username/IP never persists.

The account-only aggregate is advisory and cannot hard-deny. Pair and network buckets have bounded TTLs and in-flight reservations. Known/unknown accounts follow the same reserve, real/dummy password cost, finish, 401, and 429 shapes. Limiter failure is `503 AUTH_RATE_LIMIT_UNAVAILABLE`; denial is generic `429 RATE_LIMITED` with sanitized `Retry-After`.

Current Node uses a SQLite-backed implementation shared by processes/restarts. A complete Durable Object class/adapter owns authoritative cross-Worker serialization for the Cloudflare target; a Rate Limiting binding may only be a permissive outer shed.

## 6. Writer freeze, epoch, and reconciliation

Operational states:

```text
ACTIVE -> FREEZING -> FROZEN -> EXPORTING -> IMPORTED_READ_ONLY
       -> VERIFIED -> CUTOVER_READY -> ACTIVE_TARGET
```

Failure/rollback transitions never activate source and target simultaneously.

- `FREEZING` rejects new plans/apply/dispatch and waits for all mutation leases and dispatching/verifying/reconciling work to become terminal or explicitly unknown.
- `FROZEN` permits reads, audit verification, backup/export, and pending-work inventory only.
- Every durable mutation intent captures the writer epoch. An executor rechecks runtime mode, persisted mode, and epoch immediately before adapter invocation.
- Expired credential and credential-free mutation dispatches become outcome-unknown/reconciliation work. ENABLE/DISABLE/rollback/rotation mutations are never reset to `READY` merely because a lease expired.
- Reconciliation observes enabled/disabled state. If no effect is proven, it fails safe and requires a new approved operation; it does not replay the original mutation.
- Activation increments the epoch under CLI-only audited control. A stale source process fails before network I/O.

Freeze/export inventory records migration/version identity, audit tip, state counts, and IDs of unknown/manual work.

## 7. Signed artifacts and backup

### 7.1 Envelope

Purpose-separated canonical signing produces a versioned envelope:

```json
{"document": {"version": 1}, "signature": "..."}
```

Checkpoint uses purpose `checkpoint`; backup/export uses a distinct purpose. Exclusive synced owner-only writes are the correctness boundary. Friendly prechecks do not replace `O_EXCL`. Database-insert failure removes only the artifact created by that invocation.

Checkpoint without `--to` remains database-only and says so. With `--to`, success means both the requested envelope and DB checkpoint exist.

### 7.2 Local backup

The existing online SQLite backup and signed manifest remain. Restore writes only a new absent destination, verifies the published copy, cleans partial output on failure, and starts only in `restore-verify` with no executor/timer mutation capability.

### 7.3 Cloudflare recovery contract

Production flow:

1. freeze/quiesce writer
2. asynchronous D1 SQL export with continual polling and captured bookmark
3. private R2 create-only object under a unique content-addressed key
4. independently verify bytes/hash and publish the signed manifest last
5. require R2 Bucket Lock/lifecycle/IAM/encryption policy as hosted evidence
6. create a new D1 database; never normal-restore over live
7. import and bind a preview deployment with no NewAPI secret, queue consumer, or Cron mutation path
8. verify migrations, counts, domain invariants, audit chain/checkpoints, pending sets, and zero mutation
9. independently approve epoch+1 activation and binding/route promotion

Time Travel is emergency in-place rollback only after quiescence. Worker rollback never implies D1/R2/DO rollback.

## 8. Diagnostics

Doctor returns an ordered list of `{code,status}` and an overall result. Unhealthy output retains sanitized findings before the generic nonzero exit.

Current-runtime findings, in fixed order:

- `DATABASE`
- `AUDIT_CHAIN`
- `CONFIG_SCHEMA`
- `SECRET_SOURCE`
- `TARGET_REACHABILITY`
- `TARGET_CAPABILITY`
- `TARGET_BINDING`
- `WRITE_LOCK`
- `MIGRATION`
- `BACKUP_FRESHNESS`
- `RECOVERY_DRILL`
- `RELEASE_METADATA`
- `SBOM_PROVENANCE`

Finding count, order, and codes are static even when a collector returns malformed data. The diagnostic database path never migrates. Port bind and DB `BEGIN IMMEDIATE`/rollback probes leave no business data. Target status calls run concurrently under one bounded deadline and each capability snapshot is taken after its fresh probe. Runtime configuration and immutable release metadata use bounded identity-checked reads; a null/unverified schema version and production release identity without an independent expected source SHA fail closed. Windows ACL unverifiability and absent repository-local backup, drill, or hosted provenance evidence are `warn`, never false success. No aliases, paths, secret values, lock reasons, URLs, upstream bodies, or arbitrary exception strings are rendered.

A future Admin diagnostics route calls the same collector behind the read matrix. Platform binding or provenance findings become `ok` only when a real adapter supplies verifiable evidence.

## 9. Build, release, and health

`build.mjs` writes a closed versioned manifest. `verify-build.mjs` validates schema, safe relative POSIX paths, 64-hex hashes, exact file-set equality, release/package consistency, and migration compatibility.

A deterministic tar+gzip packager normalizes order, timestamps, ownership, and modes from `SOURCE_DATE_EPOCH`. The tag-only release workflow:

1. exact `${{ github.sha }}` checkout with credentials disabled
2. Node 24, lockfile install, tests/build/production smoke
3. deterministic archive and checksum
4. SPDX JSON SBOM for the exact archive
5. provenance and SBOM attestations for the exact archive bytes
6. draft release asset assembly, verified existing tag, then publish

Actions are pinned to immutable commits. Only the release job receives `contents: write`, `id-token: write`, and `attestations: write`.

Public health exposes only package version, full release SHA/development identity, migration version/range, and execution mode. It never exposes account/binding IDs or backup signed URLs.

Hosted immutability, attestation verification, protected production environment, signed tag custody, deployment records, and Cloudflare promotion are owner/platform controls and remain explicitly external evidence.

## 10. Governance

- canonical Apache License 2.0 text and `package.json` metadata
- README that links license/security/release policy and separates current capabilities from target platform plans
- SECURITY policy using GitHub private vulnerability reporting, without invented contacts or SLA
- SemVer release policy for 0.x, latest supported line, security fixes, immutable correction releases, evidence, and schema compatibility
- Dependabot for GitHub Actions
- CODEOWNERS using only the known repository owner for sensitive paths; branch rules must still require non-author review where available

Repository settings must enable private vulnerability reporting, immutable Releases, protected environments/rulesets, secret scanning/alerts, and least-privilege Actions. Committed files may document but cannot prove those hosted settings.

## 11. Compatibility and rollback

- Existing migration checksums and established databases remain valid.
- Existing loopback development remains usable; generated config is upgraded to version 1.
- Application rollback is allowed only when its supported schema range includes the current database.
- Rollback never issues compensating NewAPI writes and never replays ambiguous mutations.
- A release verification or restore-validation failure leaves the previous writer/database/release unchanged and frozen evidence intact.
