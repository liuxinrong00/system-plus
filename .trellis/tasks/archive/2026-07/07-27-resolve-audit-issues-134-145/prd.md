# Resolve open audit issues 134-145

## Goal

Close the current audited gaps in System Plus without weakening its core safety model: one authorized writer, durable intent before external mutation, no blind mutation retry after an ambiguous outcome, credential zero-persistence, independently approved apply, write-after-read verification, reconciliation, and tamper-evident audit evidence.

## Background

- GitHub issues #134 through #145 are the complete open issue set observed on 2026-07-27. Every issue was audited against commit `59bd99cee53f055fdcd5a68209b0c556e9d009a1`, which is the current `master` head.
- The previous issue batch (#1-#5) is already merged. Baseline verification passes: 44 integration tests, a 49-file production build, and build-manifest verification.
- The current product is a dependency-free Node 24, SQLite, local-web/CLI control plane. No Next.js, KumoUI, Wrangler, D1, Durable Object, Queue, R2, Cron, or Cloudflare Worker runtime exists in this checkout.
- Cloudflare-targeted controls must therefore be implemented as real portable contracts/adapters and honest operational policies. The repository must not report absent platform bindings or hosted controls as healthy or completed.
- The repository owner selected Apache License 2.0 for issue #145.

## Requirements

### R134 — Exclusive-writer cutover and ambiguous-operation drill

- Add a persisted global maintenance/write mode and monotonic writer epoch that blocks new plans, apply, worker mutation dispatch, and mutating reconciliation while frozen or in restore-verification mode.
- Freeze must not complete while a mutation lease or dispatch is still live. Expired mutation dispatches must converge through observation/reconciliation, never automatic replay.
- Fix credential-free ENABLE/DISABLE/rollback recovery so a crash after upstream commit cannot cause a duplicate mutation.
- Provide cutover, rollback, and pending-operation inventory procedures that keep exactly one writer active and retain audit/migration/release evidence.
- Add deterministic fault-injection coverage for create/enable/disable and stale-writer epochs.

### R135 — D1/R2 backup and isolated restore

- Strengthen the existing signed SQLite backup path: verify the published destination, remove partial output on failure, test signature/tamper/wrong-key/corruption boundaries, and prove restored databases cannot dispatch NewAPI writes in restore-verification mode.
- Define one versioned, canonical, signed backup/export manifest covering database identity/bookmark, migration ledger, release SHA, audit tip/checkpoint, hashes/bytes, business and pending-state counts, retention class, and actor/time.
- Define the production D1 export → immutable R2 archive → new-D1 import → read-only verification → independently approved binding cutover flow. Never restore over live D1 as the normal recovery path.
- Distinguish repository-testable contracts from Cloudflare account controls such as D1 export/Time Travel, R2 Bucket Lock/lifecycle/IAM, KMS, and quarterly hosted drills.

### R136 — Verifiable audit checkpoint destination

- `audit checkpoint --to <absolute-path>` must exclusively write an owner-only `{document, signature}` JSON envelope whose signature and chain head can be independently verified.
- Omission of `--to` must retain and clearly report the database-only checkpoint behavior.
- Filesystem races, existing/unwritable destinations, write failure, and database-insert failure must not overwrite files or report false success.

### R137 — Server-enforced read authorization

- Define one default-deny resource-to-role read matrix for dashboard, pools, members, operations, alerts, audit, instances, and jobs.
- Route handlers/service boundaries must enforce the matrix; the browser consumes only bounded denial reasons and never becomes the authorization boundary.
- REQUESTER must not read audit/operational infrastructure data. ADMIN and AUDITOR route behavior must have direct tests.

### R138 — Logout Origin/CSRF protection

- Enforce exact configured Origin before logout handling.
- A live session logout must require its current CSRF proof and immediately revoke the session.
- Missing, invalid, revoked, or expired sessions must retain idempotent cookie clearing without creating a cross-site logout primitive or leaking session state.
- Wrong-origin and live-session missing/wrong-CSRF requests must be rejected.

### R139 — Sliding idle session expiry

- Implement sliding idle expiry bounded by an immutable absolute expiry. Activity may extend `expires_at` only through a compare-and-swap that proves the session is current, live, and below the absolute limit.
- Recovery/response data and UI must expose the actual resulting expiry, not a stale configured duration.
- Deterministic boundary-clock tests must cover active extension, idle expiry, concurrent touch/recovery, and absolute expiry.

### R140 — Distributed, anti-lockout login protection

- Replace the service-local username `Map` with an injected fail-closed limiter port.
- Persist only domain-separated HMAC keys for account+network, network, and global dimensions; never persist raw usernames or network addresses.
- Account-only aggregate activity may alert but must not hard-lock a legitimate user on a clean network. Known and unknown users must share indistinguishable password-cost, limiter, 401, and 429 behavior.
- Provide a restart/multi-instance durable current-runtime adapter and a Cloudflare Durable Object implementation contract. A permissive per-location Rate Limiting binding may only be an outer load shed, not the authoritative limiter.
- Limiter unavailability must fail closed with a safe problem response; bounded TTL and an audited operator recovery path must be defined.

### R141 — Versioned `reauth_tickets` migration

- Add append-only checksum migration version 3 that upgrades both fresh v2 databases and v2 databases containing the legacy request-created table.
- Preserve ticket data, add session, operation/action, and expiry indexes, and fail/rollback on invalid references rather than silently dropping evidence.
- Move ticket insert/consume/cleanup behind Store methods and remove all request-path DDL/direct database access.
- Prove reauthentication succeeds when request-time schema mutation is denied.

### R142 — Versioned exact-key runtime configuration

- Create one `version: 1` exact-key runtime schema owner for file, environment projection, test assembly, and Cloudflare composition adapters.
- Reject unknown fields, wrong/missing version, malformed JSON, wrong primitive/enumeration/range, invalid path/origin, and invalid cross-field relations before filesystem, database, secret, or network side effects.
- Keep bindings out of user JSON. Validate one explicit project-owned Cloudflare binding projection and fail readiness with stable safe codes when required capabilities are absent.
- Include execution/restore mode and immutable release metadata in the closed schema; do not create duplicate schema lists in doctor/release code.

### R143 — Complete, secret-safe diagnostics

- Convert current fail-fast configuration/target checks into ordered findings with stable `{code,status}` values and preserve sanitized failed findings when doctor exits unhealthy.
- Diagnose real current capabilities: runtime schema, runtime secrets and permissions, database/readiness/write-lock, audit chain/checkpoints/signing key pair, loopback policy, port bind, target config/status probe, and target write lock.
- Doctor must not mutate schema or business data and must never print aliases, secret paths/values, upstream bodies, arbitrary exception text, or lock reasons.
- Cloudflare D1/Queue/R2/Secrets/Cron findings may be emitted only by a real binding adapter; the current CLI must not fabricate green platform checks.

### R144 — Reproducible, attested releases

- Add a closed versioned build/release manifest with exact file-set verification, safe paths, full source SHA, package version, artifact format, and supported/current migration versions.
- Expose safe package version, full release SHA, migration version, and execution mode from health/readiness; reject malformed production release metadata.
- Produce one deterministic archive, SHA-256 checksums, and SPDX JSON SBOM, then attest and publish those exact bytes from a tag-only, least-privilege, commit-SHA-pinned GitHub Actions workflow.
- Publication/deployment gates must fail before release/deploy on manifest, file-set, SHA/version/schema, SBOM, or attestation mismatch. Hosted GitHub attestation, immutable release, environment approval, and Cloudflare deployment remain externally verified controls.

### R145 — License, security, and release governance

- Add the canonical Apache-2.0 `LICENSE` and matching package metadata.
- Add README links to the license, security policy, and release policy while describing only currently implemented capabilities.
- Add a security policy using GitHub private vulnerability reporting, supported-version rules, requested report content, and coordinated disclosure without inventing an email, bounty, encryption key, or response SLA.
- Add a SemVer/release policy covering protected tags, latest supported line, evidence, immutability, corrections by new versions, schema compatibility, and consumer verification.
- Add GitHub Actions dependency update policy and sensitive-path ownership placeholders that do not invent unavailable reviewers.

## Acceptance Criteria

- [ ] AC134: fault-injection tests prove exactly one external create/enable/disable call across crash/restart, freeze races cannot export live writes, and stale writer epochs fail before adapter invocation.
- [ ] AC135: signed backup/restore tests validate counts, audit tip, pending state, tamper/wrong-key/corruption failures, destination cleanup, and zero NewAPI mutation in restore-verification mode; the D1/R2 new-environment runbook names every hosted prerequisite and verification artifact.
- [ ] AC136: checkpoint artifact success and all path/permission/race/failure boundaries are tested; no-`--to` behavior and output are explicit.
- [ ] AC137: direct route tests prove REQUESTER denial and ADMIN/AUDITOR access according to the single matrix.
- [ ] AC138: wrong Origin and live-session missing/wrong CSRF fail; valid logout revokes immediately; invalid/expired/no-session logout remains same-origin idempotent and clears the cookie.
- [ ] AC139: deterministic tests prove sliding idle extension, idle expiry, absolute cap, and concurrency correctness; UI/API expiry data matches persistence.
- [ ] AC140: two independent service/Worker contexts share limiter state across restart, anti-enumeration/anti-lockout boundaries hold, raw identity/network data is absent, and limiter outage is fail-closed.
- [ ] AC141: fresh-v2 and legacy-v2 migration tests pass with indexes/FKs/checksum/idempotency/rollback evidence, and request-time DDL denial does not break reauthentication.
- [ ] AC142: exhaustive version/type/unknown/range/cross-field tests fail before side effects; valid Node and Cloudflare projections use the same parser and readiness contract.
- [ ] AC143: healthy, warning, and unhealthy doctor scenarios retain ordered stable findings; port, DB lock, signing, target, permission, and secret-redaction boundaries are directly tested.
- [ ] AC144: deterministic build/release tests detect added/deleted/changed/path-traversal files and metadata mismatches; health reports exact injected release/schema values; workflow actions are pinned to immutable commits.
- [ ] AC145: GitHub/Licensee can detect canonical Apache-2.0 text after push; README, security, and release policies are internally consistent and do not claim hosted settings are enabled without evidence.
- [ ] AC-CROSS: full focused test, build, clean-state, build verification, and production smoke commands pass; no credential canary appears in persistent data, logs, API responses, artifacts, or rendered content.

## Constraints and External Evidence

- Keep the target direction compatible with Next.js full-stack + KumoUI + Cloudflare, but do not perform an unrelated UI/framework rewrite as part of these audited controls.
- D1 export/Time Travel, replacement database creation, R2 Bucket Lock/lifecycle/IAM/KMS, Durable Object deployment, hosted attestations, immutable Releases, private vulnerability reporting, protected environments, and quarterly production drills require authenticated owner/platform access. Repository code and runbooks must fail closed and state these prerequisites; they must not simulate them as completed hosted evidence.
- No provider/Admin credential, signed URL, raw upstream body, account ID, bucket/database secret, username, or client address may enter durable audit/artifact/diagnostic output.

## Delivery Decision

- Implement one integrated branch because migration registry, runtime schema, authorization, diagnostics, cutover, backup, and release health share contracts. Order the shared foundation before consumers: #141/#139/#142/#140/#137/#138, then #136/#143, #134/#135, and #144/#145.
- Apache License 2.0 is owner-approved for this repository.
