# Audit Remediation Implementation Plan

## Delivery rules

- Active task: `.trellis/tasks/07-27-resolve-audit-issues-134-145`.
- One integrated branch; shared owners land before consumers.
- Tests defend observable contracts, not source text.
- Never print/persist provider or Admin credentials, signed URLs, raw upstream bodies, usernames, or client addresses.
- Do not claim hosted GitHub/Cloudflare controls are enabled without remote evidence.

## Wave 1 — persistence, configuration, auth, and routing

### 1. Migration registry and reauthentication (#141)

- Convert migrations to one immutable ordered registry without changing existing checksums.
- Add migration 3 for absent/legacy `reauth_tickets`, foreign keys, live indexes, transactional copy, and rollback.
- Add Store ticket methods and remove service request-path DDL/direct SQL.
- Add fresh-v2, legacy-v2, checksum, FK/index, rollback, reopen, and DDL-denied request tests.

### 2. Session expiry and exact config (#139, #142)

- Add version-1 exact runtime schema and side-effect-free parse stage.
- Add execution mode/writer epoch and coherent duration validation.
- Implement bounded sliding expiry CAS and recovery+CSRF+expiry CAS; expose effective/absolute deadlines.
- Update generated config and all fixtures.
- Add type/version/unknown/range/cross-field/side-effect and deterministic clock/concurrency tests.

### 3. Login limiter (#140)

- Add injected limiter port, domain-separated HMAC key derivation, trusted network cohort projection, SQLite-backed durable adapter, and complete Durable Object class/adapter contract.
- Remove the service-local Map and implicit unthrottled fallback.
- Preserve dummy password cost and generic known/unknown behavior; add safe 429/Retry-After and fail-closed 503 handling.
- Test shared multi-instance/restart state, in-flight races, pair/network/global policy, clean-network anti-lockout, TTL, success reset, outage, and secret/identity absence.

### 4. Read authorization and logout (#137, #138)

- Add one default-deny read matrix and route resource mapping.
- Refactor shared exact-Origin/Host request guard before session work.
- Implement live-session CSRF logout and same-origin dead-session idempotent cookie clearing.
- Extend route matrix, authorization precedence, Origin/Host/CSRF, cookie, concurrent revoke, and invalid-session tests.
- Update browser session/expiry/logout presentation without exposing CSRF.

## Wave 2 — CLI artifacts and diagnostics

### 5. Checkpoint destination (#136)

- Reuse the existing checkpoint document/signature contract.
- Add exclusive synced owner-only envelope writing and database/artifact failure cleanup.
- Preserve explicit database-only no-`--to` behavior and static safe output.
- Add focused CLI tests for verification, mode, path, permission, race, failure, residue, and no false success.

### 6. Doctor findings (#143)

- Make doctor collect config/secret/target failures as ordered sanitized findings rather than fail-fast collapse.
- Add non-migrating database and transactional write-lock probes, in-memory signing-key verification, port bind, target status, fresh target lock, operational mode, migration, and release findings.
- Preserve findings on unhealthy exit and normalize malformed injected findings.
- Test healthy/warn/error paths, held locks, occupied ports, signing/audit/target failures, Windows/POSIX permission semantics, and canary redaction.

## Wave 3 — writer safety and recovery

### 7. Operational control and mutation recovery (#134)

- Add migration 4 operational control and limiter persistence.
- Add CLI-only freeze/status/activate transitions with monotonic epoch and safe audit evidence.
- Gate planning, apply, executor dispatch, reconciliation mutation, worker timer, and restore startup on runtime+persistent mode/epoch.
- Convert every expired mutation dispatch—including credential-free ENABLE/DISABLE/rollback/rotation—to observation-only outcome-unknown recovery.
- Make enabled/disabled reconciliation prove state and never replay the original mutation automatically.
- Add cutover inventory and fault injection at all dispatch/commit boundaries; assert exactly one external mutation and stale-writer rejection.

### 8. Backup and isolated restore (#135)

- Extract one canonical purpose-separated backup/export manifest contract.
- Verify published restored destinations and clean them on any failure.
- Enforce `restore-verify` startup with no mutating worker/timer/adapter path.
- Add signed backup tamper/wrong-key/corrupt/partial/existing-destination and restored-count/audit/pending/zero-mutation tests.
- Add D1 export/R2 archive/new-D1 restore/cutover runbooks with hosted prerequisite and quarterly-drill evidence checklists.

## Wave 4 — release and governance

### 9. Reproducible release and version health (#144)

- Add versioned `release.json`, closed build manifest, exact file-set verifier, deterministic archive, checksum, and SBOM validation contract.
- Add health/readiness package version, full release SHA, migration version/range, and execution mode.
- Add package lock and release/CI workflows with immutable action commit pins:
  - `actions/checkout` `3d3c42e5aac5ba805825da76410c181273ba90b1` (`v7.0.1`)
  - `actions/setup-node` `820762786026740c76f36085b0efc47a31fe5020` (`v7.0.0`)
  - `actions/attest` `f7c74d28b9d84cb8768d0b8ca14a4bac6ef463e6` (`v4.2.0`)
  - `anchore/sbom-action` `e22c389904149dbc22b58101806040fa8d37a610` (`v0.24.0`)
- Add deterministic/release manifest/file-set/path/SHA/version/schema/SBOM gate tests and production health verification.

### 10. Governance (#145)

- Add canonical Apache-2.0 `LICENSE` and matching package metadata.
- Add honest README, SECURITY policy, RELEASES policy, CODEOWNERS, and GitHub Actions Dependabot configuration.
- Verify local links/content; after push, remotely verify Licensee detection and owner settings where credentials permit.

## Focused verification sequence

Run after each owning wave, then run the final full set:

```text
npm test
npm run clean-test
npm run build
npm run verify-build
npm run test:production
```

Additional release checks:

```text
npm run package-release
npm run verify-release
```

Hosted checks, when owner credentials/platform resources exist:

```text
gh attestation verify <archive> -R liuxinrong00/system-plus
gh release verify <tag> -R liuxinrong00/system-plus
gh release verify-asset <tag> <archive> -R liuxinrong00/system-plus
gh api repos/liuxinrong00/system-plus/license
wrangler types --check
wrangler deploy --dry-run
wrangler r2 bucket lock list <bucket>
wrangler r2 bucket lifecycle list <bucket>
```

## Rollback points

- Migration failure: transaction rollback; do not start the server.
- Auth/config failure: fail before filesystem/database/network side effects; revert code while existing DB remains compatible.
- Freeze/cutover failure before target activation: return frozen source to active only through audited epoch transition after verifying no target writer exists.
- Failure after target activation: freeze target; never reactivate source until credentials/egress and imported/current database compatibility are independently verified.
- Release verification failure: publish/deploy nothing; existing release remains immutable.

## Review gates

- Confirm all affected routes/callsites use shared read/request guards.
- Confirm all mutation entrypoints and delayed jobs enforce mode+epoch.
- Confirm no request/doctor path performs DDL.
- Confirm diagnostic/artifact/API output contains no secret or raw external data.
- Confirm documentation distinguishes current behavior, portable contracts, and externally unverified hosted controls.
