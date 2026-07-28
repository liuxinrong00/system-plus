# Backend Quality Guidelines

## Scenario: Runtime Transport Boundary

### 1. Scope / Trigger

Apply this contract whenever startup host, origin, TLS termination, proxy trust, or session-cookie policy changes. System Plus serves HTTP directly; non-loopback exposure is allowed only behind an explicitly declared trusted reverse proxy that terminates TLS.

### 2. Signatures

- `validateRuntimeTransport(config): Readonly<TransportConfig>`
- `withValidatedTransport(config): Readonly<RuntimeConfig>`
- `requireExactMutationRequest(request, config): string`
- Startup failure: `SafeError('INSECURE_TRANSPORT_CONFIG', safeMessage, 503)` before database/server creation.

### 3. Contracts

Runtime fields:

- `host: string` — literal loopback for development; any non-loopback requires production.
- `port: integer` — `1..65535`.
- `production: boolean`.
- `origin: string` — exact HTTP(S) origin; no credentials, path, query, or fragment.
- `tlsTermination: 'none' | 'trusted-reverse-proxy'`.
- `trustProxyHeaders: false` — forwarded headers do not establish origin trust.
- `sessionCookieSecure: boolean`; production must explicitly set `true`.

Production cookies are serialized as `Secure; HttpOnly; SameSite=Strict; Path=/`. Logout uses identical attributes plus expiry/max-age deletion.

Every `POST` validates the configured origin, exact `Origin`, and exact `Host` before parsing the URL target, cookies, session, CSRF, or body. Logout uses a non-sliding session lookup after this transport gate.

### 4. Validation & Error Matrix

- Loopback + development + omitted origin → derive fixed `http://<host>:<port>` and allow non-Secure cookie.
- Non-loopback + non-production → `INSECURE_TRANSPORT_CONFIG`.
- Production + TLS mode other than `trusted-reverse-proxy` → reject.
- Production + non-HTTPS/missing origin → reject.
- Production + `sessionCookieSecure !== true` → reject.
- `trustProxyHeaders === true` → reject; configure exact `origin` instead.
- Mutation Origin or Host differs from the configured origin → `403 FORBIDDEN` before session/body work.

### 5. Good/Base/Bad Cases

- Good production: non-loopback bind, fixed HTTPS origin, declared trusted reverse-proxy TLS, Secure cookie, proxy headers ignored.
- Base development: `127.0.0.1` or `::1`, fixed derived HTTP origin, non-Secure cookie.
- Bad: `0.0.0.0` with default/development mode or request-Host-derived origin.

### 6. Tests Required

- Table-test every accepted/rejected configuration combination.
- Call `startSystem` with an unsafe override and assert rejection occurs before listen.
- Start a loopback development server and observe `/health/live`.
- Login/logout under valid production policy and assert complete cookie attributes.
- Submit login, logout, and domain mutations with wrong/exact Origin and Host; only the exact configured pair reaches cookies, body, session, or capability work.

### 7. Wrong vs Correct

#### Wrong

```js
const expected = `http://${req.headers.host}`;
const secure = config.production === true;
```

#### Correct

```js
const config = withValidatedTransport(rawConfig);
requireExactMutationRequest(request, config);
const session = service.authenticate(sessionToken);
service.requireMutation(session, csrf);
const cookie = serializeCookie('sp_session', token, { secure: config.sessionCookieSecure });
```

## Scenario: Operational Diagnostic Snapshot

### 1. Scope / Trigger

Apply this contract whenever doctor diagnostics, release identity checks, or target probes change. A diagnostic run is an observation: it must preserve useful failure evidence without mutating schema or business state and without turning absent hosted evidence into success.

### 2. Signatures

- `doctor.run(input): Promise<ReadonlyArray<{ code, status }>>`
- `normalizeCliFindings(value, expectedCodes): ReadonlyArray<{ code, status }>`
- `TargetRegistry.status(): Promise<TargetStatus>` followed by `getCapabilitySnapshot()` only after success.

### 3. Contracts

Doctor emits exactly one finding for each code, in this order:

`DATABASE`, `AUDIT_CHAIN`, `CONFIG_SCHEMA`, `SECRET_SOURCE`, `TARGET_REACHABILITY`, `TARGET_CAPABILITY`, `TARGET_BINDING`, `WRITE_LOCK`, `MIGRATION`, `BACKUP_FRESHNESS`, `RECOVERY_DRILL`, `RELEASE_METADATA`, `SBOM_PROVENANCE`.

Malformed, missing, duplicated, extra, or reordered collector findings normalize back to this same ordered code set with `error` at every untrusted position. Output contains only `{code,status}`; exception text, aliases, paths, URLs, lock reasons, response bodies, and secret material are never rendered.

Open the database without migrations. Read configuration and release metadata through one bounded, no-follow file handle and verify stable identity. Probe targets concurrently under one deadline; capability and write-lock evidence is valid only after the same fresh `status()` succeeds. Missing hosted evidence remains `warn`, never `ok`.

### 4. Validation & Error Matrix

- Failed target status → `TARGET_REACHABILITY`, `TARGET_CAPABILITY`, and `WRITE_LOCK` are not `ok`; discard stale snapshots.
- Malformed collector output or thrown collector → preserve all 13 positions and mark the affected finding `error`.
- Null/unobserved schema, pending migration, mode/epoch mismatch, mutable or mismatched release metadata → bounded non-`ok` finding.
- Missing backup, recovery-drill, hosted attestation, or platform-binding adapter → `warn`.
- Unsafe exception text, URL, path, response body, alias, or secret → omit it; emit only the bounded code/status pair.

### 5. Good/Base/Bad Cases

- Good: a fresh typed target status and its resulting capability snapshot agree; the three target findings may be `ok`.
- Base: repository-local checks pass while hosted backup/provenance evidence is absent; hosted findings remain `warn`.
- Bad: a status call fails but a configured or cached capability snapshot makes capability/write-lock findings green.

### 6. Tests Required

- Fixed order/count under healthy, warning, unhealthy, malformed, and thrown-collector cases.
- Non-mutation of audit, users, migration history, and data-directory file set.
- Held database lock, unobserved/pending migration, audit/checkpoint tamper, key mismatch, unsafe permissions, occupied bind, and mode/epoch mismatch.
- Fresh target success, authentication failure, incompatible response, read-only capability, timeout, multiple-target global deadline, and secret redaction.
- Immutable bounded release reads plus exact package, source SHA, migration range, and observed schema checks.

### 7. Wrong vs Correct

#### Wrong

```js
try { await adapter.status(); } catch { reachable = false; }
return adapter.getCapabilitySnapshot(); // stale/configured evidence can false-green.
```

#### Correct

```js
const status = await adapter.status();
return { reachable: true, capability: adapter.getCapabilitySnapshot(), status };
```


## Scenario: Source-Anchored Public Health

### 1. Scope / Trigger

Apply this contract when startup or `/health/live` and `/health/ready` release fields change. Public health is a bounded projection, not a deployment or binding dump.

### 2. Signatures

- `readRuntimeReleaseHealth(config, migrationVersion): HealthProjection`
- `readReleaseMetadata(path, expectations): ReleaseMetadata`
- `releaseHealthProjection(metadata, { migrationVersion, executionMode }): HealthProjection`
- `loadExpectedReleaseIdentity(environment, { production }): { version: 1, sourceSha } | undefined`
- `validateExpectedReleaseIdentity(value, { production }): { version: 1, sourceSha } | undefined`
- Local deployment input: `SYSTEM_PLUS_EXPECTED_SOURCE_SHA=<40 lowercase hex>`

### 3. Contracts

Startup reads the immutable `release.json` adjacent to the packaged runtime and checks package version, supported migration range, and observed current migration. Production also requires a separate closed assembly projection `{ version: 1, sourceSha: <40 lowercase hex> }`; missing, malformed, development, or mismatched expected source identity fails closed.

The real local `npm start` path projects only `SYSTEM_PLUS_EXPECTED_SOURCE_SHA` from the process environment before reading secrets, creating data directories, opening SQLite, or listening. It never copies this input into runtime JSON or public health. `release.json` cannot supply or default the expectation. A production Cloudflare composition must inject the same exact projection as an external deployment capability; repository code cannot claim that hosted injection exists.

Development may synthesize only the explicit `development` identity when the source-tree release file is absent and the assembly input is absent. Public liveness/readiness expose exactly `packageVersion`, `releaseSha`, `migrationVersion`, `supportedMigrationVersions.{minimum,maximum}`, and `executionMode`, in addition to each endpoint's own status/setup field.

### 4. Validation & Error Matrix

- Production expected identity absent/malformed/development → `503 RELEASE_METADATA_INVALID` before listen.
- `SYSTEM_PLUS_EXPECTED_SOURCE_SHA` absent, uppercase, short, padded, accessor-backed, or `development` in production → `503 RELEASE_METADATA_INVALID` before secret/data/database/listen side effects.
- Production Cloudflare assembly without an independently injected exact identity → `503 RELEASE_METADATA_INVALID`; missing hosted composition is not simulated.
- Release file missing, mutable, malformed, wrong package/source/range/current migration → `503 RELEASE_METADATA_INVALID`.
- Development release file absent → bounded synthesized `development` metadata.
- Observed migration outside the release range or different from release `current` → startup failure.

### 5. Good/Base/Bad Cases

- Good: immutable packaged metadata matches an independently injected production source SHA.
- Good: the process supervisor or trusted CI environment injects `SYSTEM_PLUS_EXPECTED_SOURCE_SHA`, and it exactly matches immutable packaged metadata.
- Base: Cloudflare composition receives `{version:1,sourceSha}` from an external deployment/version capability and passes it through the shared assembly validator.
- Bad: reading `sourceSha` from `release.json` and feeding it back as its own expected identity.
- Base: source development run reports `development` plus the actual Store migration version.
- Bad: copying account IDs, binding IDs, URLs, paths, or self-asserted unanchored production identity into health.

### 6. Tests Required

- Production exact/missing/malformed/mismatched expectation and release file cases.
- Real `loadRuntimeConfig` production path accepts one exact process input and rejects missing/malformed values before secret or data side effects.
- Production Cloudflare composition rejects absent identity and accepts the same exact externally supplied projection.
- Production smoke maps trusted CI `GITHUB_SHA` into `SYSTEM_PLUS_EXPECTED_SOURCE_SHA`, starts the packaged `src/main.mjs`, and proves dashboard access after exact Origin/Host login and restart.
- Main startup liveness/readiness assert exact safe field sets and observed migration/mode.
- Added account/binding canaries never cross `healthFields`.
- Operational writer mode/epoch and restore-verification startup tests remain unchanged.

### 7. Wrong vs Correct

#### Wrong

```js
sendJson(res, 200, { ...config, ...bindings, release });
const expectedSourceSha = release.sourceSha; // self-asserted by the same artifact
```

#### Correct

```js
const config = await loadRuntimeConfig(); // expectation comes only from deployment assembly
const health = await readRuntimeReleaseHealth(config, migration.version);
sendJson(res, 200, { status: 'live', ...healthFields(health) });
```

