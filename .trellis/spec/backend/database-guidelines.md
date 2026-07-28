# Backend Database Guidelines

## Scenario: Bounded Sliding Sessions and Logout

### 1. Scope / Trigger

Use compare-and-swap for authenticated activity, recovery that replaces CSRF, and live-session logout. Plaintext session and CSRF tokens exist only at the request/response and browser-memory boundary.

### 2. Signatures

- `Store.session(tokenHash, at): SessionSnapshot | null`
- `Store.touchSession({ tokenHash, previousExpiresAt, now, idleMs }): { expiresAt, absoluteExpiresAt } | null`
- `Store.recoverSession({ tokenHash, previousCsrfHash, nextCsrfHash, previousExpiresAt, now, idleMs }): { expiresAt, absoluteExpiresAt } | null`
- `Store.revokeSession({ tokenHash, previousCsrfHash, previousExpiresAt, now }): { revokedAt } | null`
- `SystemService.authenticate(token, { slide }): SessionSnapshot`
- `SystemService.recoverSession(snapshot): { user, csrfToken, expiresAt, absoluteExpiresAt }`
- `SystemService.logout(token, csrf): { signedOut, revoked, revokedAt? }`

### 3. Contracts

Login persists `absoluteExpiresAt = now + sessionAbsoluteMs` and `expiresAt = min(now + sessionIdleMs, absoluteExpiresAt)`. Equality at either deadline is expired. `absolute_expires_at` never changes.

Touch, recovery, and revocation match the prior `expires_at`, require `revoked_at IS NULL`, require both deadlines strictly greater than `now`, and require an enabled user. Recovery also matches and replaces `csrf_hash`. Touch and recovery clamp the resulting idle deadline to the absolute deadline and return the persisted deadlines.

Logout performs a non-sliding lookup. Missing, revoked, expired, or disabled sessions clear the cookie without invoking the revocation CAS. A live session requires its current CSRF hash; a CAS winner revokes, while a concurrent loser succeeds only after proving the session is now dead. If the loser still observes a live changed session, it returns `403` and does not clear the cookie.

### 4. Validation & Error Matrix

- Matching live touch → updated effective/absolute deadlines.
- Stale touch while the session remains live → `409 SESSION_CHANGED`.
- Matching live recovery → one new plaintext CSRF token plus persisted deadlines.
- Stale/racing recovery → `409 SESSION_CHANGED`; no token material returned.
- Missing/revoked/expired/disabled session → `401` on authenticated reads and no `csrfToken` field.
- Live logout with missing/wrong CSRF → `403 FORBIDDEN`; no revoke and no cookie deletion.
- Dead exact-origin logout → `200`, exact deletion cookie, and no CAS.

### 5. Good/Base/Bad Cases

- Good: activity and recovery slide only below the immutable absolute cap; one concurrent recovery wins.
- Base: initial login inserts one session/CSRF hash pair and returns both deadlines.
- Bad: unconditional touch/revoke, using `Date.now()` inside a CAS, treating deadline equality as live, or rotating CSRF without returning the effective deadline.

### 6. Tests Required

- Deterministic login/activity/recovery clocks asserting idle extension, absolute cap, and equality expiry.
- Two recovery calls from one snapshot: exactly one CAS succeeds.
- Wrong/missing CSRF logout leaves `revoked_at`, `expires_at`, and `Set-Cookie` unchanged.
- Absent/revoked/expired logout clears idempotently without calling `Store.revokeSession`.
- Concurrent valid logout requests converge to signed out with one CAS winner.
- Missing, revoked, expired, and disabled responses contain no plaintext CSRF.

### 7. Wrong vs Correct

#### Wrong

```js
store.db.prepare('UPDATE sessions SET expires_at=?, revoked_at=? WHERE token_hash=?').run(expires, now, hash);
```

#### Correct

```js
const deadlines = store.recoverSession({
  tokenHash: session.tokenHash,
  previousCsrfHash: session.csrfHash,
  nextCsrfHash: csrf.tokenHash,
  previousExpiresAt: session.expiresAt,
  now,
  idleMs,
});
if (!deadlines) throw new SafeError('SESSION_CHANGED', 'The session changed during recovery.', 409);
return { csrfToken: csrf.token, ...deadlines };
```

## Scenario: Durable Login Attempt Reservations

### 1. Scope / Trigger

Use the injected authoritative limiter for every login before account lookup or password verification. Node uses SQLite; Cloudflare uses one deployment-wide Durable Object, never a permissive Rate Limiting binding as the authority.

### 2. Signatures

- `deriveLoginLimitKeys({ secret, account, networkCohort }): { pairKey, networkKey, globalKey }`
- `LoginAttemptLimiter.reserve({ pairKey, networkKey, globalKey, now }): { reservationId, allowed, retryAfterMs }`
- `LoginAttemptLimiter.finish({ reservationId, outcome, now }): void`
- `Store.reserveLoginAttempt(input)` and `Store.finishLoginAttempt(input)` execute atomic SQLite transitions.

### 3. Contracts

Normalize the account for HMAC derivation and derive the network only from the normalized trusted socket/platform peer address. Never consume forwarded headers. Persist only domain-separated 64-hex HMAC keys, counters, deadlines, and opaque reservation IDs. Pair, network, and global dimensions may deny; there is no account-only hard-lock bucket.

Every allowed reservation is finished as `success` or `failure`. Known, unknown, and disabled accounts all reserve first, pay a real/dummy password cost, finish through the same port, and receive the same generic credential or limiter response shape.

### 4. Validation & Error Matrix

- Pair/network/global limit or bounded capacity reached → `429 RATE_LIMITED` with sanitized integer `Retry-After`.
- Limiter reserve/finish outage or malformed response → `503 AUTH_RATE_LIMIT_UNAVAILABLE`.
- Credential failure after a reservation → finish `failure`, then generic `401 INVALID_CREDENTIALS`.
- Credential success → finish `success`, reset only the pair failure state, then issue the session.
- Clean network with an attacked account → allowed unless its own pair, network, or the global bucket is limited.

### 5. Good/Base/Bad Cases

- Good: two service contexts and restarts observe one SQLite reservation state.
- Base: one failed login increments pair, network, and global counters without storing identity text.
- Bad: process-local `Map`, account-only lockout, raw username/address keys, forwarded-address trust, or an unthrottled outage fallback.

### 6. Tests Required

- Two SQLite contexts plus reopen share failures and in-flight reservations; concurrent reservations respect the in-flight ceiling.
- Same account on a clean trusted address is not locked by the attacked pair.
- Known/unknown response fields match; denial has bounded `Retry-After`; reserve and finish outages are safe `503` problems.
- SQLite, WAL, Durable Object rows, logs, and problem documents contain no raw account/address canaries.
- Durable Object storage is row/key partitioned, paginated within fixed bounds, and rejects reordered/corrupt reservation dimensions.

### 7. Wrong vs Correct

#### Wrong

```js
const failures = new Map();
failures.set(username, (failures.get(username) ?? 0) + 1);
```

#### Correct

```js
const keys = deriveLoginLimitKeys({ secret: loginRateLimitKey, account, networkCohort });
const reservation = await loginLimiter.reserve({ ...keys, now });
if (!reservation.allowed) throw loginRateLimited(reservation.retryAfterMs);
await loginLimiter.finish({ reservationId: reservation.reservationId, outcome, now: clock.now() });
```
