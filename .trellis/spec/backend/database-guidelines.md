# Backend Database Guidelines

## Scenario: Session-Bound CSRF Rotation

### 1. Scope / Trigger

Use compare-and-swap whenever authenticated session recovery replaces a CSRF proof. The database stores only purpose-separated hashes; plaintext tokens exist only in the response/browser-memory boundary.

### 2. Signatures

- `Store.session(tokenHash, at): SessionSnapshot | null`
- `Store.rotateSessionCsrf(tokenHash, previousHash, nextHash, at): boolean`
- `SystemService.recoverSession(snapshot): { user, csrfToken, expiresAt }`

### 3. Contracts

The rotation update changes `sessions.csrf_hash` and `last_seen_at` only when all predicates match:

- `token_hash = authenticated session hash`
- `csrf_hash = snapshot csrf hash`
- `revoked_at IS NULL`
- `expires_at > now`
- `absolute_expires_at > now`

The new `csrf_hash` is the purpose-separated SHA-256 storage hash from `issueOpaqueToken('csrf')`. No plaintext CSRF value is written to SQLite, audit, logs, URLs, or DOM attributes.

### 4. Validation & Error Matrix

- Matching live snapshot → one row updated; return the new plaintext token.
- Stale/racing snapshot → zero rows; `409 SESSION_CHANGED`; do not return token material.
- Missing/revoked/expired session → authentication fails with `401` before rotation.
- Disabled user → authentication fails with `401` before rotation.
- Previous token after successful rotation → `403` on mutation.

### 5. Good/Base/Bad Cases

- Good: authenticated recovery performs a single SQL CAS and returns only its matching replacement token.
- Base: initial login inserts one session/CSRF hash pair.
- Bad: recovery returns a literal placeholder, keeps the old hash, or performs an unconditional `UPDATE`.

### 6. Tests Required

- Login → recover → old-token mutation rejected → new-token mutation passes the CSRF gate.
- Two recovery calls from the same snapshot: exactly one CAS succeeds.
- Missing, logout-revoked, expired, and disabled-user responses contain no `csrfToken` field.
- Browser reload remains authenticated and a browser-context mutation with the recovered token reaches domain validation.

### 7. Wrong vs Correct

#### Wrong

```js
return { csrfToken: 'session-bound-token-unavailable' };
```

#### Correct

```js
const csrf = issueOpaqueToken(OPAQUE_TOKEN_PURPOSE.CSRF);
if (!store.rotateSessionCsrf(session.tokenHash, session.csrfHash, csrf.tokenHash, now)) {
  throw new SafeError('SESSION_CHANGED', 'The session changed during recovery.', 409);
}
return { csrfToken: csrf.token };
```
