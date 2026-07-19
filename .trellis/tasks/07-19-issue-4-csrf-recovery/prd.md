# Rotate CSRF token during session recovery

## Goal

Allow an authenticated browser refresh to recover a valid CSRF proof without weakening session-bound CSRF protection.

## Requirements

- `GET /api/v1/auth/session` must generate a fresh opaque CSRF token and atomically replace the authenticated session's stored hash.
- Rotation must compare against the previously authenticated hash so concurrent recoveries cannot both establish valid proofs.
- The old token must fail immediately after successful rotation; the new token must authorize a protected mutation.
- Missing, revoked, expired, and disabled-user sessions must preserve existing authentication errors without returning token material.
- CSRF plaintext remains browser-memory-only and is never persisted, logged, audited, or placed in a URL/DOM attribute.

## Acceptance Criteria

- [ ] Refresh recovery returns a working token and invalidates the login token.
- [ ] Concurrent recovery yields at most one successful rotation for a given prior hash.
- [ ] Logout, revoked, expired, and unauthenticated recovery responses contain no CSRF token.
- [ ] Integration tests exercise recovery followed by a real protected mutation.
- [ ] PR closes GitHub issue #4.

## Out of Scope

- Changing the opaque session cookie or storing CSRF proof in browser storage.
