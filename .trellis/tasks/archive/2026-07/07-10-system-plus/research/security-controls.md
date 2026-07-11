# System Plus Security Control Research

## Non-negotiable controls

- Plans contain only non-secret intent. Collect a provider key only in the final apply request after approval; send it in one bounded synchronous attempt; never serialize it to SQLite, jobs, URLs, errors, logs, metrics, audit, browser storage, or exports. A crash loses it and requires re-entry.
- Use a closed server-side operation catalog. Unknown operation types/fields fail validation; there is no generic upstream proxy. Root and destructive handlers are absent, not merely hidden.
- Requester and approver are distinct stable user IDs. Approval binds to a versioned canonical plan hash, exact target/resource, normalized non-secret inputs, precondition digest, and expiry. Re-plan/edit/target change/expiry invalidates approval. Approval/apply require recent MFA reauthentication.
- Targets are configured out of band. Reject user-supplied URLs, redirects, environment proxies, userinfo/fragments, noncanonical addresses, loopback/link-local/private/multicast/unspecified destinations outside explicit local-test mode, and any resolved address outside the configured origin policy.
- Admin tokens are read from an owner-only deployment secret file at process start, attached only inside the validated outbound client, never inherited by child processes, and rotated by controlled restart.
- Re-read target state immediately before apply and compare the approved precondition digest. Mismatch stops without a write and requires a new plan.
- Persist operation intent before dispatch. Retry automatically only when no request bytes were sent. Post-send timeout/disconnect/crash becomes `OUTCOME_UNKNOWN`, then reconciliation/manual resolution.
- Mutations use CSRF tokens plus same-origin checks, strict server authorization, opaque server sessions, short expiry, session rotation, password scrypt hashing, TOTP MFA, and account-disable/role checks. No default/shared credentials.
- Secret pages and authenticated responses use `Cache-Control: no-store`; the console uses password inputs, never repopulates keys, clears them after apply, uses no third-party scripts/raw HTML, and sends restrictive CSP/frame/referrer/content-type headers.
- Audit is append-only through application APIs, hash chained, verified on startup/export/restore, and protected from update/delete by SQLite triggers. SQLite is tamper-evident only; signed/off-host checkpoints are required for independent immutability.
- Local state transitions use one transaction, compare-and-swap versioning, target-scoped serialization, WAL, FULL synchronous mode, busy timeout, durable leases, and fencing generations. Never hold a DB transaction over HTTP.

## Honest single-node guarantees

- SQLite cannot provide high availability, exactly-once external effects, or protection from an attacker who can rewrite the database and checkpoints.
- A garbage-collected Node process cannot promise complete in-memory zeroization. The defensible guarantee is no application-controlled persistence/disclosure, bounded lifetime, best-effort buffer clearing, disabled body capture/core dumps, and protected swap/host.
- Production hardening requires TLS termination, loopback/private binding, a dedicated low-privilege account, owner-only data/secrets/backups, restricted egress, dependency patching, supervised restart, encrypted backups, and tested restore.

## Required adversarial verification

- Canary provider key/Admin token through success, validation error, upstream echo, timeout, cancellation, and restart; scan database/WAL/SHM, backups, jobs, logs, exports, API responses, and DOM.
- Self-approval, two sessions for one identity, expired/stale/altered plans, target substitution, concurrent approve/apply/cancel, missing Origin/CSRF, disabled account, role downgrade, and direct-route authorization.
- SSRF variants: IPv4/IPv6 local/private/link-local, alternate IP encodings, trailing dots, userinfo, redirects, proxy variables, multiple DNS answers, and rebinding simulation.
- Failure injection before connect, during upload, after upstream commit, before/after local commit, and after restart; assert no blind duplicate transmission.
- Audit alteration/deletion/reorder/truncation and backup rollback; assert visible detection without leaking canaries.
