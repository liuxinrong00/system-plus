# Cover NewAPI execution contracts end to end

## Goal

Make `npm test` prove the real NewAPI execution, failure classification, durable job, restart, reconciliation, CSRF recovery, and reauthentication contracts without external network access.

## Requirements

- Use a deterministic local mock NewAPI server and explicit test capability profile; never use a real credential or remote endpoint.
- Cover create/update/enable/disable success with read-after-write projection verification.
- Cover destination policy, Host/TLS/auth materialization, response size, invalid JSON, timeout, non-2xx, pre-send failure, and ambiguous post-send failure.
- Cover durable job creation, lease/fencing, restart recovery, deduplication, optimistic conflict, and reconciliation convergence.
- Cover refreshed-session CSRF mutation plus one-use and expired reauthentication tickets.
- Assert operation state and safe audit evidence for every failure category and scan persisted/output artifacts for secret canaries.

## Acceptance Criteria

- [ ] At least one offline test executes HTTP → operation → executor → mock NewAPI → persisted observation → reconciliation.
- [ ] Every issue-listed failure class has an observable state/audit assertion.
- [ ] `npm test` runs the new contract suite and fails for plausible lifecycle, security, or dedupe regressions.
- [ ] PR closes GitHub issue #3.

## Out of Scope

- Testing an unconfigured real NewAPI deployment or adding unconfirmed wire mappings.
