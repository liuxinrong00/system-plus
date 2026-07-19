# NewAPI End-to-End Contract Test Plan

## Fixture

Build one local HTTP mock with explicit channel state, request capture, deterministic IDs, and per-request failure injection. Compile a complete test-only target policy/profile; bind to loopback with explicit test allowances. Keep all credentials as canaries and tear down every server/runtime directory.

## Matrix

1. Adapter create/update/enable/disable with exact Host/auth headers and read-after-write projection.
2. Address/DNS rejection before authentication materialization; redirect, response-size, JSON, timeout, non-2xx, and send-state classification.
3. Full HTTP login/plan/approval/reauth/apply path through durable executor and persisted observation.
4. Job dedupe, lease fencing, optimistic operation version conflict, expired lease/restart recovery.
5. Ambiguous post-commit disconnect followed by reconciliation convergence without a second create.
6. Session recovery CSRF rotation followed by protected mutation; stale token, concurrent recovery, logout, reauth replay, and expiry rejection.
7. Secret scans across database/WAL/SHM, audit, jobs, observations, API captures, logs, and web-visible data.

## Verification

Add the contract file to `npm test`, then run `npm test`, clean-state regression, build verification, production-mode smoke, and a browser console smoke against the built server. Assertions target observable state, boundaries, transitions, and real errors; no source-text assertions.
