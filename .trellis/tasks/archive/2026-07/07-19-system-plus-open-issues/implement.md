# Open Issues Implementation Plan

## Delivery Rules

- One branch and pull request per GitHub issue; merge only after its focused smoke scenario and existing relevant checks pass.
- Each next branch starts from the merged `master`.
- Do not invent NewAPI routes or fields. Write tests with an explicit local capability profile.
- Never persist or print provider/Admin credentials; canary-scan durable and output surfaces.

## Ordered Child Delivery

### 1. Issue #1 — query capability semantics

- Replace fabricated empty list responses with stable `CAPABILITY_UNAVAILABLE` problem details.
- Add a dedicated console unavailable presentation while retaining empty and generic failure states.
- Exercise authenticated HTTP and presentation mapping; create PR with `Closes #1`, merge, and update local `master`.

### 2. Issue #2 — transport security

- Add strict runtime transport validation and deterministic trusted-origin normalization.
- Reject unsafe non-loopback combinations before listen; align login/logout cookie attributes.
- Exercise configuration matrix and a real server start/cookie scenario; create PR with `Closes #2`, merge, and update local `master`.

### 3. Issue #4 — CSRF recovery

- Add Store compare-and-swap CSRF rotation and SystemService recovery method.
- Return only the successfully rotated token from `/auth/session`.
- Exercise old/new token mutation, concurrency, logout/revocation/expiry; create PR with `Closes #4`, merge, and update local `master`.

### 4. Issue #5 — NewAPI execution and reconciliation

- Add target loading/assembly, additive observation persistence, job queue/lease/fencing APIs, and executor/runtime composition.
- Persist apply intent/job before adapter dispatch; implement success, failed-safe, outcome-unknown, lease recovery, and reconciliation transitions.
- Wire startup/shutdown and protected reconciliation path; smoke test the full mock NewAPI provisioning path and restart recovery.
- Create PR with `Closes #5`, merge, and update local `master`.

### 5. Issue #3 — end-to-end contract suite

- Add reusable local mock NewAPI/profile fixtures.
- Cover adapter success/failure/security matrix, operation executor/jobs/restart/reconciliation, CSRF refresh mutation, reauth replay/expiry, optimistic conflict, and secret canary scans.
- Add the suite to `npm test`; run full build/clean/production verification and browser smoke.
- Create PR with `Closes #3`, merge, then verify no batch PR or issue remains open.

## Risk Controls

- `src/db/store.mjs`: additive schema and optimistic SQL predicates; verify existing databases open and fresh databases migrate.
- `src/services/system.mjs`: transition owner; keep state/audit writes transactional and avoid parallel transition definitions.
- `src/newapi/*`: preserve the closed adapter and destination policy; executor cannot accept URL/method/header input.
- `src/server/app.mjs`: retain authentication/origin/CSRF/precondition ordering and safe problem responses.
- Process crash after mutation intent is always ambiguous; recovery reconciles and never repeats create.
