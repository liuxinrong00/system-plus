# Frontend State Management

## Server-State Presentation

The dependency-free console keeps session and CSRF values in module memory and treats every route result as one explicit server-state presentation. HTTP problem classification is owned by `src/web/state.mjs:classifyHttpProblem`; pages must not duplicate status/code switches.

## Collection States

- `ready`: authoritative rows exist.
- `empty`: an authoritative successful collection contains zero rows.
- `capability-unavailable`: the server returns `CAPABILITY_UNAVAILABLE`; no data source is connected.
- `unavailable`: a connected service or observation source cannot currently answer.
- `error`: another request failure occurred.

`capability-unavailable`, `empty`, and `unavailable` are not interchangeable. Operators use the distinction to decide whether to configure a capability, accept a real empty inventory, or investigate a failed observation.

## Required Pattern

```js
const presentation = classifyHttpProblem(problem.status, problem.code);
node.dataset.state = presentation.key;
```

Render the classifier's bounded copy. Do not render raw upstream error text. Retain `role="status"` or an equivalent accessible announcement for page-level state.

## Forbidden Pattern

```js
// Wrong: every failure looks like missing records.
const rows = response.ok ? await response.json() : [];
```

## Tests

- Pure contract test: `501 + CAPABILITY_UNAVAILABLE` maps to `capability-unavailable`.
- Browser smoke: authenticated navigation exposes `data-state="capability-unavailable"` and the dedicated heading/message.
- Empty-state test: successful `[]` remains `empty` and does not show an error.
- Observation-failure test: `503` maps to `unavailable`, not capability setup.

## Scenario: In-Memory Session Recovery and Logout

### 1. Scope / Trigger

Use this contract for login, reload recovery, deadline presentation, authorization denial, and logout in the dependency-free console.

### 2. Signatures

- `decodeSession(data): { csrfToken, user, expiresAt, absoluteExpiresAt }`
- `createApiClient().setCsrfToken(token)` stores CSRF in its closure only.
- `createApiClient().logout()` clears CSRF only after a successful server response.
- `decodeSessionDeadlineHeaders(headers): { expiresAt, absoluteExpiresAt } | null`
- `mergeRenderableSessionDeadlines(session, deadlines): RenderableSession`
- `loginProblemPresentation(problem): { key, title, message, tone, retryAfterMs }`
- `scheduleLoginRetry(button, form, retryAfterMs, schedule): boolean`

### 3. Contracts

`csrfToken` is never placed in DOM attributes, URLs, storage, or the renderable `session` object. The layout displays both effective idle and immutable absolute deadlines. A server `403` is rendered through `classifyHttpProblem` bounded `forbidden` copy; the UI never copies the role matrix or raw problem detail.

Logout sends the in-memory CSRF when present. A rejected live-session logout retains CSRF and keeps the signed-in layout so the operator can retry safely. A successful live or already-dead logout clears CSRF, clears renderable session state, and returns to login.

Every mapped protected `GET` that authenticates with sliding returns both `X-System-Plus-Session-Expires-At` and `X-System-Plus-Session-Absolute-Expires-At` as canonical non-negative decimal safe integers. The effective value is no greater than the absolute value. Resource JSON is unchanged. The API client validates the pair and returns it as `sessionDeadlines`; the app merges only monotonic deadlines for the current immutable absolute lifetime and never copies CSRF or response fields into renderable state. Valid headers on a bounded problem response are applied because the session already slid server-side.

Login keeps three bounded presentations distinct: `401 INVALID_CREDENTIALS` uses only the generic credential/MFA copy, `429 RATE_LIMITED` uses `classifyHttpProblem` plus a valid `Retry-After`, and `503 AUTH_RATE_LIMIT_UNAVAILABLE` uses the unavailable presentation. An integer retry window is capped at one hour; the submit button remains disabled for that exact window. Raw problem detail, username, network identity, and limiter cause are never rendered.

### 4. Validation & Error Matrix

- Missing/invalid deadlines or `expiresAt > absoluteExpiresAt` → `ContractError`; render no session.
- `401` from a protected request → clear in-memory CSRF and show login.
- `403 AUTHORIZATION_DENIED` → bounded forbidden state, keep the session.
- Failed logout → retain CSRF and render bounded problem copy.
- Successful logout → clear CSRF and session state.
- Both sliding headers absent → no deadline update. Exactly one header, non-canonical decimal, unsafe integer, or `expiresAt > absoluteExpiresAt` on success → `502 INVALID_RESPONSE`; keep the prior renderable session.
- Malformed optional deadline headers on a problem response → ignore only the headers and preserve the authoritative `401`/`403`/`429`/`503` problem. A `401` still clears in-memory CSRF.
- Deadline update with a different absolute lifetime or an older effective deadline → ignore as stale/out-of-order.
- `401 INVALID_CREDENTIALS` → generic credential/MFA presentation and immediate safe retry.
- `429 RATE_LIMITED` + valid integer `Retry-After` → bounded `rate-limited` presentation and disabled submit until `min(window, 3600s)` elapses.
- `503 AUTH_RATE_LIMIT_UNAVAILABLE` → bounded `unavailable` presentation, with no raw outage or identity detail.

### 5. Good/Base/Bad Cases

- Good: recovery rotates CSRF in memory and replaces the displayed effective deadline.
- Base: login displays both deadlines and exposes a logout control.
- Bad: `localStorage`, hidden CSRF inputs/attributes, client-owned role checks, stale configured duration, or clearing CSRF before a failed logout completes.
- Good: a dashboard response leaves its JSON contract unchanged, advances only the displayed idle deadline from paired headers, and a two-second login denial keeps submit disabled for two seconds.
- Base: a protected response without deadline headers leaves the current session projection unchanged; a generic `401` returns to login.
- Bad: adding deadlines to every resource body, accepting one/reversed header, regressing on an out-of-order response, rendering `problem.detail`, or immediately re-enabling a rate-limited login.

### 6. Tests Required

- Decoder rejects missing/reversed deadlines and never returns extra response fields.
- API client sends CSRF on logout, retains it after `403`, and clears it after `200`.
- `403 AUTHORIZATION_DENIED` maps to bounded `forbidden` presentation.
- Rendered session summary contains effective and absolute deadlines plus logout, but no CSRF token.
- Every mapped sliding read (including bounded denial/capability problems after authentication) returns paired ordered headers; `/auth/session` continues returning recovery deadlines in its existing body.
- API contract tests reject partial, leading-zero, reversed, and unsafe deadline headers while preserving resource JSON and stripping CSRF from merged renderable state.
- Browser/API tests preserve distinct `401`, `429`, and limiter-outage `503` classifications, never render canary detail, cap retry at one hour, and prove the submit control is released only after the scheduled delay.

### 7. Wrong vs Correct

#### Wrong

```js
localStorage.setItem('csrf', response.csrfToken);
client.clearCsrfToken();
await client.logout();
const data = await requestJson('/api/v1/dashboard');
session.expiresAt = data.expiresAt; // changes the resource contract and trusts body data
button.disabled = false; // defeats a valid Retry-After window
error.textContent = problem.detail; // may expose identity or outage detail
```

#### Correct

```js
const response = await client.requestJson('/api/v1/dashboard');
session = mergeRenderableSessionDeadlines(session, response.sessionDeadlines);
const loginState = loginProblemPresentation(problem);
scheduleLoginRetry(button, form, loginState.retryAfterMs);
await client.logout(); // clears closure state only after success
```
