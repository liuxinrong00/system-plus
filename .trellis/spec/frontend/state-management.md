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
