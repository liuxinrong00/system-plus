# Backend Error Handling

## Scenario: Unavailable Control-Plane Capability

### 1. Scope / Trigger

Use this contract when a versioned API route is intentionally present but its authoritative data source or execution capability is not wired. Never return an empty success value to represent missing implementation.

### 2. Signatures

- Route handler: `throw new SafeError('CAPABILITY_UNAVAILABLE', message, 501)`.
- Problem response: HTTP `501`, `Content-Type: application/problem+json`.

### 3. Contracts

```json
{
  "type": "urn:system-plus:problem:capability_unavailable",
  "title": "The instances capability is not available.",
  "status": 501,
  "detail": "The instances capability is not available.",
  "code": "CAPABILITY_UNAVAILABLE",
  "requestId": "<uuid>"
}
```

`SafeError` messages are response-safe by definition. Unknown exceptions always become generic `INTERNAL_ERROR` responses and lose their original message, stack, cause, and metadata.

### 4. Validation & Error Matrix

- Authoritative query implemented, zero rows → `200` with the normal empty collection contract.
- Route exists, data source not connected → `501 CAPABILITY_UNAVAILABLE`.
- Connected observation fails → its typed safe upstream/observation error; never rewrite it as empty or unavailable implementation.
- Unknown exception → `500 INTERNAL_ERROR` with generic detail.

### 5. Good/Base/Bad Cases

- Good: persisted query returns traceable records and source timestamps.
- Base: persisted query returns a real empty collection.
- Bad: placeholder route returns `[]` before any repository/adapter query exists.

### 6. Tests Required

- Authenticate, call every affected route, assert status, media type, stable code, bounded safe detail, and request ID.
- Assert the frontend classifies `CAPABILITY_UNAVAILABLE` separately from successful empty data and `503` observation failure.
- Assert an unknown thrown `Error` does not expose its message.

### 7. Wrong vs Correct

#### Wrong

```js
if (unimplemented) sendJson(res, 200, [], requestId);
```

#### Correct

```js
if (unimplemented) {
  throw new SafeError('CAPABILITY_UNAVAILABLE', 'The jobs capability is not available.', 501);
}
```
