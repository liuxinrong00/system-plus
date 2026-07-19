# Backend Quality Guidelines

## Scenario: Runtime Transport Boundary

### 1. Scope / Trigger

Apply this contract whenever startup host, origin, TLS termination, proxy trust, or session-cookie policy changes. System Plus serves HTTP directly; non-loopback exposure is allowed only behind an explicitly declared trusted reverse proxy that terminates TLS.

### 2. Signatures

- `validateRuntimeTransport(config): Readonly<TransportConfig>`
- `withValidatedTransport(config): Readonly<RuntimeConfig>`
- Startup failure: `SafeError('INSECURE_TRANSPORT_CONFIG', safeMessage, 503)` before database/server creation.

### 3. Contracts

Runtime fields:

- `host: string` — literal loopback for development; any non-loopback requires production.
- `port: integer` — `1..65535`.
- `production: boolean`.
- `origin: string` — exact HTTP(S) origin; no credentials, path, query, or fragment.
- `tlsTermination: 'none' | 'trusted-reverse-proxy'`.
- `trustProxyHeaders: false` — forwarded headers do not establish origin trust.
- `sessionCookieSecure: boolean`; production must explicitly set `true`.

Production cookies are serialized as `Secure; HttpOnly; SameSite=Strict; Path=/`. Logout uses identical attributes plus expiry/max-age deletion.

### 4. Validation & Error Matrix

- Loopback + development + omitted origin → derive fixed `http://<host>:<port>` and allow non-Secure cookie.
- Non-loopback + non-production → `INSECURE_TRANSPORT_CONFIG`.
- Production + TLS mode other than `trusted-reverse-proxy` → reject.
- Production + non-HTTPS/missing origin → reject.
- Production + `sessionCookieSecure !== true` → reject.
- `trustProxyHeaders === true` → reject; configure exact `origin` instead.
- Mutation Origin differs from configured origin → `403 FORBIDDEN`.

### 5. Good/Base/Bad Cases

- Good production: non-loopback bind, fixed HTTPS origin, declared trusted reverse-proxy TLS, Secure cookie, proxy headers ignored.
- Base development: `127.0.0.1` or `::1`, fixed derived HTTP origin, non-Secure cookie.
- Bad: `0.0.0.0` with default/development mode or request-Host-derived origin.

### 6. Tests Required

- Table-test every accepted/rejected configuration combination.
- Call `startSystem` with an unsafe override and assert rejection occurs before listen.
- Start a loopback development server and observe `/health/live`.
- Login/logout under valid production policy and assert complete cookie attributes.
- Submit a mutation with wrong and exact Origin values; only exact configured origin passes the origin gate.

### 7. Wrong vs Correct

#### Wrong

```js
const expected = `http://${req.headers.host}`;
const secure = config.production === true;
```

#### Correct

```js
const config = withValidatedTransport(rawConfig);
service.requireMutation(session, csrf, requestOrigin, config.origin);
const cookie = serializeCookie('sp_session', token, { secure: config.sessionCookieSecure });
```
