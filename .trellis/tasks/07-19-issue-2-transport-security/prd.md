# Enforce safe HTTP and cookie deployment

## Goal

Prevent credentials and sessions from being exposed by an accidental non-loopback plaintext deployment while preserving loopback HTTP development.

## Requirements

- Runtime configuration must reject non-loopback binding unless production mode, trusted reverse-proxy TLS termination, a fixed HTTPS origin, and secure session cookies are all explicit.
- Mutation origin validation must use the configured trusted origin, never derive trust from the request `Host` header.
- Production session cookies must always use `Secure; HttpOnly; SameSite=Strict`; logout must use the same security attributes.
- Loopback development may use HTTP and non-Secure cookies with a fixed origin derived from configured host and port when omitted.
- Validation errors must be stable, safe, and occur before the server begins listening.

## Acceptance Criteria

- [ ] Non-loopback plaintext, missing TLS-termination responsibility, missing HTTPS origin, and non-Secure production combinations refuse startup.
- [ ] Valid production reverse-proxy configuration starts and emits Secure login/logout cookies.
- [ ] `127.0.0.1` and `::1` HTTP development configurations still start.
- [ ] Automated tests cover every accepted/rejected configuration combination and exact origin behavior.
- [ ] PR closes GitHub issue #2.

## Out of Scope

- Implementing direct TLS certificate handling in the Node process or trusting arbitrary forwarded headers.
