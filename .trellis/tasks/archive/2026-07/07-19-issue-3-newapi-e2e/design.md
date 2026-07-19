# NewAPI End-to-End Contract Design

## Test Boundary

The suite uses only loopback servers and temporary runtime directories. A complete test-only capability profile maps stable internal inputs to mock wire fields; production defaults remain unchanged. The mock owns deterministic channel state and controlled failure modes, while assertions consume public HTTP, Store projections, and captured safe request metadata.

## Scenario Layers

- Adapter contract scenarios prove destination pinning, Host/SNI/auth behavior, response bounds/normalization, typed mutation methods, and read-after-write comparison.
- Lifecycle scenarios prove HTTP authentication, planning, independent approval, one-use reauthentication, apply, durable job execution, observation persistence, and operation/member/audit transitions.
- Recovery scenarios close the mock connection after committing a mutation, restart System Plus with the same SQLite file, and run reconciliation. The create-call count must remain one.
- Browser/session scenarios rotate CSRF through `/auth/session`, mutate with the replacement token, and reject stale/concurrent/revoked/expired proofs.
- Secret scenarios scan every durable file and serialized public surface for unique provider/Admin canaries.

## Determinism

Use injected clocks where expiry or lease timing matters, explicit random UUID fixtures where dedupe matters, bounded server timeouts, and teardown hooks for servers/files. Avoid ambient DNS, internet, real credentials, fixed ports, and sleep-based assertions.
