# Fix unavailable control-plane query semantics

## Goal

Stop presenting unimplemented instance, health, drift, and job queries as valid empty collections.

## Requirements

- `GET /api/v1/instances`, `/health`, `/drift`, and `/jobs` must either return real traceable records or `501` problem details with stable code `CAPABILITY_UNAVAILABLE`.
- The problem response must identify the unavailable capability without exposing internal errors.
- The console must render capability-unavailable separately from an empty collection and from an observation failure.
- Existing authenticated list routes backed by SQLite remain unchanged.

## Acceptance Criteria

- [ ] All four endpoints return `501 application/problem+json` with `CAPABILITY_UNAVAILABLE` while their data sources remain unwired.
- [ ] The console presents a dedicated unavailable state for that code and keeps empty and generic failure states distinct.
- [ ] Integration tests cover the API problem contract and client/UI presentation mapping.
- [ ] PR closes GitHub issue #1.

## Out of Scope

- Implementing the four persistence-backed query projections; issue #5 owns the execution/job path and future monitoring work owns observations.
