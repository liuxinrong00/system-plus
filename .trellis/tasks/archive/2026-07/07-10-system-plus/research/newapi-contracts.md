# NewAPI Management Contract Research

## Additional verified source

User supplied `https://github.com/talex-touch/mesh-api`. The 2026-07-11 `main` branch is a public fork of `QuantumNous/new-api`. Its `router/api-router.go` confirms public `GET /api/status`, registers channel routes, applies `AdminAuth` to `GET /api/log/`, and applies `RootAuth` to `/api/option`; `controller/channel.go` shows list queries omit the upstream `key` field. This source evidence improves route/permission confidence but does not authorize direct database access or hard-code a live wire schema. The external version-pinned capability profile remains the write gate.

## Evidence boundary

The source requirement (`C:/tmp/NewAPI_管理员接口_外置运维号池方案.md`) inventories the official NewAPI documentation and explicitly warns that deployed versions differ. On 2026-07-10, this workstation could not reach `docs.newapi.pro`, GitHub, Gitee, jsDelivr, or the npm registry, and no real NewAPI instance/version was supplied. Exact wire fields that were not confirmed by the source document must not be guessed.

## Confirmed endpoints and permissions

- Public: `GET /api/status`.
- Admin: `GET /api/channel/`, `GET /api/channel/test/{id}`, `GET /api/channel/update_balance/{id}`, `GET /api/group/`, `GET /api/log/`, `GET /api/task/`.
- The source confirms channel create, update, query/search, model-discovery, model-list, and enable/disable interface families, but not every exact method/path/body for every NewAPI version.
- Authentication is `Authorization: Bearer <Admin Access Token>`; some versions also require `New-Api-User: <admin user id>`.
- Root `/api/option/`, collection-wide channel tests/balance refresh, multi-key, bulk delete, channel delete, log delete, and user delete are excluded.

## Required adapter behavior

1. Targets are immutable deployment configuration IDs. No request or plan may carry a URL.
2. Require HTTPS except explicit local contract-test mode; pin scheme/host/port and resolved destination, disable redirects and environment proxies, and attach credentials only after validation.
3. Keep a per-target capability profile for confirmed routes/methods, authentication-header requirements, envelope/list/pagination shapes, write field mapping, channel status mapping, model encoding, and create/update response form.
4. `GET /api/status` is only a liveness/version hint. A version/build or response-shape change invalidates the profile and locks writes.
5. Writes stay locked until required read probes and a disabled sandbox-channel contract exercise prove the target mapping.
6. Unknown fields are ignored for behavior and represented only by bounded field-name/type summaries. Unknown status/type/model values normalize to `UNKNOWN`, never enabled/healthy.
7. Bound response bytes, collection sizes, pagination loops, string lengths, and timeouts. Stop on repeated pages, missing IDs, or type changes.
8. HTTP 401/403 = auth failure; 429 = rate limit/backoff without rotation; 5xx/network = NewAPI unavailable; malformed 2xx = incompatible response.
9. NewAPI does not document POST idempotency, ETags, `If-Match`, or transactions. Create/update success therefore requires read-after-write reconciliation against an approved allowlisted projection and deterministic channel names.
10. A timeout/disconnect after request transmission is `OUTCOME_UNKNOWN`; never blindly retry.

## Target-instance activation checklist

- Record exact NewAPI version/build from bounded status fields when available.
- Probe actual routes/methods and response envelope/list/pagination shapes.
- Confirm whether `New-Api-User` is mandatory.
- Confirm channel create/update required fields and replacement-vs-patch semantics.
- Prove disabled/enabled status values using a sandbox channel.
- Confirm model/group encodings, test latency units, balance units, and response IDs.
- Confirm that channel reads omit or mask keys; reject a profile that returns plaintext secrets.
- Re-run the contract suite after every version/build change before re-enabling writes.
