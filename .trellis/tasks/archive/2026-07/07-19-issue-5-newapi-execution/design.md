# NewAPI Execution and Reconciliation Design

## Composition

`startSystem` loads configured targets, compiles each target policy/profile, reads the Admin token into a bounded buffer, creates the closed HTTP client and adapter, upserts instance capability metadata, and builds an `OperationExecutor`. The executor is injected into `SystemService`; no route receives a client, URL, token, profile, method, or upstream path.

## Apply Flow

1. Validate role, reauthentication ticket, operation version/state/expiry, target capability hash, and provider-key byte bounds.
2. In one immediate transaction, create or bind the local member, move the operation to `DISPATCHING`, increment attempt/version, and insert a unique operation job already leased to the immediate executor.
3. Call only the typed adapter method selected by operation type.
4. On verified success, persist safe observation/external ID, update member lifecycle, mark operation/job succeeded, and append audit in one transaction.
5. On `requestBytesSent === false`, mark job dead and operation/member `FAILED_SAFE`/`QUARANTINED` with a safe error class.
6. On a possible external effect, mark operation `OUTCOME_UNKNOWN`, mark the apply job dead, and enqueue one reconciliation job. Never re-enqueue the mutation.
7. Clear the provider-key buffer in `finally` before returning or processing response data further.

Credential-free enable/disable/local retirement operations use durable READY jobs and the same lease/fencing and optimistic transition owner. Rotation creates and verifies a successor before scheduling the predecessor-disable job.

## Durable Recovery

A job lease update increments `lease_generation`; completion predicates include job ID, owner, generation, and `LEASED` state. Startup recovers expired leases. Read-only or credential-free jobs may be safely resumed only when the operation state/version still matches. A credential-bearing create left in `DISPATCHING` or `VERIFYING` becomes `OUTCOME_UNKNOWN` and reconciliation because the process cannot prove whether bytes were transmitted.

## Reconciliation

The reconciliation job never performs the original mutation. It queries the channel ID when known; otherwise it searches the configured channel collection for the deterministic name. Matching approved projection converges to `SUCCEEDED`. Proven absence before any persisted external ID returns a provisioning operation to `AWAITING_SECRET`/`FAILED_SAFE` according to evidence. Conflicting or structurally incompatible observations become `MANUAL_INTERVENTION` and lock further writes.

## Persistence

Add safe observation storage and Store-owned job/operation transition methods. Durable rows contain IDs, normalized states, capability hash, safe projection, timestamps, and safe error classes only. Provider key, Admin token, URLs, arbitrary payloads, and raw upstream response bodies have no schema field.

## Shutdown

Stop scheduling, wait for the active bounded operation, close adapters/clients/server/store, then zero Admin, auth-root, and fingerprint buffers. Shutdown never changes an ambiguous operation to success or repeats an external effect.
