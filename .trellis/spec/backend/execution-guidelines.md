# NewAPI Execution and Reconciliation

## Scenario: Durable External Mutation

### 1. Scope / Trigger

Apply this contract whenever an approved operation can mutate NewAPI. External mutations must be authorized, durable before dispatch, fenced, read-after-write verified, and reconciled rather than retried when the external outcome is ambiguous.

### 2. Signatures

- `createTargetRegistry(runtimeConfig): Promise<TargetRegistry>`
- `OperationExecutor.assertExecutable(operationId): OperationExecutionContext`
- `OperationExecutor.executeCredential({ operationId, version, credential, fingerprint, actorId }): Promise<void>`
- `OperationExecutor.enqueueReady(operationId): EnqueueResult`
- `OperationExecutor.drainOnce(at?): Promise<boolean>`
- `Store.leaseNextJob({ workerId, now, leaseMs }): Job | null`
- `Store.completeJob({ id, workerId, generation, state, errorClass?, now? }): boolean`

### 3. Contracts

Target configuration is a versioned JSON record with `version: 1` and exact `targets[]` entries. Each target provides an ID, alias, bounded `adminTokenFile`, closed address policy, and compiled capability profile. Production never enables test/non-public address exceptions.

Before apply, the executor recomputes the operation precondition from target identity, pool/member version, policy version, and capability hash. It rejects stale plans before changing operation state or inserting a job.

Before network I/O, a credential operation atomically creates its local member, moves the operation to `DISPATCHING`, increments operation version/attempt, and inserts an already leased `OPERATION_EXECUTION` job. Credential-free operations insert a deduplicated `READY` job.

Job completion is fenced by job ID, lease owner, lease generation, and `LEASED` state. Persisted observations contain only capability-profile-safe projections and provenance. Provider/Admin credentials, target URLs, raw upstream payloads, and arbitrary error text have no persistence field.

Typed adapter `error.outcome` is authoritative. `requestBytesSent === true` is only a conservative fallback for errors without an explicit outcome. Operation `outcome_class` may be `OUTCOME_UNKNOWN`, while the job, alert context, and audit details retain the safe root class such as `UPSTREAM_UNAVAILABLE` or `INCOMPATIBLE_RESPONSE`.

### 4. Validation & Error Matrix

- Missing target, write lock, or invalid target configuration -> `CAPABILITY_UNAVAILABLE` / `TARGET_CONFIG_INVALID`; no dispatch.
- Changed pool/member/policy/capability precondition -> `PRECONDITION_CHANGED`; operation remains approved.
- Verified mutation and observation -> operation/job `SUCCEEDED`, member projection and observation committed together.
- Explicit `FAILED_SAFE` (for example authenticated rejection, rate limiting, or channel validation) -> `FAILED_SAFE` even when request bytes were transmitted; no reconciliation job.
- Explicit `OUTCOME_UNKNOWN`, or transmitted bytes without an explicit outcome -> `OUTCOME_UNKNOWN`; enqueue exactly one reconciliation job, retain the safe root failure class, and never repeat the mutation.
- Reconciliation proves no external effect -> `FAILED_SAFE`.
- Reconciliation finds a conflicting or structurally invalid projection -> `MANUAL_INTERVENTION`, quarantine the member, lock instance writes, and open a critical alert.
- Stale lease owner/generation -> completion returns `false`; the caller must not commit a terminal operation state.

### 5. Good/Base/Bad Cases

- Good: persist dispatch intent, call one typed adapter method, verify through the capability profile, then atomically commit operation/member/job/observation/audit state.
- Base: restart finds an expired credential-dispatch lease, marks the operation outcome unknown, and creates one reconciliation job without replaying create.
- Bad: catch a local SQLite commit error inside the network-error handler and misclassify it as a NewAPI failure.
- Bad: retry create/update after a timeout merely because the worker lease expired.

### 6. Tests Required

- HTTP provisioning with approval and action-bound reauthentication; assert one NewAPI create, verified projection, durable job, member external ID, observation source, and `SUCCEEDED` state.
- Pre-send and post-send failures; assert `FAILED_SAFE` versus `OUTCOME_UNKNOWN` and zero versus one reconciliation job.
- Restart and lease fencing; assert one recovered reconciliation job and rejection of a stale generation completion.
- Reconciliation success, proven absence, and projection conflict; assert convergence, no repeated mutation, alert/write-lock behavior, and safe evidence only.
- Mutate a pool/member version after approval; assert apply fails before job insertion or upstream request.
- Scan SQLite, WAL/SHM, API projections, jobs, observations, and audit for provider/Admin canaries.

### 7. Wrong vs Correct

#### Wrong

```js
try {
  const result = await adapter.createDisabledChannel(input);
  finishSuccess(result); // A local commit failure falls into the network catch.
} catch (error) {
  finishFailure(error);
}
```

#### Correct

```js
let result;
try {
  result = await adapter.createDisabledChannel(input);
} catch (error) {
  finishFailure(error);
  return;
}
finishSuccess(result); // Local transaction errors stay local and visible.
```
