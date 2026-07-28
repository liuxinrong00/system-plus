# Exclusive-writer cutover and rollback

## Scope and non-negotiable safety rules

Use this runbook to move the System Plus mutation writer between deployments or environments. It does not move database contents; use the isolated-restore runbook when a new D1 database is involved.

Exactly one writer may be active. A route change, Worker version rollback, deployment label, or database binding change is not a writer fence. Mutation permission requires all of the following to agree immediately before an adapter call:

1. immutable runtime mode is `active`;
2. persisted operational mode is `ACTIVE`;
3. immutable runtime writer epoch equals the persisted writer epoch; and
4. the process holds the current mutation lease.

Never edit the operational-control row directly. Never retry an external create, enable, disable, rollback, or rotation after an ambiguous result. Preserve durable intent and converge by observation/reconciliation only. A proven absence of the intended effect requires a new independently approved operation, not replay of the old operation.

The maintenance commands below are the repository-planned operator surface. Before a production change, verify the deployed release actually exposes them with its CLI help. If it does not, stop; direct SQL or an adapter call is not a substitute.

## Roles and evidence handling

Assign three people where staffing permits:

- **executor**: runs freeze, deployment, binding, and route steps;
- **approver**: independently authorizes activation or rollback; and
- **verifier**: compares evidence and observes both environments.

Use bounded reason codes from the approved change record, not free-form incident text. Run authenticated platform commands only from an approved operator workstation. Credentials, account identifiers, raw database identifiers, target URLs, signed URLs, provider responses, usernames, client addresses, secret paths, and lock reasons must not enter tickets, manifests, screenshots, terminal transcripts, or chat. Store hashes, stable safe status codes, release SHA, migration checksums, writer epochs, aggregate counts, and audit hashes instead.

## Repository proof versus hosted evidence

Repository proof can establish the closed manifest schema, signature purpose separation, operational state/epoch transitions, stale-epoch rejection before adapter invocation, and observation-only recovery behavior. Local tests and a signed local artifact cannot establish the state of a Cloudflare account.

For a hosted cutover, the owner must independently retain sanitized evidence of:

- the source and target deployment version identifiers and full release SHAs;
- the binding-to-database mapping before and after promotion, represented in durable evidence by approved aliases or hashes rather than raw account/database identifiers;
- route/version promotion and rollback records;
- source and target secret/binding capability inventories;
- Queue consumer and Cron trigger state;
- credential revocation or egress fencing of the old writer; and
- Cloudflare audit events for the operator actions.

Absence of this account evidence is a failed prerequisite. Do not mark a hosted control green because repository tests pass.

## Pre-cutover checklist

Record one sanitized change evidence bundle. All values below must come from the same quiescence attempt.

- [ ] Approved source deployment hash and full 40-hex release SHA.
- [ ] Source runtime mode, persisted mode, deployment identity hash, and writer epoch `E`.
- [ ] Exact migration ledger: monotonically ordered versions and each 64-hex checksum.
- [ ] Audit verification succeeds; record audit tip sequence/hash and latest signed checkpoint sequence/hash/signature verification result.
- [ ] Business counts: users, instances, pools, members, operations, and alerts.
- [ ] Pending operation counts: `PLANNED`, `AWAITING_APPROVAL`, `APPROVED`, `AWAITING_SECRET`, `READY`, `DISPATCHING`, `VERIFYING`, `OUTCOME_UNKNOWN`, `RECONCILING`, and `MANUAL_INTERVENTION`.
- [ ] Pending job counts: `READY`, `LEASED`, and `RETRY_WAIT`.
- [ ] Identifiers of unresolved operations are kept only in the access-controlled incident/change record; aggregate counts go in portable evidence.
- [ ] Target release supports the current migration version and has the same expected schema/checksum contract.
- [ ] Target is not publicly routed and cannot mutate: no active runtime mode, no usable NewAPI secret, no mutation Queue consumer/producer, no Cron mutation trigger, and no mutation egress.
- [ ] Rollback owner, approval authority, and abort conditions are named before freeze.

Run and retain the sanitized output:

```text
system-plus maintenance status --config <SOURCE_CONFIG>
system-plus audit verify --config <SOURCE_CONFIG>
system-plus maintenance inventory --config <SOURCE_CONFIG>
```

Do not proceed if audit verification, migration verification, release identity, or source epoch is uncertain.

## Freeze and prove quiescence

1. Start the single freeze transition:

   ```text
   system-plus maintenance freeze --config <SOURCE_CONFIG> --actor-id <APPROVED_OPERATOR_UUID> --reason <BOUNDED_REASON_CODE>
   ```

   `freeze` performs `ACTIVE -> FREEZING -> FROZEN`. `FREEZING` rejects new plans, apply, mutation dispatch, and mutating reconciliation. It must not report success while a mutation lease or live `DISPATCHING`, `VERIFYING`, or `RECONCILING` mutation remains.

2. If the command is interrupted or its result is ambiguous, do not issue another freeze as a blind retry. Observe status and inventory:

   ```text
   system-plus maintenance status --config <SOURCE_CONFIG>
   system-plus maintenance inventory --config <SOURCE_CONFIG>
   ```

   Continue from the observed persisted state. An expired dispatch is `OUTCOME_UNKNOWN` and requires observation-only reconciliation; it is never reset to `READY` merely because a lease expired.

3. Confirm all quiescence evidence:

   - [ ] persisted mode is `FROZEN` at epoch `E`;
   - [ ] no active mutation lease exists;
   - [ ] no operation is actively dispatching or verifying;
   - [ ] no mutating reconciliation is running;
   - [ ] every `OUTCOME_UNKNOWN` or `MANUAL_INTERVENTION` operation is inventoried and assigned for observation/manual handling;
   - [ ] Queue delivery and Cron cannot start a new mutation;
   - [ ] business and pending counts have been recaptured;
   - [ ] migration ledger is unchanged;
   - [ ] audit tip advanced only by expected maintenance/reconciliation events; and
   - [ ] a new signed audit checkpoint verifies at or after the freeze event.

4. Keep the source frozen. Remove its mutation route, Queue consumer, Cron trigger, NewAPI secret capability, or outbound mutation egress according to the approved platform design. Capture account evidence; repository status cannot prove these hosted changes.

## Stage the target behind both fences

1. Deploy the approved target release without public traffic. Its runtime writer epoch for activation is `E + 1`, but the shared persisted control remains `FROZEN` at `E`, so it must fail closed before network I/O.
2. Apply the target binding change independently from route promotion. Observe the deployment through a private health/readiness path and verify release SHA, migration range/current version, database identity hash, and execution mode.
3. Prove a stale source process at runtime epoch `E` and a premature target at runtime epoch `E + 1` both fail before adapter invocation while persisted state remains frozen.
4. Repeat the no-secret/no-queue/no-cron and no-public-route checks for the target. If any mutation capability can run before activation, abort.

## Independently approve and activate

The approver compares the frozen evidence bundle, target checks, account binding evidence, and epoch arithmetic. Approval must be independent of the executor and bound to source epoch `E`, target release SHA, and target binding hash.

Activate once:

```text
system-plus maintenance activate --config <TARGET_CONFIG> --actor-id <APPROVED_OPERATOR_UUID> --expected-epoch <E> --target-fingerprint <FROZEN_TARGET_FINGERPRINT_SHA256> --reason <BOUNDED_REASON_CODE>
```

Activation must atomically require persisted `FROZEN` at `E`, increment to `E + 1`, and record an audit event. A timeout or lost response is ambiguous: do not repeat activation. Observe both configurations with `maintenance status`. Success is proven only when the target reports `ACTIVE` at `E + 1` and the source is frozen or stale at `E`.

After activation:

1. promote the target version/route independently from the binding change;
2. send read-only health traffic first;
3. permit mutation traffic only after the target release, binding, route, mode, and epoch all match the approval;
4. observe one approved low-risk operation through durable intent, one adapter attempt, read-after-write verification, and audit completion; and
5. retain the previous release and binding definition for rollback, but do not make the old writer active.

## Completion evidence

- [ ] Source: frozen or stale runtime epoch `E`, no mutation credentials/egress, Queue consumer, Cron trigger, or write route.
- [ ] Target: persisted and runtime epoch `E + 1`, approved release SHA and binding hash, single active write route.
- [ ] One-writer probe: only target can reach an adapter; stale source rejection occurs before network I/O.
- [ ] Migration ledger/checksums match the approved values.
- [ ] Business counts and pending-state counts match the expected cutover inventory or have an explained, audited delta.
- [ ] Audit chain and signed checkpoint verify through the final cutover event.
- [ ] Every ambiguous operation remains observation-only; no old mutation was replayed.
- [ ] Platform deployment, binding, route, IAM/secret, Queue, Cron, and egress evidence is attached separately and sanitized.

## Rollback

### Before target activation

Keep the target unrouted and non-mutating. The source may be reactivated only after the verifier proves the target never became a writer and the approver authorizes rollback bound to epoch `E`:

```text
system-plus maintenance activate --config <SOURCE_CONFIG> --actor-id <APPROVED_OPERATOR_UUID> --expected-epoch <E> --target-fingerprint <FROZEN_TARGET_FINGERPRINT_SHA256> --reason <BOUNDED_ROLLBACK_REASON_CODE>
```

This creates epoch `E + 1`; update the source immutable runtime epoch to that value before restoring mutation traffic. Never reuse runtime epoch `E`.

### After target activation

Do not point traffic back at the source or restore its credentials. First freeze the target and inventory all live or ambiguous work. An application-release rollback may keep the target database and epoch only when the prior release supports the current migration version. A database/binding rollback is a separate recovery decision: the old database may be stale after the first target write.

If an independently approved return to the source is unavoidable, prove data compatibility or restore into another isolated database, keep both sides frozen, then activate exactly one selected database at the next epoch (`E + 2` or later). Route rollback, Worker version rollback, D1 rollback, R2 rollback, Queue state, and Durable Object state are independent operations; none implies another.
