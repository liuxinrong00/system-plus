# D1 export, immutable R2 archive, and isolated restore

## Recovery contract

The normal production recovery path is:

```text
freeze source -> export D1 SQL -> conditionally create immutable R2 archive
-> publish signed export manifest last -> create new D1 -> import once
-> isolated read-only verification -> independent epoch activation
-> independent binding and route promotion
```

Never import over the live D1 database as the normal restore path. Never give the validation deployment a NewAPI secret, mutation Queue path, Cron mutation trigger, or public write route. Never retry a partially observed import or archive write blindly. Preserve the previous database, Worker version, and evidence until the recovery is closed.

Cloudflare D1, R2, account IAM, encryption/key management, deployment bindings, Queues, Cron, and routes are hosted controls. This repository does not enable or prove them. Missing hosted evidence is a failed prerequisite, not a locally green result.

## Secret-safe operator rules

Use placeholders below only on an approved workstation. Authentication must come from the platform login or an approved secret injector, never a command-line token. Do not use verbose HTTP logging.

The durable manifest and evidence bundle must not contain credentials, authorization headers, account identifiers, raw database identifiers, provider fields, bucket/database secrets, object download URLs, D1 export signed URLs, raw upstream bodies, usernames, client addresses, or local secret paths. The D1 `signed_url` is transient and is valid for one hour; keep it in memory only and redact it from all logs and errors.

Use `hashBackupDatabaseIdentity(<canonical-database-uuid>)` from `src/shared/backup-manifest.mjs` and persist only its 64-hex result. Commands may require raw account, database, and bucket identifiers locally; sanitize their output before retaining evidence.

## Repository proof versus Cloudflare account evidence

### Repository-testable proof

The repository can prove:

- the exact version-1 backup/export manifest schema and canonical JSON representation;
- rejection of unknown fields, malformed identity/hash/count/time values, and unsafe cross-field combinations;
- separate `backup-manifest` and `d1-export-manifest` signing domains;
- signature, wrong-purpose, wrong-key, and tamper rejection;
- migration-ledger, audit-tip/checkpoint, count, byte/hash, actor/time, retention-class, and writer-epoch contracts;
- stale-epoch rejection and `restore-verify` mutation denial when those owners are wired; and
- local SQLite backup/restore integrity behavior.

### Required hosted evidence

An account owner must obtain and retain sanitized evidence of:

- source and new D1 database existence and production-backend status;
- the D1 export polling result and source bookmark, excluding the signed URL;
- R2 object creation, subsequent read/head, byte count, independently computed SHA-256, and create-only precondition;
- Bucket Lock and lifecycle rules covering the archive prefix;
- least-privilege IAM for exporter, archiver, verifier, lock/lifecycle administrator, importer, and deployment promoter;
- approved KMS/HSM or equivalent signing/encryption key custody, key fingerprint/version, access policy, and rotation evidence, never the key material;
- target Worker version, binding map, absence of secrets/Queue/Cron during validation, and route isolation;
- independent activation/binding/route approvals; and
- quarterly hosted restore-drill results.

A local emulator, Miniflare object, test binding, screenshot without account provenance, or repository test cannot substitute for this evidence.

## Current official limits and behavior

Validate the limits again at drill time; Cloudflare can change them. The following official values were checked on 2026-07-27:

### D1

- A D1 database is limited to 10 GB on Workers Paid and 500 MB on Free.
- `wrangler d1 execute --file` imports are documented as limited to 5 GiB; split larger SQL exports before import.
- Each SQL statement is limited to 100,000 bytes (100 KB), even when statements are submitted in a batch.
- D1 export is asynchronous, makes the database unavailable to queries while it runs, and must be continually polled with its returned `at_bookmark` or it automatically cancels.
- Export does not support virtual tables, including FTS5 virtual tables. JavaScript number handling has a 52-bit precision caveat for large integer values; verify affected columns explicitly.
- Time Travel retains 30 days on Workers Paid and 7 days on Free and is limited to 10 restore operations per 10 minutes per database.

### R2

- The maximum object/multipart upload is 5 TiB minus 5 GiB (4.995 TiB).
- A single-part upload is limited to 5 GiB minus 5 MiB (4.995 GiB); multipart supports at most 10,000 parts.
- Object keys are limited to 1,024 bytes and metadata to 8,192 bytes.
- Writes to the same key are limited to one per second; higher rates receive HTTP 429. Unconditional concurrent writes are last-completer-wins, so they are not an immutability control.
- Bucket-management operations are limited to 50 per second per bucket. The R2 REST management API is limited to 1,200 requests per five minutes per account.
- Bucket Lock and lifecycle configurations each support at most 1,000 rules.
- Lifecycle deletion normally occurs within 24 hours of `x-amz-expiration`; applying rules to existing objects may take longer than 24 hours. Buckets have a default rule to abort incomplete multipart uploads after seven days.
- R2 binding/S3 object operations are strongly consistent. IAM policy propagation is eventually consistent and may take up to one minute, so observe the effective permission before relying on it.

Official references:

- [D1 export REST API](https://developers.cloudflare.com/api/resources/d1/subresources/database/methods/export/)
- [D1 import/export behavior](https://developers.cloudflare.com/d1/best-practices/import-export-data/)
- [D1 limits](https://developers.cloudflare.com/d1/platform/limits/)
- [D1 Time Travel](https://developers.cloudflare.com/d1/reference/time-travel/)
- [R2 limits](https://developers.cloudflare.com/r2/platform/limits/)
- [R2 conditional operations](https://developers.cloudflare.com/r2/api/workers/workers-api-reference/#conditional-operations)
- [R2 consistency](https://developers.cloudflare.com/r2/reference/consistency/)
- [R2 Bucket Lock](https://developers.cloudflare.com/r2/buckets/bucket-locks/)
- [R2 lifecycle rules](https://developers.cloudflare.com/r2/buckets/object-lifecycles/)

## Phase 0: prerequisites and stop conditions

- [ ] An approved retention class is selected: `operational`, `quarterly`, or `legal-hold`. This label selects an account policy; it does not prove the policy exists.
- [ ] The private R2 archive prefix is already covered by approved Bucket Lock and lifecycle rules.
- [ ] Lock retention is at least as long as the selected class. The strictest/longest overlapping lock wins, applies to existing and new objects, prevents overwrite/delete, and takes precedence over lifecycle deletion.
- [ ] Export/import size and statement limits were checked. Virtual tables and large-integer precision risks were assessed.
- [ ] A distinct new D1 database can be created. The live database will not be the import target.
- [ ] Exporter cannot alter R2 policy; archiver cannot delete/overwrite; verifier is read-only; importer can mutate only the new D1; deployment promoter cannot administer retention policy.
- [ ] KMS/HSM or equivalent key custody and encryption policy evidence is current. Do not claim customer-managed keys are configured unless the account evidence proves the exact mechanism.
- [ ] A restore-validation Worker version exists with `executionMode: restore-verify`, no NewAPI credential, no mutation Queue producer/consumer, no Cron mutation trigger, no mutation timer, and no public production route.
- [ ] Source and target release/migration compatibility is approved.
- [ ] Independent approver, verifier, rollback owner, and abort conditions are named.

Stop on any audit-chain failure, migration checksum mismatch, ambiguous live mutation, export error, conditional-create conflict with different bytes, manifest verification failure, partial/ambiguous import, count/invariant mismatch, missing hosted evidence, or unexpected target mutation capability.

## Phase 1: freeze and capture one source snapshot

Follow `exclusive-writer-cutover.md` to move the source through `ACTIVE -> FREEZING -> FROZEN` at writer epoch `E`. Freeze must not complete with a live mutation lease or active dispatch/verification/reconciliation.

Capture these values after `FROZEN`, from one consistent evidence point:

- [ ] full release SHA;
- [ ] database identity hash and D1 export/time-travel bookmark;
- [ ] writer epoch `E` and persisted `FROZEN` mode;
- [ ] ordered migration version/checksum ledger;
- [ ] audit tip sequence/hash;
- [ ] latest signed checkpoint sequence/hash and independent signature verification;
- [ ] business counts for users, instances, pools, members, operations, and alerts;
- [ ] pending operation counts for every nonterminal/uncertain state, especially `DISPATCHING`, `VERIFYING`, `OUTCOME_UNKNOWN`, `RECONCILING`, and `MANUAL_INTERVENTION`;
- [ ] pending job counts for `READY`, `LEASED`, and `RETRY_WAIT`; and
- [ ] sanitized identifiers for each unresolved item in the access-controlled change record.

Do not export if quiescence is not proven. `OUTCOME_UNKNOWN` may be present only when explicitly inventoried for observation-only convergence; it must never be replayed during recovery.

## Phase 2: run and poll one D1 export

1. Verify the source uses the production backend:

   ```text
   npx wrangler d1 info <SOURCE_DB_ALIAS>
   ```

   Retain only a sanitized result proving `version: production` and the approved database identity hash.

2. Through an authenticated API client that redacts headers and response URLs, issue exactly one request:

   ```text
   POST /accounts/<ACCOUNT>/d1/database/<SOURCE_DATABASE>/export
   {"output_format":"polling"}
   ```

   Request a full schema-and-data export; do not use table filters, `no_data`, or `no_schema` for disaster recovery.

3. Capture `result.at_bookmark` in memory and continually poll the same endpoint with:

   ```text
   {"output_format":"polling","current_bookmark":"<AT_BOOKMARK>"}
   ```

   Poll until `status` is `complete` or `error`. The bookmark must not change during the job. If a response is lost, continue polling with the known bookmark; do not start a second export. If the initial request outcome is ambiguous and no bookmark was obtained, stop and establish the platform job state rather than blindly issuing another export.

4. On `complete`, consume `result.signed_url` without logging it. It expires after one hour. Stream the SQL body to an owner-only file on encrypted ephemeral storage while computing SHA-256 and bytes; do not buffer the export in memory. Confirm the resulting digest is 64 lowercase hex and bytes are positive and within the approved R2/import plan.

5. Re-read source maintenance status and inventory. The source must still be `FROZEN` at `E`; migration, audit, business, and pending evidence must match the captured snapshot except for explicitly expected audit-only export events.

## Phase 3: create the R2 archive once and publish the manifest last

Derive a unique content-addressed key using only safe values, for example:

```text
system-plus/d1-export/v1/<DATABASE_IDENTITY_HASH>/<ARTIFACT_SHA256>.sql
```

The key contains no raw account/database/bucket identifier. Ensure it is within the 1,024-byte R2 limit.

Use an R2 Worker binding or S3 request with `If-None-Match: *`. For a binding, the correctness boundary is equivalent to:

```js
const created = await archive.put(archiveKey, sqlStream, {
  onlyIf: new Headers({ 'If-None-Match': '*' }),
  sha256: artifactSha256,
  customMetadata: { sha256: artifactSha256, manifestVersion: '1' },
});
if (created === null) throw new Error('create-only precondition failed');
```

This is one create attempt. Friendly `head()` checks do not replace the atomic condition. If the result is ambiguous, do not `put` again: observe with direct R2 `head`/`get`, stream the stored object through an independent SHA-256 calculation, and compare bytes. R2 is strongly consistent for direct object operations. An absent or unverifiable object requires a newly approved archive attempt under a new evidence record, not blind replay.

Do not treat R2 ETag as the content SHA-256, especially for multipart uploads. Require all of:

- [ ] `head` size equals the manifest byte count;
- [ ] a fresh `get` produces the same independently computed SHA-256 and bytes;
- [ ] stored custom SHA-256 metadata matches, without relying on it as the only proof;
- [ ] create-only precondition was applied;
- [ ] object key is unique/content-addressed; and
- [ ] source D1 bookmark and identity hash are bound into the manifest.

Build the version-1 export document only with `createExportManifest`, sign it with `signExportManifest`, and verify it with `verifyExportManifest`. The exact document includes purpose, database engine/identity hash/bookmark, complete migration ledger, full release SHA, writer epoch, audit tip/checkpoint, artifact format/SHA-256/bytes, business and pending-state counts, retention class, canonical actor UUID, and canonical UTC capture time. Unknown credential, provider, account, bucket, object-URL, or signed-URL fields are rejected.

Serialize the `{document,signature}` envelope canonically and conditionally create it at a new adjacent manifest key only after the SQL object passes read-back verification. Verify the stored envelope and signature again. If manifest publication is ambiguous, converge through `head`/`get` and signature verification; never overwrite it.

Remove the encrypted local staging file only after both objects verify. If cleanup cannot be proven, treat the workstation as containing sensitive recovery data and follow the incident handling policy.

## Phase 4: prove hosted retention, IAM, and key custody

Run locally and retain sanitized outputs:

```text
npx wrangler r2 bucket lock list <ARCHIVE_BUCKET>
npx wrangler r2 bucket lifecycle list <ARCHIVE_BUCKET>
```

Account evidence checklist:

- [ ] Bucket Lock rule covers both SQL and manifest keys and meets the selected retention class.
- [ ] Lifecycle rule retains the objects as approved and does not create a gap after lock expiry.
- [ ] Lock/lifecycle configurations and rule counts are within the 1,000-rule limits.
- [ ] Archive bucket/prefix is private; no public or cached download path is used for verification.
- [ ] Effective exporter/archiver/verifier/admin IAM was tested after propagation; policies show least privilege and separation of duties.
- [ ] Encryption and approved KMS/HSM/signing-key custody are proven by account/key-management records with fingerprint/version and policy hash, not secret values.
- [ ] Cloudflare audit records identify the configuration and object operations without exporting raw account identifiers into the portable evidence bundle.

These commands and records prove account state only when run against the authenticated production account. Do not mark the controls enabled in repository documentation.

## Phase 5: create a new D1 and import once

1. Create a distinct target and confirm the production backend:

   ```text
   npx wrangler d1 create <NEW_DB_ALIAS>
   npx wrangler d1 info <NEW_DB_ALIAS>
   ```

2. Retrieve the private manifest and SQL through authenticated direct R2 access. Verify the export-purpose signature with the approved public key before import, then independently verify archive bytes/SHA-256. Wrong purpose, wrong key, malformed fields, or mismatched bytes aborts recovery.

3. D1 accepts SQL, not a raw `.sqlite3` database. Split files above the documented 5 GiB import limit and split any statement above 100,000 bytes without changing statement order or semantics. Recompute and retain hashes for the exact import parts as controlled transient evidence; the signed source artifact hash remains the archive provenance.

4. Import into the empty new D1 only:

   ```text
   npx wrangler d1 execute <NEW_DB_ALIAS> --remote --file=<VERIFIED_EXPORT_SQL>
   ```

   Do not rerun after a timeout or partial result. Observe schema, ledger, and counts. If complete import cannot be proved, leave the live source unchanged, quarantine/delete the isolated target according to policy, create another new empty D1, and start a newly approved import attempt.

## Phase 6: isolated read-only validation

Deploy the approved validation Worker version to an access-controlled preview/version override with only the new D1 binding. It must have:

- `executionMode: restore-verify`;
- no NewAPI/Admin credential or mutation adapter capability;
- no Queue producer or consumer for mutation work;
- no Cron trigger or mutation timer;
- no public production route;
- no schema migration on startup; and
- no binding to the live source database.

Validation may perform only reads and cryptographic/file checks. Do not enqueue, reconcile by mutation, apply migrations, create a plan, approve/apply an operation, or probe NewAPI with a write.

Evidence checklist:

- [ ] Migration rows are exactly version ordered, contiguous, checksum-equal to the signed manifest, and current version is supported by the target release.
- [ ] Foreign-key/domain invariants pass without repair writes.
- [ ] Business counts for users, instances, pools, members, operations, and alerts equal the manifest.
- [ ] Every pending operation state count and pending job state count equals the manifest.
- [ ] Unresolved operation identifiers and safe state projections match the controlled source inventory.
- [ ] Audit chain recomputes from `GENESIS` to the exact manifest tip sequence/hash.
- [ ] Latest checkpoint sequence/hash is present and its purpose-separated signature verifies with the approved public key.
- [ ] R2 SQL bytes/SHA-256 and export manifest signature re-verify from a fresh read.
- [ ] Read-only application health reports the approved release SHA, migration version/range, database identity hash, `restore-verify`, and expected epoch.
- [ ] Adapter invocation count remains zero; platform logs show no NewAPI request, Queue send/consume, Cron run, timer mutation, or unexpected egress.
- [ ] Source remains frozen at epoch `E`; target is not active or publicly routed.

The imported D1 physical bytes and its new bookmark are not expected to equal the SQL artifact or source bookmark. Logical schema/ledger, counts, invariants, and audit evidence are the restore proof; the source bookmark remains provenance.

## Phase 7: independent binding cutover and epoch activation

The approver must bind authorization to the source export manifest hash/signature, source epoch `E`, target database identity hash, target release SHA, validation evidence, and intended `E + 1` epoch.

1. Keep source frozen and credential/egress fenced.
2. Stage the production Worker version with the new D1 binding independently from route promotion. Persisted mode remains frozen, so premature runtime mutation must fail.
3. Activate once with the operational control owner:

   ```text
   system-plus maintenance activate --config <TARGET_CONFIG> --actor-id <APPROVED_OPERATOR_UUID> --expected-epoch <E> --target-fingerprint <FROZEN_TARGET_FINGERPRINT_SHA256> --reason <BOUNDED_REASON_CODE>
   ```

4. If activation response is ambiguous, observe status; do not repeat it. Require target `ACTIVE` at `E + 1` and source frozen/stale at `E`.
5. Promote the target version/route only after activation evidence. Start with reads, then one independently approved low-risk operation proving durable intent, one adapter attempt, read-after-write verification, and audit completion.
6. Preserve the source database, old Worker version, signed manifest, and R2 object for the approved rollback window. Preservation does not permit source reactivation.

A binding rollback is independent from route/version rollback. After any target write, the old source database is stale and must not be made active merely by restoring an old Worker binding.

## Rollback and failed verification

Before target activation, leave the source frozen while correcting or discarding the isolated target. If the recovery is abandoned, independently approve source reactivation at the next epoch and prove the target never became a writer.

After target activation, freeze and inventory the target first. Prefer a compatible application rollback against the active target database. Returning to another database requires a new isolated recovery and the next writer epoch; never activate two databases at once. Queue, Cron, Durable Object, D1, R2, binding, route, and Worker-version rollback are separate actions.

## Time Travel: destructive emergency recovery only

D1 Time Travel is always available for databases on the production backend, but it is not the normal isolated-restore flow. Wrangler 3.4.0 or later is required. It currently cannot clone or fork a database.

A Time Travel restore overwrites the selected D1 database in place, cancels in-flight queries/transactions, and returns the previous bookmark for a possible undo. Use it only for an explicitly approved emergency when a new-D1 import cannot meet the incident objective:

1. freeze/quiesce and fence the only writer;
2. capture current bookmark, audit/migration/count/pending evidence, and an export if possible;
3. independently approve the exact timestamp/bookmark;
4. perform one destructive restore within the 30-day Paid or 7-day Free window and 10-per-10-minute limit;
5. retain the returned previous bookmark without exposing account identifiers;
6. run the full read-only verification checklist before reactivation; and
7. activate exactly one writer at a new epoch.

A Worker version rollback does not roll back D1, R2, Queue, Cron, or Durable Object state. Never describe Time Travel as a non-destructive backup, clone, or ordinary deployment rollback.

## Quarterly hosted drill record

- [ ] Date, incident/drill identifier, executor, independent approver, and verifier (using approved actor UUIDs/hashes only).
- [ ] Source/target release SHAs, database identity hashes, writer epochs, and binding/route evidence.
- [ ] Export bookmark, artifact/manifest keys or approved key hashes, SHA-256, bytes, and signature verification.
- [ ] Bucket Lock, lifecycle, IAM, encryption/KMS, and Cloudflare audit evidence.
- [ ] Quiescence, migration ledger, audit tip/checkpoint, business counts, pending counts, invariants, and zero-mutation validation.
- [ ] Timings for freeze, export polling, archive verification, import, validation, approval, and promotion, without signed URLs or credentials.
- [ ] Rollback observation and one-writer proof.
- [ ] Any missing hosted control is recorded as a failed drill item; it is never replaced with a local mock or repository claim.
