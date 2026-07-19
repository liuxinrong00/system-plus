# NewAPI Execution and Reconciliation Implementation Plan

## Implementation

1. Extend Store with additive observation schema plus exact job enqueue/list/lease/complete/recover methods and optimistic operation/member transition helpers.
2. Add strict target-runtime loader that compiles target address policy/profile and reads bounded Admin secret files; support injected compiled targets for tests without weakening file-backed production startup.
3. Add `OperationExecutor` as the single dispatcher from operation type to closed adapter methods. Implement provisioning, rotation successor creation, enable/disable, local retirement, and reconciliation without generic request input.
4. Change apply preparation/credential consumption to persist a deduplicated job and await executor completion; keep credential clearing in `finally`.
5. Add a worker loop for due credential-free/reconciliation jobs and startup expired-lease recovery. Wire lifecycle into `startSystem` and close every secret/client on stop.
6. Add HTTP reconciliation command and real job/observation list projections where now backed by durable sources.

## Focused Verification

- Provisioning success: disabled create, query verification, optional enable, final observation/member/operation/job/audit state.
- Pre-send failure: no external state, `FAILED_SAFE`, no reconciliation mutation.
- Post-send ambiguity: `OUTCOME_UNKNOWN`, one reconciliation job, no duplicate create.
- Restart: expired dispatch lease becomes reconciliation; expired safe credential-free lease resumes once.
- Reconciliation: matching state converges success; absence/conflict follows the designed safe terminal.
- Canary scan: database, WAL/SHM, jobs, observations, audit, API bodies, and captured logs contain no provider/Admin token.

## Rollback Points

- Schema is additive; old code ignores new tables/columns.
- Target loading can remain unconfigured and start in setup-required mode.
- If executor wiring fails before any adapter call, transaction rollback leaves the operation pre-dispatch.
- After any possible adapter call, rollback is forbidden; persist unknown outcome and reconcile.
