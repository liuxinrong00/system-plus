# Implement NewAPI execution and reconciliation

## Goal

Turn approved System Plus operations into durable, observable NewAPI effects with safe failure classification and restartable reconciliation.

## Requirements

- Runtime startup must compile configured target address policy and capability profile, load bounded Admin credentials, create one NewAPI client/adapter per instance, and start durable execution/reconciliation processing.
- Applying an approved operation must persist a deduplicated job before dispatch. A leased executor must persist intent before network I/O and update operation/member/observation/audit state through optimistic transactions.
- Successful create/update/state changes must use adapter read-after-write verification and end in `SUCCEEDED` with a persisted safe observation.
- A failure known to occur before request transmission must end in `FAILED_SAFE`; a mutation that may have been transmitted must end in `OUTCOME_UNKNOWN` and enqueue reconciliation without blindly retrying.
- Reconciliation must observe by deterministic identity/channel ID and converge to `SUCCEEDED`, `FAILED_SAFE`/`AWAITING_SECRET`, or `MANUAL_INTERVENTION` with safe evidence.
- Startup must recover expired/incomplete leases, dedupe jobs, and avoid duplicate side effects through lease generation and operation-version checks.
- Provider credentials must be bounded, used only during immediate execution, best-effort zeroed in `finally`, and absent from every durable or output surface.

## Acceptance Criteria

- [ ] Approved and reauthenticated provisioning calls mock NewAPI and persists the external channel/observation.
- [ ] Success, pre-send failure, and post-send ambiguity map to `SUCCEEDED`, `FAILED_SAFE`, and `OUTCOME_UNKNOWN` respectively.
- [ ] Restart resumes unfinished safe/reconciliation jobs without duplicate mutation.
- [ ] Reconciliation converges an ambiguous operation from observed external state.
- [ ] Tests prove dedupe, lease fencing, optimistic conflict, and credential non-persistence.
- [ ] PR closes GitHub issue #5.

## Out of Scope

- Generic NewAPI requests, destructive operations, real deployment activation, multi-node execution, or unconfirmed capability fields.
