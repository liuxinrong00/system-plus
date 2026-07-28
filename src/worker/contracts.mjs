const freeze = (value) => Object.freeze(value);

export const JOB_KINDS = freeze({
  LIVENESS: "LIVENESS",
  CHANNEL_SNAPSHOT: "CHANNEL_SNAPSHOT",
  GROUP_SNAPSHOT: "GROUP_SNAPSHOT",
  LOG_SNAPSHOT: "LOG_SNAPSHOT",
  TASK_SNAPSHOT: "TASK_SNAPSHOT",
  USAGE_SNAPSHOT: "USAGE_SNAPSHOT",
  MODEL_SNAPSHOT: "MODEL_SNAPSHOT",
  DRIFT_DETECTION: "DRIFT_DETECTION",
  MEMBER_HEALTH_PROBE: "MEMBER_HEALTH_PROBE",
  MEMBER_BALANCE_PROBE: "MEMBER_BALANCE_PROBE",
  ALERT_EVALUATION: "ALERT_EVALUATION",
  AUDIT_CHECKPOINT: "AUDIT_CHECKPOINT",
  ROTATION_OLD_DISABLE: "ROTATION_OLD_DISABLE",
  ROTATION_DISABLE_RECONCILIATION: "ROTATION_DISABLE_RECONCILIATION",
  OPERATION_EXECUTION: "OPERATION_EXECUTION",
  RECONCILIATION: "RECONCILIATION",
});

export const FAILURE_CLASSES = freeze({
  AUTHENTICATION: "AUTHENTICATION",
  AUTHORIZATION: "AUTHORIZATION",
  RATE_LIMITED: "RATE_LIMITED",
  UPSTREAM_UNAVAILABLE: "UPSTREAM_UNAVAILABLE",
  INCOMPATIBLE_RESPONSE: "INCOMPATIBLE_RESPONSE",
  CHANNEL_FAILURE: "CHANNEL_FAILURE",
  LOW_BALANCE: "LOW_BALANCE",
  DRIFT: "DRIFT",
  OUTCOME_UNKNOWN: "OUTCOME_UNKNOWN",
  CAPABILITY_DISABLED: "CAPABILITY_DISABLED",
  INTERNAL: "INTERNAL",
  NO_EXTERNAL_EFFECT: "NO_EXTERNAL_EFFECT",
  STALE_WRITER_EPOCH: "STALE_WRITER_EPOCH",
});

export const JOB_OUTCOMES = freeze({
  SUCCEEDED: "SUCCEEDED",
  RETRY: "RETRY",
  DEAD: "DEAD",
  RECONCILE: "RECONCILE",
});

export const PROBE_CAPABILITIES = freeze({
  SINGLE_CHANNEL_TEST: "SINGLE_CHANNEL_TEST",
  SINGLE_CHANNEL_BALANCE: "SINGLE_CHANNEL_BALANCE",
});

export const EXECUTION_FAULT_POINTS = freeze({
  BEFORE_DURABLE_DISPATCH: "BEFORE_DURABLE_DISPATCH",
  AFTER_DURABLE_DISPATCH: "AFTER_DURABLE_DISPATCH",
  AFTER_UPSTREAM_COMMIT: "AFTER_UPSTREAM_COMMIT",
  AFTER_LOCAL_COMMIT: "AFTER_LOCAL_COMMIT",
});

export const MUTATION_JOB_KINDS = freeze(new Set([
  JOB_KINDS.OPERATION_EXECUTION,
  JOB_KINDS.ROTATION_OLD_DISABLE,
]));

export const QUIESCENCE_JOB_KINDS = freeze(new Set([
  ...MUTATION_JOB_KINDS,
  JOB_KINDS.RECONCILIATION,
  JOB_KINDS.ROTATION_DISABLE_RECONCILIATION,
]));

export const READ_ONLY_JOB_KINDS = freeze(new Set(
  Object.values(JOB_KINDS).filter((kind) => !MUTATION_JOB_KINDS.has(kind)),
));

const JOB_KIND_SET = new Set(Object.values(JOB_KINDS));
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const INTENT_KEYS = new Set([
  "kind",
  "instanceId",
  "memberId",
  "operationId",
  "runAt",
  "dedupeKey",
  "maxAttempts",
  "writerEpoch",
]);

const MEMBER_SCOPED = new Set([
  JOB_KINDS.MEMBER_HEALTH_PROBE,
  JOB_KINDS.MEMBER_BALANCE_PROBE,
  JOB_KINDS.ROTATION_OLD_DISABLE,
  JOB_KINDS.ROTATION_DISABLE_RECONCILIATION,
  JOB_KINDS.OPERATION_EXECUTION,
]);

const OPERATION_SCOPED = new Set([
  JOB_KINDS.ROTATION_OLD_DISABLE,
  JOB_KINDS.ROTATION_DISABLE_RECONCILIATION,
  JOB_KINDS.OPERATION_EXECUTION,
  JOB_KINDS.RECONCILIATION,
]);

function assertIdentifier(value, name) {
  if (typeof value !== "string" || !IDENTIFIER.test(value)) {
    throw new TypeError(`${name} must be a bounded opaque identifier`);
  }
}

/**
 * Constructs the entire durable job payload. The exact-key contract prevents
 * credentials, URLs, upstream bodies, or arbitrary metadata from entering the
 * queue.
 */
export function createJobIntent(input) {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw new TypeError("job intent must be an object");
  }
  for (const key of Object.keys(input)) {
    if (!INTENT_KEYS.has(key)) {
      throw new TypeError(`job intent contains unsupported field: ${key}`);
    }
  }
  if (!JOB_KIND_SET.has(input.kind)) {
    throw new TypeError("job kind is not supported");
  }
  if (!Number.isSafeInteger(input.runAt) || input.runAt < 0) {
    throw new TypeError("runAt must be a non-negative epoch millisecond");
  }
  assertIdentifier(input.dedupeKey, "dedupeKey");
  const maxAttempts = input.maxAttempts ?? 5;
  if (!Number.isSafeInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100) {
    throw new TypeError("maxAttempts must be between 1 and 100");
  }
  const fenced=QUIESCENCE_JOB_KINDS.has(input.kind);
  if(fenced&&(!Number.isSafeInteger(input.writerEpoch)||input.writerEpoch<1)) {
    throw new TypeError("fenced job intent requires a positive writerEpoch");
  }
  if(!fenced&&input.writerEpoch!==undefined) {
    throw new TypeError("unfenced job intent cannot contain writerEpoch");
  }
  if (input.instanceId !== undefined) assertIdentifier(input.instanceId, "instanceId");
  if (input.memberId !== undefined) assertIdentifier(input.memberId, "memberId");
  if (input.operationId !== undefined) assertIdentifier(input.operationId, "operationId");
  if (input.kind !== JOB_KINDS.AUDIT_CHECKPOINT && input.instanceId === undefined) {
    throw new TypeError(`${input.kind} requires instanceId`);
  }
  if (MEMBER_SCOPED.has(input.kind) && input.memberId === undefined) {
    throw new TypeError(`${input.kind} requires memberId`);
  }
  if (OPERATION_SCOPED.has(input.kind) && input.operationId === undefined) {
    throw new TypeError(`${input.kind} requires operationId`);
  }
  return freeze({
    kind: input.kind,
    ...(input.instanceId === undefined ? {} : { instanceId: input.instanceId }),
    ...(input.memberId === undefined ? {} : { memberId: input.memberId }),
    ...(input.operationId === undefined ? {} : { operationId: input.operationId }),
    runAt: input.runAt,
    dedupeKey: input.dedupeKey,
    maxAttempts,
    ...(fenced ? { writerEpoch: input.writerEpoch } : {}),
  });
}

export function isMutationJob(kind) {
  return MUTATION_JOB_KINDS.has(kind);
}

export function succeeded(resultClass = "OK") {
  return freeze({ type: JOB_OUTCOMES.SUCCEEDED, resultClass });
}

export function retry(resultClass, delayMs) {
  if (!Number.isSafeInteger(delayMs) || delayMs < 0) {
    throw new TypeError("retry delay must be a non-negative integer");
  }
  return freeze({ type: JOB_OUTCOMES.RETRY, resultClass, delayMs });
}

export function dead(resultClass) {
  return freeze({ type: JOB_OUTCOMES.DEAD, resultClass });
}

export function reconcile(operationId, reason = FAILURE_CLASSES.OUTCOME_UNKNOWN) {
  assertIdentifier(operationId, "operationId");
  return freeze({ type: JOB_OUTCOMES.RECONCILE, resultClass: reason, operationId });
}
