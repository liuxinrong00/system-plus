/** @param {readonly string[]} values */
function defineEnum(values) {
  return Object.freeze(Object.fromEntries(values.map((value) => [value, value])));
}

export const USER_ROLE = defineEnum([
  'REQUESTER',
  'APPROVER',
  'OPERATOR',
  'AUDITOR',
  'ADMIN',
]);

export const OPERATION_TYPE = defineEnum([
  'PROVISION_MEMBER',
  'ROTATE_MEMBER',
  'ENABLE_MEMBER',
  'DISABLE_MEMBER',
  'ROLLBACK_ROTATION',
  'RETIRE_MAPPING',
]);

export const MEMBER_LIFECYCLE = defineEnum([
  'DRAFT',
  'PENDING_APPROVAL',
  'PROVISIONING',
  'VERIFYING',
  'ACTIVE',
  'QUARANTINED',
  'DRAINING',
  'DISABLED',
  'RETIRED',
]);

export const MEMBER_EVENT = defineEnum([
  'SUBMIT_FOR_APPROVAL',
  'START_PROVISIONING',
  'START_VERIFICATION',
  'ACTIVATE',
  'QUARANTINE',
  'START_DRAINING',
  'DISABLE',
  'RETIRE',
]);

export const OPERATION_STATE = defineEnum([
  'PLANNED',
  'AWAITING_APPROVAL',
  'APPROVED',
  'AWAITING_SECRET',
  'READY',
  'DISPATCHING',
  'VERIFYING',
  'SUCCEEDED',
  'FAILED_SAFE',
  'OUTCOME_UNKNOWN',
  'RECONCILING',
  'MANUAL_INTERVENTION',
  'REJECTED',
  'EXPIRED',
  'CANCELLED',
  'STALE',
]);

export const OPERATION_EVENT = defineEnum([
  'SUBMIT_PLAN',
  'APPROVE',
  'REJECT',
  'PREPARE_SECRET',
  'PREPARE_READY',
  'DISPATCH_WITH_SECRET',
  'DISPATCH_READY',
  'START_VERIFICATION',
  'VERIFY_SUCCESS',
  'FAIL_SAFE',
  'MARK_OUTCOME_UNKNOWN',
  'START_RECONCILIATION',
  'RECONCILE_SUCCESS',
  'RECONCILE_FAILED_SAFE',
  'REQUIRE_FRESH_SECRET',
  'REQUIRE_MANUAL_INTERVENTION',
  'MARK_STALE',
  'EXPIRE',
  'CANCEL',
]);

export const OPERATION_ACTION = defineEnum([
  'APPROVE',
  'REJECT',
  'APPLY',
  'RECONCILE',
  'CANCEL',
]);

export const JOB_KIND = defineEnum([
  'LIVENESS',
  'CHANNEL_SNAPSHOT',
  'GROUP_SNAPSHOT',
  'LOG_SNAPSHOT',
  'TASK_SNAPSHOT',
  'USAGE_SNAPSHOT',
  'MODEL_SNAPSHOT',
  'DRIFT_DETECTION',
  'MEMBER_HEALTH_PROBE',
  'MEMBER_BALANCE_PROBE',
  'ALERT_EVALUATION',
  'AUDIT_CHECKPOINT',
  'ROTATION_OLD_DISABLE',
  'RECONCILIATION',
]);

export const JOB_STATE = defineEnum([
  'READY',
  'LEASED',
  'RETRY_WAIT',
  'SUCCEEDED',
  'DEAD',
  'CANCELLED',
]);

export const JOB_EVENT = defineEnum([
  'LEASE',
  'SUCCEED',
  'RETRY',
  'RETRY_DUE',
  'FAIL_PERMANENTLY',
  'CANCEL',
]);

export const ALERT_STATUS = defineEnum([
  'OPEN',
  'ACKNOWLEDGED',
  'RECOVERED',
]);

export const ALERT_EVENT = defineEnum([
  'ACKNOWLEDGE',
  'RECOVER',
  'REOPEN',
]);

export const ALERT_SEVERITY = defineEnum([
  'INFO',
  'WARNING',
  'CRITICAL',
]);

export const DRIFT_STATUS = defineEnum([
  'UNKNOWN',
  'IN_SYNC',
  'DRIFT_DETECTED',
  'STALE',
]);

export const DRIFT_EVENT = defineEnum([
  'OBSERVE_IN_SYNC',
  'OBSERVE_DRIFT',
  'MARK_STALE',
  'MARK_UNKNOWN',
]);

export const APPROVAL_DECISION = defineEnum(['APPROVED', 'REJECTED']);

export const PLAN_FAILURE_POLICY = defineEnum([
  'LEAVE_DISABLED',
  'PRESERVE_EXISTING',
  'LOCAL_ATOMIC',
]);

export const PLAN_FRESHNESS = defineEnum([
  'CURRENT',
  'EXPIRED',
  'PLAN_CHANGED',
  'TARGET_CHANGED',
  'CAPABILITY_STALE',
  'PRECONDITION_STALE',
]);

export const IDEMPOTENCY_REUSE = defineEnum(['NEW', 'REPLAY', 'CONFLICT']);

export const WORK_KIND = defineEnum(['READ_ONLY', 'MUTATION']);

export const FAILURE_CLASS = defineEnum([
  'AUTH_FAILURE',
  'RATE_LIMITED',
  'CHANNEL_FAILURE',
  'LOW_BALANCE',
  'NEWAPI_UNAVAILABLE',
  'INVALID_RESPONSE',
  'CONFIGURATION_DRIFT',
  'TIMEOUT',
  'CONNECTION_FAILURE',
  'LOCAL_FAILURE',
]);

export const RETRY_DECISION = defineEnum([
  'RETRY_WAIT',
  'BACKOFF',
  'RETRY_SAME_INTENT',
  'RECONCILE',
  'NO_RETRY',
]);

export const MUTATION_INTENT_STATUS = defineEnum([
  'RESERVED',
  'DISPATCHING',
  'PROVEN_NO_EFFECT',
  'EFFECT_RECORDED',
  'OUTCOME_UNKNOWN',
]);

export const PLAN_SCHEMA_VERSION = 1;
export const APPROVAL_SCHEMA_VERSION = 1;
export const MAX_PLAN_LIFETIME_MS = 24 * 60 * 60 * 1_000;
export const MAX_STABLE_WINDOW_MS = 30 * 24 * 60 * 60 * 1_000;

/**
 * @param {Readonly<Record<string, string>>} enumObject
 * @param {unknown} value
 * @returns {value is string}
 */
export function isEnumValue(enumObject, value) {
  return typeof value === 'string' && Object.hasOwn(enumObject, value) && enumObject[value] === value;
}
