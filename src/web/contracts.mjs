import { isOpaqueUuid, safeApiPath } from './state.mjs';

const MAX_TEXT = 500;
const MAX_LONG_TEXT = 2_000;
const MAX_ITEMS = 500;
const SESSION_DEADLINE_VALUE = /^(0|[1-9]\d{0,15})$/;
export const SESSION_DEADLINE_HEADERS = Object.freeze({
  expiresAt:'X-System-Plus-Session-Expires-At',
  absoluteExpiresAt:'X-System-Plus-Session-Absolute-Expires-At',
});
const ACTION_KINDS = new Set([
  'PLAN',
  'PLAN_PROVISION',
  'PLAN_ROTATION',
  'PLAN_ENABLE',
  'PLAN_DISABLE',
  'PLAN_ROLLBACK',
  'PLAN_RETIRE_MAPPING',
  'APPROVE',
  'REJECT',
  'APPLY',
  'RECONCILE',
  'ACKNOWLEDGE',
  'VERIFY_AUDIT',
  'CREATE_CHECKPOINT',
]);
const PLAN_INTENTS = new Set([
  'PROVISION_MEMBER',
  'ROTATE_MEMBER',
  'ENABLE_MEMBER',
  'DISABLE_MEMBER',
  'ROLLBACK_ROTATION',
  'RETIRE_MAPPING',
]);
const ACTION_METHODS = new Set(['GET', 'POST']);

export class ContractError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = 'ContractError';
    this.code = 'INVALID_RESPONSE';
  }
}

/** @param {unknown} value @returns {value is Record<string, unknown>} */
export function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** @param {unknown} value @param {string} context @returns {Record<string, unknown>} */
function record(value, context) {
  if (!isRecord(value)) throw new ContractError(`${context} must be an object.`);
  return value;
}

/** @param {unknown} value @param {string} context @returns {string} */
function requiredText(value, context) {
  if (typeof value !== 'string' || !value.trim() || value.length > MAX_TEXT) {
    throw new ContractError(`${context} must be a non-empty bounded string.`);
  }
  return value.trim();
}

/** @param {unknown} value @param {string} fallback @param {number} maximum @returns {string} */
function optionalText(value, fallback = 'Unknown', maximum = MAX_TEXT) {
  return typeof value === 'string' && value.trim() && value.length <= maximum ? value.trim() : fallback;
}

/** @param {unknown} value @param {string} context @returns {string} */
function opaqueId(value, context) {
  if (!isOpaqueUuid(value)) throw new ContractError(`${context} must be an opaque UUID string.`);
  return value;
}

/** @param {unknown} value @returns {number | null} */
function epoch(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

/** @param {unknown} value @param {string} context @returns {number} */
function requiredEpoch(value, context) {
  const parsed = epoch(value);
  if (parsed === null) throw new ContractError(`${context} is invalid.`);
  return parsed;
}
/** @param {unknown} value @param {string} context */
function sessionDeadlines(value, context) {
  const source = record(value, context);
  const expiresAt = requiredEpoch(source.expiresAt, `${context}.expiresAt`);
  const absoluteExpiresAt = requiredEpoch(source.absoluteExpiresAt, `${context}.absoluteExpiresAt`);
  if (expiresAt > absoluteExpiresAt) throw new ContractError('Session expiry exceeds its absolute deadline.');
  return Object.freeze({ expiresAt, absoluteExpiresAt });
}

/** @param {unknown} value */
export function encodeSessionDeadlineHeaders(value) {
  const deadlines = sessionDeadlines(value, 'session deadlines');
  return Object.freeze({
    [SESSION_DEADLINE_HEADERS.expiresAt]:String(deadlines.expiresAt),
    [SESSION_DEADLINE_HEADERS.absoluteExpiresAt]:String(deadlines.absoluteExpiresAt),
  });
}

/** @param {{get(name: string): string | null}} headers */
export function decodeSessionDeadlineHeaders(headers) {
  if (headers === null || typeof headers !== 'object' || typeof headers.get !== 'function') {
    throw new ContractError('Session deadline headers are unavailable.');
  }
  let expiresAtValue;
  let absoluteExpiresAtValue;
  try {
    expiresAtValue = headers.get(SESSION_DEADLINE_HEADERS.expiresAt);
    absoluteExpiresAtValue = headers.get(SESSION_DEADLINE_HEADERS.absoluteExpiresAt);
  } catch {
    throw new ContractError('Session deadline headers are unreadable.');
  }
  if (expiresAtValue === null && absoluteExpiresAtValue === null) return null;
  if (typeof expiresAtValue !== 'string' || typeof absoluteExpiresAtValue !== 'string'
      || !SESSION_DEADLINE_VALUE.test(expiresAtValue)
      || !SESSION_DEADLINE_VALUE.test(absoluteExpiresAtValue)) {
    throw new ContractError('Session deadline headers are invalid.');
  }
  return sessionDeadlines({
    expiresAt:Number(expiresAtValue),
    absoluteExpiresAt:Number(absoluteExpiresAtValue),
  }, 'session deadline headers');
}

/**
 * Apply only monotonic deadlines for the current immutable session lifetime.
 * User identity remains the existing in-memory projection and no CSRF field is copied.
 * @param {unknown} current
 * @param {unknown} next
 */
export function mergeRenderableSessionDeadlines(current, next) {
  const session = record(current, 'renderable session');
  const user = record(session.user, 'renderable session.user');
  const existing = sessionDeadlines(session, 'renderable session');
  const candidate = sessionDeadlines(next, 'session deadline update');
  const selected = candidate.absoluteExpiresAt === existing.absoluteExpiresAt
    && candidate.expiresAt >= existing.expiresAt ? candidate : existing;
  return Object.freeze({ user, ...selected });
}

/** @param {unknown} value @returns {number | null} */
function count(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

/** @param {unknown} value @returns {number | null} */
function finiteNumber(value) {
  return Number.isFinite(value) && value >= 0 ? Number(value) : null;
}

/** @param {unknown} value @returns {boolean | null} */
function nullableBoolean(value) {
  return typeof value === 'boolean' ? value : null;
}

/** @param {unknown} value @returns {string} */
function status(value) {
  return typeof value === 'string' && /^[A-Za-z][A-Za-z0-9 _-]{0,63}$/.test(value.trim())
    ? value.trim().toUpperCase().replace(/[ -]+/g, '_')
    : 'UNKNOWN';
}

/** @param {unknown} value @param {number} maximum @returns {string[]} */
function textList(value, maximum = 100) {
  if (!Array.isArray(value)) return [];
  return value.slice(0, maximum).flatMap((entry) => {
    const safe = optionalText(entry, '', MAX_TEXT);
    return safe ? [safe] : [];
  });
}

/**
 * Renderable evidence values are deliberately scalar. Objects and arrays are
 * never stringified, preventing a raw upstream payload from reaching the UI.
 * @param {unknown} value
 * @returns {string}
 */
function safeScalar(value) {
  if (value === null) return 'None';
  if (typeof value === 'boolean') return value ? 'Enabled' : 'Disabled';
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return optionalText(value, 'Unavailable', MAX_TEXT);
}

/** @param {unknown} value @returns {Array<{kind: string, allowed: boolean, reason: string, href: string | null, method: string, intent: string | null}>} */
export function normalizeAllowedActions(value) {
  if (!Array.isArray(value)) return [];
  /** @type {Array<{kind: string, allowed: boolean, reason: string, href: string | null, method: string, intent: string | null}>} */
  const actions = [];
  for (const entry of value.slice(0, 24)) {
    const source = typeof entry === 'string' ? { kind: entry, allowed: true } : isRecord(entry) ? entry : null;
    if (!source) continue;
    const kind = status(source.kind);
    if (!ACTION_KINDS.has(kind) || actions.some((action) => action.kind === kind)) continue;
    const method = typeof source.method === 'string' ? source.method.toUpperCase() : 'POST';
    const href = safeApiPath(source.href);
    const intent = typeof source.intent === 'string' && PLAN_INTENTS.has(source.intent.toUpperCase()) ? source.intent.toUpperCase() : null;
    const endpointValid = href !== null && ACTION_METHODS.has(method);
    const requestedAllowed = source.allowed === true;
    actions.push({
      kind,
      allowed: requestedAllowed && endpointValid,
      reason: requestedAllowed && !endpointValid
        ? 'The server did not provide a valid same-origin action endpoint.'
        : optionalText(source.reason, requestedAllowed ? '' : 'This action is not permitted for the current state and operator.'),
      href,
      method: ACTION_METHODS.has(method) ? method : 'POST',
      intent,
    });
  }
  return actions;
}

/** @param {Record<string, unknown>} source */
function commonResource(source) {
  return {
    id: opaqueId(source.id, 'resource.id'),
    lifecycle: status(source.lifecycle),
    health: status(source.health),
    drift: status(source.drift),
    operation: status(source.operation),
    freshness: status(source.freshness),
    observedAt: epoch(source.observedAt),
    actions: normalizeAllowedActions(source.allowedActions ?? source.actions),
  };
}

/** @param {unknown} value */
function instance(value) {
  const source = record(value, 'instance');
  return {
    ...commonResource(source),
    alias: requiredText(source.alias, 'instance.alias'),
    poolCount: count(source.poolCount),
    channelCount: count(source.channelCount),
    currentOperationId: isOpaqueUuid(source.currentOperationId) ? source.currentOperationId : null,
  };
}

/** @param {unknown} value */
function pool(value) {
  const source = record(value, 'pool');
  return {
    ...commonResource(source),
    name: requiredText(source.name, 'pool.name'),
    owner: optionalText(source.owner),
    instanceId: isOpaqueUuid(source.instanceId) ? source.instanceId : null,
    instanceAlias: optionalText(source.instanceAlias),
    targetGroup: optionalText(source.targetGroup, 'Not configured'),
    policyVersion: optionalText(source.policyVersion),
    memberCount: count(source.memberCount),
    channelCount: count(source.channelCount),
    currentOperationId: isOpaqueUuid(source.currentOperationId) ? source.currentOperationId : null,
  };
}

/** @param {unknown} value */
function member(value) {
  const source = record(value, 'member');
  return {
    ...commonResource(source),
    poolId: isOpaqueUuid(source.poolId) ? source.poolId : null,
    poolName: optionalText(source.poolName),
    instanceId: isOpaqueUuid(source.instanceId) ? source.instanceId : null,
    instanceAlias: optionalText(source.instanceAlias),
    provider: optionalText(source.provider),
    weight: finiteNumber(source.weight),
    allowedModels: textList(source.allowedModels, 100),
    channelId: optionalText(source.channelId, 'Not assigned'),
    desiredEnabled: nullableBoolean(source.desiredEnabled),
    observedEnabled: nullableBoolean(source.observedEnabled),
    currentOperationId: isOpaqueUuid(source.currentOperationId) ? source.currentOperationId : null,
    snapshot: normalizeChannelSnapshot(source.channelSnapshot),
  };
}

/** @param {unknown} value */
function normalizeChannelSnapshot(value) {
  if (!isRecord(value)) return null;
  return {
    channelId: optionalText(value.channelId, 'Not assigned'),
    name: optionalText(value.name),
    models: textList(value.models, 100),
    balance: typeof value.balance === 'number' && Number.isFinite(value.balance) ? String(value.balance) : optionalText(value.balance),
    syncedAt: epoch(value.syncedAt),
    configDigest: optionalText(value.configDigest),
  };
}

/** @param {unknown} value */
function healthCheck(value) {
  const source = record(value, 'health check');
  return {
    id: opaqueId(source.id, 'healthCheck.id'),
    resourceId: isOpaqueUuid(source.resourceId) ? source.resourceId : null,
    resourceType: optionalText(source.resourceType),
    resource: requiredText(source.resource, 'healthCheck.resource'),
    checkClass: status(source.checkClass),
    health: status(source.health ?? source.result),
    lastSuccessAt: epoch(source.lastSuccessAt),
    lastAttemptAt: epoch(source.lastAttemptAt),
    latencyMs: finiteNumber(source.latencyMs),
    consecutiveFailures: count(source.consecutiveFailures),
    alertId: isOpaqueUuid(source.alertId) ? source.alertId : null,
    alertSeverity: status(source.alertSeverity),
    freshness: status(source.freshness),
    observedAt: epoch(source.observedAt),
  };
}

/** @param {unknown} value */
function driftRecord(value) {
  const source = record(value, 'drift evidence');
  const changes = Array.isArray(source.changes) ? source.changes.slice(0, 100).map((change) => {
    const item = record(change, 'drift change');
    return {
      field: requiredText(item.field, 'driftChange.field'),
      desired: safeScalar(item.desired),
      observed: safeScalar(item.observed),
    };
  }) : [];
  return {
    id: opaqueId(source.id, 'drift.id'),
    resourceId: isOpaqueUuid(source.resourceId) ? source.resourceId : null,
    resourceType: optionalText(source.resourceType),
    resource: requiredText(source.resource, 'drift.resource'),
    status: status(source.status),
    summary: optionalText(source.summary, 'No safe summary available.', MAX_LONG_TEXT),
    changes,
    snapshotId: isOpaqueUuid(source.snapshotId) ? source.snapshotId : null,
    alertId: isOpaqueUuid(source.alertId) ? source.alertId : null,
    operationId: isOpaqueUuid(source.operationId) ? source.operationId : null,
    auditEventId: isOpaqueUuid(source.auditEventId) ? source.auditEventId : null,
    observedAt: epoch(source.observedAt),
    freshness: status(source.freshness),
  };
}

/** @param {unknown} value */
function alertRecord(value) {
  const source = record(value, 'alert');
  return {
    id: opaqueId(source.id, 'alert.id'),
    resourceId: isOpaqueUuid(source.resourceId) ? source.resourceId : null,
    resource: optionalText(source.resource),
    severity: status(source.severity),
    status: status(source.status),
    summary: requiredText(source.summary, 'alert.summary'),
    firstSeenAt: epoch(source.firstSeenAt),
    lastSeenAt: epoch(source.lastSeenAt),
    acknowledgedBy: optionalText(source.acknowledgedBy, 'Not acknowledged'),
    acknowledgedAt: epoch(source.acknowledgedAt),
    recoveredAt: epoch(source.recoveredAt),
    actions: normalizeAllowedActions(source.allowedActions ?? source.actions),
  };
}

/** @param {unknown} value */
function operationRecord(value) {
  const source = record(value, 'operation');
  const targetSource = isRecord(source.target) ? source.target : {};
  const diff = Array.isArray(source.diff) ? source.diff.slice(0, 100).map((change) => {
    const item = record(change, 'operation diff');
    return {
      field: requiredText(item.field, 'operationDiff.field'),
      before: safeScalar(item.before),
      after: safeScalar(item.after),
    };
  }) : [];
  const preconditions = Array.isArray(source.preconditions) ? source.preconditions.slice(0, 100).map((condition) => {
    const item = record(condition, 'operation precondition');
    return {
      label: requiredText(item.label, 'precondition.label'),
      value: safeScalar(item.value),
      status: status(item.status),
    };
  }) : [];
  const attempts = Array.isArray(source.attempts) ? source.attempts.slice(0, 100).map((attempt) => {
    const item = record(attempt, 'operation attempt');
    return {
      at: epoch(item.at),
      stage: status(item.stage),
      outcome: status(item.outcome),
      summary: optionalText(item.summary, 'No safe detail available.', MAX_LONG_TEXT),
      correlationId: optionalText(item.correlationId),
    };
  }) : [];
  const auditLinks = Array.isArray(source.auditLinks) ? source.auditLinks.slice(0, 100).flatMap((link) => {
    if (!isRecord(link) || !isOpaqueUuid(link.id)) return [];
    return [{ id: link.id, label: optionalText(link.label, 'Audit event') }];
  }) : [];
  return {
    id: opaqueId(source.id, 'operation.id'),
    type: status(source.type),
    state: status(source.state),
    stage: status(source.stage),
    target: {
      id: isOpaqueUuid(targetSource.id ?? source.targetId) ? String(targetSource.id ?? source.targetId) : null,
      type: optionalText(targetSource.type ?? source.targetType),
      label: requiredText(targetSource.label ?? source.target, 'operation.target'),
    },
    requester: requiredText(source.requester, 'operation.requester'),
    approver: optionalText(source.approver, 'Not approved'),
    planHash: requiredText(source.planHash, 'operation.planHash'),
    capabilityHash: optionalText(source.capabilityHash),
    preconditionDigest: optionalText(source.preconditionDigest),
    createdAt: epoch(source.createdAt),
    expiresAt: epoch(source.expiresAt),
    updatedAt: epoch(source.updatedAt),
    version: count(source.version),
    credentialRequired: source.credentialRequired === true,
    impact: textList(source.impact, 100),
    diff,
    preconditions,
    attempts,
    auditLinks,
    actions: normalizeAllowedActions(source.allowedActions ?? source.actions),
    reconciliationSummary: optionalText(source.reconciliationSummary, 'No reconciliation evidence recorded.', MAX_LONG_TEXT),
    outcomeClass: status(source.outcomeClass),
  };
}

/** @param {unknown} value */
function jobRecord(value) {
  const source = record(value, 'job');
  return {
    id: opaqueId(source.id, 'job.id'),
    kind: status(source.kind),
    target: optionalText(source.target),
    status: status(source.status ?? source.state),
    runAt: epoch(source.runAt),
    leaseUntil: epoch(source.leaseUntil),
    attempts: count(source.attempts),
    maxAttempts: count(source.maxAttempts),
    lastErrorClass: status(source.lastErrorClass),
    freshness: status(source.freshness),
  };
}

/** @param {unknown} value */
function auditEvent(value) {
  const source = record(value, 'audit event');
  return {
    id: opaqueId(source.id ?? source.eventId, 'auditEvent.id'),
    seq: count(source.seq),
    actor: optionalText(source.actor, 'System'),
    action: requiredText(source.action, 'auditEvent.action'),
    outcome: status(source.outcome),
    target: optionalText(source.target),
    operationId: isOpaqueUuid(source.operationId) ? source.operationId : null,
    planHash: optionalText(source.planHash),
    correlationId: optionalText(source.correlationId),
    chainState: status(source.chainState),
    createdAt: epoch(source.createdAt),
  };
}

/** @param {unknown} data @param {string} key @returns {unknown[]} */
function collectionItems(data, key) {
  if (Array.isArray(data)) return data;
  const source = record(data, key);
  const value = Array.isArray(source.items) ? source.items : source[key];
  if (!Array.isArray(value)) throw new ContractError(`${key} response must contain an items array.`);
  if (value.length > MAX_ITEMS) throw new ContractError(`${key} response exceeds the console item limit.`);
  return value;
}

/** @param {unknown} meta @param {unknown} data */
function responseMeta(meta, data) {
  const source = isRecord(meta) ? meta : {};
  const body = isRecord(data) ? data : {};
  return {
    stale: source.stale === true || body.stale === true,
    partial: source.partial === true || body.partial === true,
    generatedAt: epoch(source.generatedAt ?? body.generatedAt),
    warnings: textList(source.warnings ?? body.warnings, 20),
    total: count(source.total ?? body.total),
  };
}

/** @param {unknown} data @param {unknown} meta @param {string} key @param {(value: unknown) => unknown} decoder */
function decodeCollection(data, meta, key, decoder) {
  return {
    items: collectionItems(data, key).map(decoder),
    meta: responseMeta(meta, data),
  };
}

/** @param {unknown} data @param {string} key @param {(value: unknown) => unknown} decoder */
function detail(data, key, decoder) {
  const source = record(data, `${key} response`);
  return decoder(source[key] ?? source);
}

/**
 * Validate the common success envelope before any screen decoder sees it.
 * The data value remains unknown until decodeRouteData applies a route contract.
 * @param {unknown} value
 */
export function parseSuccessEnvelope(value) {
  const source = record(value, 'API response');
  if (source.ok !== true || !Object.prototype.hasOwnProperty.call(source, 'data')) {
    throw new ContractError('API success response has an invalid envelope.');
  }
  if (source.meta !== undefined && !isRecord(source.meta)) {
    throw new ContractError('API response meta must be an object.');
  }
  return { data: source.data, meta: source.meta ?? {} };
}

/** @param {unknown} value @param {number} statusCode */
export function parseProblemDocument(value, statusCode) {
  const source = isRecord(value) ? value : {};
  const fieldErrors = Array.isArray(source.errors) ? source.errors.slice(0, 20).flatMap((entry) => {
    if (!isRecord(entry)) return [];
    const field = optionalText(entry.field, '', 100);
    const message = optionalText(entry.message, '', MAX_TEXT);
    return field && message ? [{ field, message }] : [];
  }) : [];
  return {
    status: Number.isInteger(source.status) ? source.status : statusCode,
    code: optionalText(source.code, 'REQUEST_FAILED', 100),
    title: optionalText(source.title, 'Request failed'),
    message: optionalText(source.message ?? source.detail, 'The request could not be completed safely.', MAX_LONG_TEXT),
    requestId: optionalText(source.requestId, '', 200),
    retryAfterMs: count(source.retryAfterMs),
    fieldErrors,
  };
}

/** @param {unknown} data */
export function decodeSession(data) {
  const source = record(data, 'session response');
  const user = record(source.user, 'session.user');
  const { expiresAt, absoluteExpiresAt } = sessionDeadlines(source, 'session');
  return {
    csrfToken: requiredText(source.csrfToken, 'session.csrfToken'),
    user: {
      id: opaqueId(user.id, 'session.user.id'),
      username: requiredText(user.username, 'session.user.username'),
      displayName: requiredText(user.displayName, 'session.user.displayName'),
      roles: textList(user.roles, 20).map(status),
    },
    expiresAt,
    absoluteExpiresAt,
  };
}

/** @param {unknown} data */
export function decodeReauthTicket(data) {
  const source = record(data, 'reauth response');
  return {
    ticket: requiredText(source.ticket ?? source.reauthTicket, 'reauth.ticket'),
    expiresAt: epoch(source.expiresAt),
  };
}

/** @param {unknown} data */
export function decodeAuditVerification(data) {
  const source = record(data, 'audit verification response');
  return {
    valid: source.valid === true,
    checkedThrough: count(source.checkedThrough),
    eventCount: count(source.eventCount),
    checkpointState: status(source.checkpointState),
    verifiedAt: epoch(source.verifiedAt),
    problems: textList(source.problems, 100),
  };
}

/** @param {unknown} data @param {unknown} meta */
function dashboard(data, meta) {
  const source = record(data, 'dashboard response');
  const queue = record(source.actionQueue ?? {}, 'dashboard.actionQueue');
  const metrics = [
    ['Critical alerts', queue.criticalAlerts, '/alerts?severity=CRITICAL'],
    ['Quarantined members', queue.quarantinedMembers, '/members?lifecycle=QUARANTINED'],
    ['Drift evidence', queue.drift, '/drift'],
    ['Reconciliation required', queue.reconciliationRequired, '/operations?state=OUTCOME_UNKNOWN'],
    ['Needs my approval', queue.needsApproval, '/operations?mine=approval'],
    ['Active operations', queue.activeOperations, '/operations?active=true'],
  ].map(([label, value, href]) => ({ label: String(label), value: count(value), href: String(href) }));
  return {
    metrics,
    operations: collectionItems(source.activeOperations ?? [], 'activeOperations').map(operationRecord),
    alerts: collectionItems(source.alerts ?? [], 'alerts').map(alertRecord),
    audit: collectionItems(source.recentAudit ?? [], 'recentAudit').map(auditEvent),
    meta: responseMeta(meta, data),
  };
}

/**
 * Route-specific boundary validation. Rendering modules consume only these
 * normalized projections and therefore never inspect unknown API payloads.
 * @param {string} routeName
 * @param {unknown} data
 * @param {unknown} meta
 */
export function decodeRouteData(routeName, data, meta = {}) {
  switch (routeName) {
    case 'overview': return dashboard(data, meta);
    case 'instances': return decodeCollection(data, meta, 'instances', instance);
    case 'instance': return { item: detail(data, 'instance', instance), meta: responseMeta(meta, data) };
    case 'pools': return decodeCollection(data, meta, 'pools', pool);
    case 'pool': {
      const source = record(data, 'pool response');
      return {
        item: pool(source.pool ?? source),
        members: Array.isArray(source.members) ? source.members.map(member) : [],
        meta: responseMeta(meta, data),
      };
    }
    case 'members': return decodeCollection(data, meta, 'members', member);
    case 'member': return { item: detail(data, 'member', member), meta: responseMeta(meta, data) };
    case 'health': return decodeCollection(data, meta, 'healthChecks', healthCheck);
    case 'drift': return decodeCollection(data, meta, 'drift', driftRecord);
    case 'drift-detail': return { item: detail(data, 'drift', driftRecord), meta: responseMeta(meta, data) };
    case 'alerts': return decodeCollection(data, meta, 'alerts', alertRecord);
    case 'alert': return { item: detail(data, 'alert', alertRecord), meta: responseMeta(meta, data) };
    case 'operations': return decodeCollection(data, meta, 'operations', operationRecord);
    case 'operation':
    case 'operation-approval':
    case 'operation-apply':
    case 'operation-reconciliation': return { item: detail(data, 'operation', operationRecord), meta: responseMeta(meta, data) };
    case 'jobs': return decodeCollection(data, meta, 'jobs', jobRecord);
    case 'audit': return decodeCollection(data, meta, 'audit', auditEvent);
    default: throw new ContractError(`No response contract exists for route ${routeName}.`);
  }
}
