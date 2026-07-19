const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const CONTROL_CHARACTER_PATTERN = /[\u0000-\u001f\u007f]/;

/** @typedef {'login'|'overview'|'instances'|'instance'|'pools'|'pool'|'members'|'member'|'health'|'drift'|'drift-detail'|'alerts'|'alert'|'operations'|'operation'|'operation-approval'|'operation-apply'|'operation-reconciliation'|'jobs'|'audit'|'audit-verify'|'not-found'} RouteName */
/** @typedef {{name: RouteName, params: Record<string, string>, pathname: string}} RouteMatch */

const ROUTE_DEFINITIONS = Object.freeze([
  Object.freeze({ name: 'login', pattern: /^\/login\/?$/ }),
  Object.freeze({ name: 'overview', pattern: /^\/(?:overview)?\/?$/ }),
  Object.freeze({ name: 'instances', pattern: /^\/instances\/?$/ }),
  Object.freeze({ name: 'instance', pattern: /^\/instances\/([^/]+)\/?$/, params: ['id'] }),
  Object.freeze({ name: 'pools', pattern: /^\/pools\/?$/ }),
  Object.freeze({ name: 'pool', pattern: /^\/pools\/([^/]+)\/?$/, params: ['id'] }),
  Object.freeze({ name: 'members', pattern: /^\/members\/?$/ }),
  Object.freeze({ name: 'member', pattern: /^\/members\/([^/]+)\/?$/, params: ['id'] }),
  Object.freeze({ name: 'health', pattern: /^\/health\/?$/ }),
  Object.freeze({ name: 'drift', pattern: /^\/drift\/?$/ }),
  Object.freeze({ name: 'drift-detail', pattern: /^\/drift\/([^/]+)\/?$/, params: ['id'] }),
  Object.freeze({ name: 'alerts', pattern: /^\/alerts\/?$/ }),
  Object.freeze({ name: 'alert', pattern: /^\/alerts\/([^/]+)\/?$/, params: ['id'] }),
  Object.freeze({ name: 'operations', pattern: /^\/operations\/?$/ }),
  Object.freeze({ name: 'operation-approval', pattern: /^\/operations\/([^/]+)\/approval\/?$/, params: ['id'] }),
  Object.freeze({ name: 'operation-apply', pattern: /^\/operations\/([^/]+)\/apply\/?$/, params: ['id'] }),
  Object.freeze({ name: 'operation-reconciliation', pattern: /^\/operations\/([^/]+)\/reconciliation\/?$/, params: ['id'] }),
  Object.freeze({ name: 'operation', pattern: /^\/operations\/([^/]+)\/?$/, params: ['id'] }),
  Object.freeze({ name: 'jobs', pattern: /^\/jobs\/?$/ }),
  Object.freeze({ name: 'audit-verify', pattern: /^\/audit\/verify\/?$/ }),
  Object.freeze({ name: 'audit', pattern: /^\/audit\/?$/ }),
]);

export const ROUTES = Object.freeze(ROUTE_DEFINITIONS.map(({ name }) => name));

/**
 * Match a browser pathname without decoding an opaque identifier into routing syntax.
 * Invalid percent encoding, control characters, and implausibly long segments fail closed.
 * @param {string} pathname
 * @returns {RouteMatch}
 */
export function matchRoute(pathname) {
  const candidate = typeof pathname === 'string' && pathname.startsWith('/') ? pathname : '/';
  for (const definition of ROUTE_DEFINITIONS) {
    const match = definition.pattern.exec(candidate);
    if (!match) continue;

    /** @type {Record<string, string>} */
    const params = {};
    try {
      for (let index = 0; index < (definition.params?.length ?? 0); index += 1) {
        const value = decodeURIComponent(match[index + 1]);
        if (!value || value.length > 128 || CONTROL_CHARACTER_PATTERN.test(value) || value.includes('/')) {
          throw new TypeError('Invalid route parameter');
        }
        params[definition.params[index]] = value;
      }
    } catch {
      return { name: 'not-found', params: {}, pathname: candidate };
    }
    return { name: definition.name, params, pathname: candidate };
  }
  return { name: 'not-found', params: {}, pathname: candidate };
}

/** @param {unknown} value @returns {value is string} */
export function isOpaqueUuid(value) {
  return typeof value === 'string' && UUID_PATTERN.test(value);
}

/**
 * Only permit a relative, versioned, same-origin API path. This is used for
 * server-provided action links as an additional client-side safety boundary.
 * @param {unknown} value
 * @returns {string | null}
 */
export function safeApiPath(value) {
  if (
    typeof value !== 'string' ||
    value.length < 9 ||
    value.length > 512 ||
    !value.startsWith('/api/v1/') ||
    value.startsWith('//') ||
    value.includes('\\') ||
    value.includes('#') ||
    CONTROL_CHARACTER_PATTERN.test(value)
  ) {
    return null;
  }

  try {
    const parsed = new URL(value, 'https://console.invalid');
    if (parsed.origin !== 'https://console.invalid' || !parsed.pathname.startsWith('/api/v1/')) return null;
    return `${parsed.pathname}${parsed.search}`;
  } catch {
    return null;
  }
}

const PROBLEM_COPY = Object.freeze({
  unauthenticated: Object.freeze({ title: 'Sign-in required', message: 'Your session is missing or has ended. Sign in again to continue.', tone: 'warning', icon: '!' }),
  forbidden: Object.freeze({ title: 'Permission denied', message: 'Your current role does not permit this view or action.', tone: 'danger', icon: '×' }),
  missing: Object.freeze({ title: 'Not found', message: 'This resource does not exist or is no longer available to you.', tone: 'neutral', icon: '?' }),
  conflict: Object.freeze({ title: 'State changed', message: 'The resource changed since it was loaded. Refresh before deciding what to do next.', tone: 'warning', icon: '!' }),
  'rate-limited': Object.freeze({ title: 'Request rate limited', message: 'Backing off; key unchanged. Wait for the displayed retry window before refreshing.', tone: 'warning', icon: '!' }),
  unavailable: Object.freeze({ title: 'Service unavailable', message: 'System Plus cannot complete this request right now. No change has been assumed.', tone: 'danger', icon: '×' }),
  'capability-unavailable': Object.freeze({ title: 'Capability unavailable', message: 'This view is not connected to an observation source yet. No empty result has been assumed.', tone: 'warning', icon: '!' }),
  validation: Object.freeze({ title: 'Check the highlighted fields', message: 'One or more values were not accepted.', tone: 'warning', icon: '!' }),
  'expired-plan': Object.freeze({ title: 'Plan expired', message: 'This immutable plan can no longer be approved or applied. Create and review a new plan.', tone: 'warning', icon: '!' }),
  'outcome-unknown': Object.freeze({ title: 'Outcome unknown', message: 'The external result is ambiguous. Do not retry. Reconcile observed state before another mutation.', tone: 'danger', icon: '?' }),
  'reconciliation-required': Object.freeze({ title: 'Reconciliation required', message: 'Observed state must be reconciled before this operation can continue. Retrying is not available.', tone: 'warning', icon: '!' }),
  error: Object.freeze({ title: 'Request failed', message: 'The request could not be completed. No change has been assumed.', tone: 'danger', icon: '×' }),
});

/**
 * Convert an HTTP/problem response to one exhaustive operator-facing state.
 * @param {number} status
 * @param {unknown} code
 * @returns {{key: string, title: string, message: string, tone: string, icon: string}}
 */
export function classifyHttpProblem(status, code = '') {
  const normalizedCode = typeof code === 'string' ? code.trim().toUpperCase() : '';
  let key = 'error';
  if (normalizedCode === 'CAPABILITY_UNAVAILABLE') key = 'capability-unavailable';
  else if (normalizedCode === 'PLAN_EXPIRED' || normalizedCode === 'EXPIRED_PLAN') key = 'expired-plan';
  else if (normalizedCode === 'OUTCOME_UNKNOWN' || normalizedCode === 'AMBIGUOUS_OUTCOME') key = 'outcome-unknown';
  else if (normalizedCode === 'RECONCILIATION_REQUIRED') key = 'reconciliation-required';
  else {
    switch (status) {
      case 0: key = 'unavailable'; break;
      case 400:
      case 422: key = 'validation'; break;
      case 401: key = 'unauthenticated'; break;
      case 403: key = 'forbidden'; break;
      case 404: key = 'missing'; break;
      case 409: key = 'conflict'; break;
      case 429: key = 'rate-limited'; break;
      default: key = status >= 500 ? 'unavailable' : 'error';
    }
  }
  return { key, ...PROBLEM_COPY[key] };
}

/**
 * Derive one explicit list state. Existing rows take precedence over a refresh
 * failure so the UI can keep evidence visible while marking it partial/stale.
 * @param {{loading?: boolean, itemCount?: number, filterActive?: boolean, stale?: boolean, partial?: boolean, problem?: unknown}} input
 * @returns {'loading'|'empty'|'filtered-empty'|'stale'|'partial'|'error'|'ready'}
 */
export function deriveCollectionState(input) {
  const count = Number.isInteger(input.itemCount) && input.itemCount >= 0 ? input.itemCount : 0;
  if (input.loading && count === 0) return 'loading';
  if (input.problem && count === 0) return 'error';
  if (count === 0 && input.filterActive) return 'filtered-empty';
  if (count === 0) return 'empty';
  if (input.partial || input.problem) return 'partial';
  if (input.stale) return 'stale';
  return 'ready';
}

const LABELS = Object.freeze({
  OUTCOME_UNKNOWN: 'Outcome unknown',
  FAILED_SAFE: 'Failed safe',
  AWAITING_APPROVAL: 'Awaiting approval',
  AWAITING_SECRET: 'Approved / awaiting credential',
  MANUAL_INTERVENTION: 'Manual intervention',
  IN_SYNC: 'In sync',
  OUT_OF_SYNC: 'Out of sync',
  NOT_CONFIGURED: 'Not configured',
  RETRY_WAIT: 'Retry wait',
  LOW_BALANCE: 'Low balance',
  NEWAPI_DOWN: 'NewAPI down',
});

const GOOD_STATES = new Set(['ACTIVE', 'HEALTHY', 'IN_SYNC', 'SUCCEEDED', 'RESOLVED', 'VERIFIED', 'VALID', 'COMPLETED']);
const DANGER_STATES = new Set(['CRITICAL', 'FAILED', 'FAILED_SAFE', 'QUARANTINED', 'OUTCOME_UNKNOWN', 'INVALID', 'DEAD', 'UNAVAILABLE']);
const WARNING_STATES = new Set(['WARNING', 'DEGRADED', 'DRIFTED', 'OUT_OF_SYNC', 'LOW_BALANCE', 'STALE', 'PARTIAL', 'MANUAL_INTERVENTION', 'RECONCILIATION_REQUIRED', 'EXPIRED']);
const PROGRESS_STATES = new Set(['PROVISIONING', 'VERIFYING', 'APPLYING', 'DISPATCHING', 'RECONCILING', 'DRAINING', 'LEASED', 'RUNNING']);

/**
 * Provide icon, text, and color tone independently of CSS. Unknown and stale
 * values are deliberately never mapped to the success tone.
 * @param {unknown} value
 * @returns {{code: string, label: string, tone: 'good'|'danger'|'warning'|'progress'|'neutral', icon: string}}
 */
export function statusPresentation(value) {
  const code = typeof value === 'string' && value.trim() ? value.trim().toUpperCase().replace(/[\s-]+/g, '_') : 'UNKNOWN';
  const label = LABELS[code] ?? code.toLowerCase().split('_').map((word) => word ? `${word[0].toUpperCase()}${word.slice(1)}` : '').join(' ');
  if (GOOD_STATES.has(code)) return { code, label, tone: 'good', icon: '✓' };
  if (DANGER_STATES.has(code)) return { code, label, tone: 'danger', icon: '×' };
  if (WARNING_STATES.has(code)) return { code, label, tone: 'warning', icon: '!' };
  if (PROGRESS_STATES.has(code)) return { code, label, tone: 'progress', icon: '↻' };
  return { code, label, tone: 'neutral', icon: '?' };
}

/** @param {unknown} value @returns {string} */
export function formatUtc(value) {
  if (!Number.isSafeInteger(value) || value < 0) return 'Unknown';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Unknown';
  return `${date.toISOString().replace('T', ' ').replace('Z', '')} UTC`;
}

/** @param {unknown} value @returns {string} */
export function formatCount(value) {
  return Number.isSafeInteger(value) && value >= 0 ? new Intl.NumberFormat('en-US').format(value) : 'Unknown';
}

/** @param {unknown} value @returns {string} */
export function formatLatency(value) {
  return Number.isFinite(value) && value >= 0 ? `${Math.round(value)} ms` : 'Unknown';
}

/**
 * Case-insensitive pure table filtering over already-normalized safe fields.
 * @template T
 * @param {readonly T[]} records
 * @param {unknown} query
 * @param {(record: T) => readonly unknown[]} project
 * @returns {T[]}
 */
export function filterRecords(records, query, project) {
  const needle = typeof query === 'string' ? query.trim().toLocaleLowerCase('en-US') : '';
  if (!needle) return [...records];
  return records.filter((record) => project(record).some((value) => typeof value === 'string' && value.toLocaleLowerCase('en-US').includes(needle)));
}

/**
 * Sort normalized records without mutating the source collection.
 * @template T
 * @param {readonly T[]} records
 * @param {(record: T) => string | number | null} project
 * @param {'ascending'|'descending'} direction
 * @returns {T[]}
 */
export function sortRecords(records, project, direction = 'ascending') {
  const multiplier = direction === 'descending' ? -1 : 1;
  return records.map((record, index) => ({ record, index, value: project(record) })).sort((left, right) => {
    if (left.value === right.value) return left.index - right.index;
    if (left.value === null) return 1;
    if (right.value === null) return -1;
    if (typeof left.value === 'number' && typeof right.value === 'number') return (left.value - right.value) * multiplier;
    return String(left.value).localeCompare(String(right.value), 'en-US', { numeric: true, sensitivity: 'base' }) * multiplier;
  }).map(({ record }) => record);
}

/**
 * Find an exact server-authorized action. Missing actions stay denied; the UI
 * never infers permission from role, lifecycle, or route.
 * @param {readonly {kind: string, allowed: boolean, reason: string, href: string | null, intent?: string | null}[]} actions
 * @param {string} kind
 * @returns {{kind: string, allowed: boolean, reason: string, href: string | null, intent?: string | null}}
 */
export function actionDecision(actions, kind) {
  const candidate = Array.isArray(actions) ? actions.find((action) => action.kind === kind) : undefined;
  return candidate ?? { kind, allowed: false, reason: 'This action is not permitted for the current state and operator.', href: null, intent: null };
}
