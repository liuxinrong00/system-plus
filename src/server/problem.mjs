const STATUS_TITLES = Object.freeze({
  400: 'Bad request',
  401: 'Authentication required',
  403: 'Forbidden',
  404: 'Not found',
  405: 'Method not allowed',
  406: 'Not acceptable',
  409: 'Conflict',
  412: 'Precondition failed',
  413: 'Request body too large',
  415: 'Unsupported media type',
  422: 'Validation failed',
  428: 'Precondition required',
  429: 'Too many requests',
  431: 'Request headers too large',
  500: 'Internal server error',
  503: 'Service unavailable',
});

const CODE_STATUS = Object.freeze({
  AUTHENTICATION_REQUIRED: 401,
  INVALID_CREDENTIALS: 401,
  SESSION_EXPIRED: 401,
  SESSION_INVALID: 401,
  ACCOUNT_DISABLED: 403,
  AUTHORIZATION_DENIED: 403,
  FORBIDDEN: 403,
  ROLE_REQUIRED: 403,
  REAUTH_REQUIRED: 403,
  REAUTH_INVALID: 403,
  REAUTH_EXPIRED: 403,
  REAUTH_REPLAYED: 409,
  SELF_APPROVAL_FORBIDDEN: 403,
  NOT_FOUND: 404,
  ROUTE_NOT_FOUND: 404,
  METHOD_NOT_ALLOWED: 405,
  VERSION_CONFLICT: 409,
  IDEMPOTENCY_CONFLICT: 409,
  OPERATION_CONFLICT: 409,
  ILLEGAL_TRANSITION: 409,
  TERMINAL_STATE_IMMUTABLE: 409,
  PLAN_EXPIRED: 409,
  PLAN_STALE: 409,
  PRECONDITION_FAILED: 412,
  PRECONDITION_REQUIRED: 428,
  RATE_LIMITED: 429,
  NEWAPI_RATE_LIMIT: 429,
  VALIDATION_ERROR: 422,
  DOMAIN_VALIDATION: 422,
  SERVICE_UNAVAILABLE: 503,
  AUTH_RATE_LIMIT_UNAVAILABLE: 503,
  NOT_READY: 503,
  NEWAPI_UNAVAILABLE: 503,
  NEWAPI_TIMEOUT: 503,
  OUTCOME_UNKNOWN: 409,
  RECONCILIATION_REQUIRED: 409,
});

const SAFE_CODES = /^[A-Z][A-Z0-9_]{1,63}$/;

/**
 * A transport failure whose fields are explicitly safe for an HTTP response.
 */
export class HttpProblem extends Error {
  /**
   * @param {number} status
   * @param {string} code
   * @param {string} [detail]
   * @param {{title?: string, headers?: Record<string, string>, errors?: readonly Record<string, unknown>[]}} [options]
   */
  constructor(status, code, detail, options = {}) {
    super(detail ?? STATUS_TITLES[status] ?? 'Request failed');
    this.name = 'HttpProblem';
    this.status = normalizeStatus(status);
    this.code = SAFE_CODES.test(code) ? code : 'REQUEST_FAILED';
    this.title = safeText(options.title, 120) ?? STATUS_TITLES[this.status] ?? 'Request failed';
    this.detail = safeText(detail, 240) ?? this.title;
    this.headers = Object.freeze(sanitizeHeaders(options.headers));
    this.errors = sanitizeFieldErrors(options.errors);
  }
}

/**
 * Converts an arbitrary failure to a response-safe problem. Unknown exceptions
 * deliberately lose their original message, stack, cause, and metadata.
 *
 * @param {unknown} error
 * @returns {HttpProblem}
 */
export function problemFromError(error) {
  if (error instanceof HttpProblem) return error;

  const code = extractSafeCode(error);
  const explicitStatus = extractSafeStatus(error);
  const status = explicitStatus ?? CODE_STATUS[code] ?? inferStatusFromName(error);
  const expose = isSafeApplicationError(error);
  const detail = expose
    ? safeText(error.message, 240) ?? STATUS_TITLES[status]
    : status >= 500
      ? 'The request could not be completed.'
      : STATUS_TITLES[status];

  return new HttpProblem(status, code, detail, {
    errors: expose ? extractFieldErrors(error) : undefined,
    headers: expose ? extractResponseHeaders(error, code) : undefined,
  });
}

/**
 * @param {HttpProblem} problem
 * @param {string} requestId
 * @returns {Readonly<Record<string, unknown>>}
 */
export function createProblemDocument(problem, requestId) {
  const value = {
    type: `urn:system-plus:problem:${problem.code.toLowerCase().replaceAll('_', '-')}`,
    title: problem.title,
    status: problem.status,
    detail: problem.detail,
    instance: `urn:system-plus:request:${requestId}`,
    code: problem.code,
    requestId,
    ...(problem.errors.length === 0 ? {} : { errors: problem.errors }),
  };
  return Object.freeze(value);
}

function extractSafeCode(error) {
  if (error && typeof error === 'object' && SAFE_CODES.test(error.code)) {
    return error.code;
  }
  if (error instanceof SyntaxError) return 'INVALID_JSON';
  if (error instanceof TypeError || error instanceof RangeError) return 'VALIDATION_ERROR';
  return 'INTERNAL_ERROR';
}

function extractSafeStatus(error) {
  if (!error || typeof error !== 'object') return null;
  return Number.isInteger(error.status) && error.status >= 400 && error.status <= 599
    ? error.status
    : null;
}

function inferStatusFromName(error) {
  if (error instanceof SyntaxError) return 400;
  if (error instanceof TypeError || error instanceof RangeError) return 422;
  return 500;
}

function isSafeApplicationError(error) {
  if (!error || typeof error !== 'object') return false;
  return error.safe === true
    || typeof error.code === 'string'
    || error.name === 'DomainError'
    || error.name === 'DomainValidationError'
    || error.name === 'DomainInvariantError'
    || error.name === 'ServiceError';
}

function extractFieldErrors(error) {
  if (!error || typeof error !== 'object') return undefined;
  return Array.isArray(error.errors) ? error.errors : undefined;
}

function extractResponseHeaders(error, code) {
  if (code !== 'RATE_LIMITED' || !error || typeof error !== 'object') return undefined;
  const seconds = error.retryAfterSeconds;
  if (!Number.isSafeInteger(seconds) || seconds < 1 || seconds > 3_600) return undefined;
  return { 'Retry-After': String(seconds) };
}

function sanitizeFieldErrors(errors) {
  if (!Array.isArray(errors)) return Object.freeze([]);
  const safe = [];
  for (const candidate of errors.slice(0, 32)) {
    if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) continue;
    const field = safeText(candidate.field, 80);
    const code = safeText(candidate.code, 64);
    const message = safeText(candidate.message, 160);
    if (!field || !code || !message) continue;
    safe.push(Object.freeze({ field, code, message }));
  }
  return Object.freeze(safe);
}

function sanitizeHeaders(headers) {
  const safe = Object.create(null);
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) return safe;
  for (const [name, value] of Object.entries(headers)) {
    const normalized = name.toLowerCase();
    if ((normalized === 'allow' || normalized === 'retry-after') && typeof value === 'string' && value.length <= 128) {
      safe[normalized] = value;
    }
  }
  return safe;
}

function safeText(value, maxLength) {
  if (typeof value !== 'string') return null;
  const text = value.replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
  if (!text) return null;
  return text.length <= maxLength ? text : `${text.slice(0, maxLength - 1)}…`;
}

function normalizeStatus(status) {
  return Number.isInteger(status) && status >= 400 && status <= 599 ? status : 500;
}
