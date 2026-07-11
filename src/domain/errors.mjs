const SAFE_DETAIL_KEYS = new Set([
  'lifecycle',
  'state',
  'event',
  'path',
  'reasons',
  'expected',
  'actual',
]);

/**
 * Base class for domain failures whose messages and metadata are safe to expose
 * to an application error mapper. External values are never copied into the
 * message or details.
 */
export class DomainError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = new.target.name;
    this.code = code;
    this.details = Object.freeze(sanitizeDetails(details));
  }
}

export class DomainValidationError extends DomainError {}

export class DomainInvariantError extends DomainError {}

export class IllegalTransitionError extends DomainInvariantError {
  /**
   * @param {string} lifecycle
   * @param {string} state
   * @param {string} event
   * @param {boolean} terminal
   */
  constructor(lifecycle, state, event, terminal = false) {
    super(
      terminal ? 'TERMINAL_STATE_IMMUTABLE' : 'ILLEGAL_TRANSITION',
      terminal
        ? `${lifecycle} terminal state is immutable`
        : `${lifecycle} transition is not allowed`,
      { lifecycle, state, event },
    );
  }
}

/**
 * @param {Record<string, unknown>} details
 * @returns {Record<string, unknown>}
 */
function sanitizeDetails(details) {
  const safe = Object.create(null);
  for (const [key, value] of Object.entries(details)) {
    if (!SAFE_DETAIL_KEYS.has(key)) continue;
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
      safe[key] = value;
      continue;
    }
    if (Array.isArray(value) && value.every((item) => typeof item === 'string')) {
      safe[key] = Object.freeze([...value]);
    }
  }
  return safe;
}
