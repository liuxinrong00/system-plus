function assertBoundedInteger(value, name, minimum = 0) {
  if (!Number.isSafeInteger(value) || value < minimum) {
    throw new TypeError(`${name} must be a safe integer >= ${minimum}`);
  }
}

/**
 * AWS-style full jitter. The exponent is saturated before multiplication so a
 * corrupt attempt count cannot produce Infinity. retryAfterMs is a bounded
 * lower bound, never permission to exceed maxMs.
 */
export function fullJitterBackoff({
  attempt,
  baseMs,
  maxMs,
  retryAfterMs = 0,
  random = Math.random,
}) {
  assertBoundedInteger(attempt, "attempt", 1);
  assertBoundedInteger(baseMs, "baseMs", 1);
  assertBoundedInteger(maxMs, "maxMs", baseMs);
  assertBoundedInteger(retryAfterMs, "retryAfterMs", 0);
  if (typeof random !== "function") throw new TypeError("random must be a function");

  const exponent = Math.min(attempt - 1, 52);
  const exponential = Math.min(maxMs, baseMs * (2 ** exponent));
  const lower = Math.min(retryAfterMs, maxMs);
  const upper = Math.max(lower, exponential);
  const sample = random();
  if (!Number.isFinite(sample) || sample < 0 || sample >= 1) {
    throw new RangeError("random must return a number in [0, 1)");
  }
  return lower + Math.floor(sample * ((upper - lower) + 1));
}

export function createBackoffPolicy({ baseMs = 1_000, maxMs = 60_000, random = Math.random } = {}) {
  return Object.freeze({
    delay(attempt, retryAfterMs = 0) {
      return fullJitterBackoff({ attempt, baseMs, maxMs, retryAfterMs, random });
    },
    baseMs,
    maxMs,
  });
}
