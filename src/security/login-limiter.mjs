import { createHmac, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { SafeError } from '../shared/core.mjs';

const HMAC_KEY_PATTERN = /^[0-9a-f]{64}$/;
const RESERVATION_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const MAX_RETRY_AFTER_MS = 60 * 60_000;

export const LOGIN_LIMIT_OUTCOME = Object.freeze({
  FAILURE: 'failure',
  SUCCESS: 'success',
});

export const LOGIN_LIMIT_STORAGE_BOUNDS = Object.freeze({ maximumBuckets:900, maximumReservations:300 });

export const DEFAULT_LOGIN_LIMIT_POLICY = Object.freeze({
  version: 1,
  windowMs: 5 * 60_000,
  bucketTtlMs: 15 * 60_000,
  reservationTtlMs: 30_000,
  pairFailureLimit: 5,
  pairInFlightLimit: 2,
  networkFailureLimit: 50,
  networkInFlightLimit: 12,
  globalFailureLimit: 300,
  globalInFlightLimit: 100,
  maximumBuckets: LOGIN_LIMIT_STORAGE_BOUNDS.maximumBuckets,
  maximumReservations: LOGIN_LIMIT_STORAGE_BOUNDS.maximumReservations,
});
const POLICY_KEYS = Object.freeze(Object.keys(DEFAULT_LOGIN_LIMIT_POLICY));

function policyInteger(value, name, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) throw new TypeError(`${name} is invalid.`);
  return value;
}

export function validateLoginLimitPolicy(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new TypeError('Login limiter policy is invalid.');
  const keys = Object.keys(value);
  if (keys.length !== POLICY_KEYS.length || keys.some((key) => !POLICY_KEYS.includes(key))) throw new TypeError('Login limiter policy is invalid.');
  const policy = Object.freeze({
    version: policyInteger(value.version, 'Policy version', 1, 1),
    windowMs: policyInteger(value.windowMs, 'Policy window', 1_000, 60 * 60_000),
    bucketTtlMs: policyInteger(value.bucketTtlMs, 'Bucket TTL', 1_000, 24 * 60 * 60_000),
    reservationTtlMs: policyInteger(value.reservationTtlMs, 'Reservation TTL', 1_000, 5 * 60_000),
    pairFailureLimit: policyInteger(value.pairFailureLimit, 'Pair failure limit', 1, 1_000),
    pairInFlightLimit: policyInteger(value.pairInFlightLimit, 'Pair in-flight limit', 1, 1_000),
    networkFailureLimit: policyInteger(value.networkFailureLimit, 'Network failure limit', 1, 100_000),
    networkInFlightLimit: policyInteger(value.networkInFlightLimit, 'Network in-flight limit', 1, 100_000),
    globalFailureLimit: policyInteger(value.globalFailureLimit, 'Global failure limit', 1, 1_000_000),
    globalInFlightLimit: policyInteger(value.globalInFlightLimit, 'Global in-flight limit', 1, 1_000_000),
    maximumBuckets: policyInteger(value.maximumBuckets, 'Maximum bucket count', 3, LOGIN_LIMIT_STORAGE_BOUNDS.maximumBuckets),
    maximumReservations: policyInteger(value.maximumReservations, 'Maximum reservation count', 1, LOGIN_LIMIT_STORAGE_BOUNDS.maximumReservations),
  });
  if (policy.bucketTtlMs < policy.windowMs || policy.reservationTtlMs > policy.bucketTtlMs) throw new TypeError('Login limiter TTL relation is invalid.');
  if (policy.networkFailureLimit < policy.pairFailureLimit || policy.globalFailureLimit < policy.networkFailureLimit) throw new TypeError('Login limiter failure ceilings are invalid.');
  if (policy.networkInFlightLimit < policy.pairInFlightLimit || policy.globalInFlightLimit < policy.networkInFlightLimit) throw new TypeError('Login limiter in-flight ceilings are invalid.');
  if (policy.maximumReservations < policy.globalInFlightLimit) throw new TypeError('Login limiter reservation capacity is below its global ceiling.');
  if (policy.maximumBuckets < (2 * (policy.globalFailureLimit + policy.globalInFlightLimit)) + 1) throw new TypeError('Login limiter bucket capacity is below its global ceilings.');
  return policy;
}

function boundedString(value, name, maximum) {
  if (typeof value !== 'string' || value.length === 0 || value.length > maximum || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new TypeError(`${name} is invalid.`);
  }
  return value;
}

function requireHmacKey(value, name) {
  if (typeof value !== 'string' || !HMAC_KEY_PATTERN.test(value)) throw new TypeError(`${name} is invalid.`);
  return value;
}

function requireTime(value) {
  if (!Number.isSafeInteger(value) || value < 0) throw new TypeError('Limiter time is invalid.');
  return value;
}

function requireReservationId(value) {
  if (typeof value !== 'string' || !RESERVATION_ID_PATTERN.test(value)) throw new TypeError('Reservation identifier is invalid.');
  return value;
}

function updateFramed(hmac, value) {
  const bytes = Buffer.from(value, 'utf8');
  const length = Buffer.allocUnsafe(4);
  length.writeUInt32BE(bytes.length);
  hmac.update(length);
  hmac.update(bytes);
}

function derive(secret, purpose, values) {
  const hmac = createHmac('sha256', secret);
  updateFramed(hmac, `system-plus/login-limiter/v1/${purpose}`);
  for (const value of values) updateFramed(hmac, value);
  return hmac.digest('hex');
}

/**
 * Derive the only identity material permitted beyond the request boundary.
 * The account and trusted network cohort remain request-local strings.
 *
 * @param {{secret: Uint8Array, account: string, networkCohort: string}} input
 */
export function deriveLoginLimitKeys({ secret, account, networkCohort }) {
  if (!(secret instanceof Uint8Array) || secret.byteLength < 32) throw new TypeError('A dedicated login limiter secret is required.');
  const boundedAccount = boundedString(account, 'Account identity', 256);
  const boundedNetwork = boundedString(networkCohort, 'Network cohort', 256);
  return Object.freeze({
    pairKey: derive(secret, 'pair', [boundedAccount, boundedNetwork]),
    networkKey: derive(secret, 'network', [boundedNetwork]),
    globalKey: derive(secret, 'global', ['deployment']),
  });
}

/**
 * Current Node derives network identity only from its trusted socket. Forwarded
 * headers are deliberately not accepted by this helper.
 *
 * @param {{remoteAddress?: unknown}} socket
 */
export function trustedSocketNetworkCohort(socket) {
  let address = socket?.remoteAddress;
  if (typeof address !== 'string') throw loginLimiterUnavailable();
  address = address.toLowerCase();
  if (address.startsWith('::ffff:') && isIP(address.slice(7)) === 4) address = address.slice(7);
  if (isIP(address) === 0) throw loginLimiterUnavailable();
  return `socket-ip:${address}`;
}

export function loginRateLimited(retryAfterMs) {
  const bounded = Number.isSafeInteger(retryAfterMs)
    ? Math.min(Math.max(retryAfterMs, 1), MAX_RETRY_AFTER_MS)
    : 1_000;
  const error = new SafeError('RATE_LIMITED', 'Too many authentication attempts. Try again later.', 429);
  error.retryAfterMs = bounded;
  error.retryAfterSeconds = Math.max(1, Math.ceil(bounded / 1_000));
  return error;
}

export function loginLimiterUnavailable() {
  return new SafeError('AUTH_RATE_LIMIT_UNAVAILABLE', 'Authentication is temporarily unavailable.', 503);
}

function validateReservationResult(value, requestedId) {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || typeof value.allowed !== 'boolean') {
    throw new TypeError('Limiter returned an invalid reservation.');
  }
  const keys = Object.keys(value);
  if (keys.length !== 3 || !keys.includes('reservationId') || !keys.includes('allowed') || !keys.includes('retryAfterMs')) {
    throw new TypeError('Limiter returned an invalid reservation.');
  }
  if (value.allowed) {
    const reservationId = requireReservationId(value.reservationId);
    if (reservationId !== requestedId || value.retryAfterMs !== 0) throw new TypeError('Limiter reservation acknowledgment is invalid.');
    return Object.freeze({ reservationId, allowed: true, retryAfterMs: 0 });
  }
  const retryAfterMs = value.retryAfterMs;
  if (value.reservationId !== null || !Number.isSafeInteger(retryAfterMs) || retryAfterMs < 1 || retryAfterMs > MAX_RETRY_AFTER_MS) {
    throw new TypeError('Limiter returned an invalid retry deadline.');
  }
  return Object.freeze({ reservationId: null, allowed: false, retryAfterMs });
}

/**
 * Durable current-runtime adapter. Store owns the atomic SQLite transaction and
 * migration; this adapter owns the injected port and validates both sides.
 */
export class SqliteLoginAttemptLimiter {
  constructor({ store, policy = DEFAULT_LOGIN_LIMIT_POLICY }) {
    if (!store || typeof store.reserveLoginAttempt !== 'function' || typeof store.finishLoginAttempt !== 'function') {
      throw new TypeError('Store login limiter APIs are required.');
    }
    this.store = store;
    this.policy = validateLoginLimitPolicy(policy);
  }

  async reserve({ pairKey, networkKey, globalKey, now, mutationPolicy }) {
    const input = {
      reservationId: randomUUID(),
      pairKey: requireHmacKey(pairKey, 'Pair key'),
      networkKey: requireHmacKey(networkKey, 'Network key'),
      globalKey: requireHmacKey(globalKey, 'Global key'),
      now: requireTime(now),
      policy: this.policy,
    };
    return validateReservationResult(this.store.reserveLoginAttempt(input, mutationPolicy), input.reservationId);
  }

  async finish({ reservationId, outcome, now, mutationPolicy }) {
    const input = {
      reservationId: requireReservationId(reservationId),
      outcome,
      now: requireTime(now),
      policy: this.policy,
    };
    if (outcome !== LOGIN_LIMIT_OUTCOME.FAILURE && outcome !== LOGIN_LIMIT_OUTCOME.SUCCESS) {
      throw new TypeError('Limiter outcome is invalid.');
    }
    if (this.store.finishLoginAttempt(input, mutationPolicy) !== true) throw new TypeError('Limiter reservation is no longer live.');
  }
}

export const LOGIN_LIMIT_VALIDATION = Object.freeze({
  hmacKey: requireHmacKey,
  reservationId: requireReservationId,
  time: requireTime,
  reservationResult: validateReservationResult,
});
