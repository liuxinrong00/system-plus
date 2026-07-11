import { createHmac, timingSafeEqual } from 'node:crypto';
import { assertEpochMilliseconds, copyBytes } from './bytes.mjs';

export const TOTP_VERIFICATION_STATUS = Object.freeze({
  ACCEPTED: 'ACCEPTED',
  REPLAYED: 'REPLAYED',
  INVALID: 'INVALID',
});

const DERIVATION_DOMAIN = Buffer.from('system-plus:totp:v1\0', 'ascii');
const MAX_UINT64 = (1n << 64n) - 1n;
const INVALID_RESULT = Object.freeze({ status: TOTP_VERIFICATION_STATUS.INVALID, counter: null });
const SUPPORTED_ALGORITHMS = Object.freeze(['sha1', 'sha256', 'sha512']);

/**
 * Derives a 160-bit per-user TOTP seed from the runtime auth root and the
 * immutable local user ID. Rotation of authRoot intentionally changes every
 * user's seed and therefore requires deliberate re-enrollment.
 *
 * @param {Uint8Array} authRoot At least 256 bits of runtime-injected entropy.
 * @param {string} userId Stable, immutable local user ID (never display name).
 * @returns {Buffer} Application-owned secret bytes; caller should wipe them.
 */
export function deriveTotpSecret(authRoot, userId) {
  const root = copyBytes(authRoot, 'auth root', { minLength: 32, maxLength: 1024 });
  const id = encodeStableUserId(userId);
  try {
    const digest = createHmac('sha256', root).update(DERIVATION_DOMAIN).update(id).digest();
    try {
      return Buffer.from(digest.subarray(0, 20));
    } finally {
      digest.fill(0);
    }
  } finally {
    root.fill(0);
    id.fill(0);
  }
}

/**
 * Generates HOTP per RFC 4226.
 *
 * @param {Uint8Array} secret
 * @param {number | bigint} counter
 * @param {{ digits?: number, algorithm?: 'sha1' | 'sha256' | 'sha512' }} [options]
 * @returns {string}
 */
export function generateHotp(secret, counter, options = {}) {
  const { digits = 6, algorithm = 'sha1' } = validateOtpOptions(options);
  const key = copyBytes(secret, 'TOTP secret', { minLength: 16, maxLength: 128 });
  const normalizedCounter = normalizeCounter(counter);
  const counterBytes = Buffer.alloc(8);
  counterBytes.writeBigUInt64BE(normalizedCounter);

  try {
    const digest = createHmac(algorithm, key).update(counterBytes).digest();
    try {
      const offset = digest[digest.length - 1] & 0x0f;
      const binary = ((digest[offset] & 0x7f) << 24)
        | (digest[offset + 1] << 16)
        | (digest[offset + 2] << 8)
        | digest[offset + 3];
      return String(binary % (10 ** digits)).padStart(digits, '0');
    } finally {
      digest.fill(0);
    }
  } finally {
    key.fill(0);
    counterBytes.fill(0);
  }
}

/**
 * Generates TOTP per RFC 6238. Times are UTC epoch milliseconds.
 *
 * @param {Uint8Array} secret
 * @param {{ nowMs?: number, periodSeconds?: number, digits?: number, algorithm?: 'sha1' | 'sha256' | 'sha512' }} [options]
 * @returns {string}
 */
export function generateTotp(secret, options = {}) {
  const { nowMs = Date.now(), periodSeconds = 30, ...hotpOptions } = options;
  assertEpochMilliseconds(nowMs, 'nowMs');
  validatePeriod(periodSeconds);
  const counter = Math.floor(nowMs / (periodSeconds * 1000));
  return generateHotp(secret, counter, hotpOptions);
}

/**
 * Matches a TOTP within a bounded window and reports the accepted counter.
 * `lastAcceptedCounter` enables a pure replay precheck; concurrent callers must
 * still use an atomic repository compare-and-advance before issuing a session.
 *
 * @param {object} input
 * @param {Uint8Array} input.secret
 * @param {string} input.code
 * @param {number} [input.nowMs]
 * @param {number} [input.periodSeconds]
 * @param {number} [input.digits]
 * @param {'sha1' | 'sha256' | 'sha512'} [input.algorithm]
 * @param {number} [input.window]
 * @param {number} [input.lastAcceptedCounter]
 * @returns {Readonly<{ status: 'ACCEPTED' | 'REPLAYED' | 'INVALID', counter: number | null }>}
 */
export function verifyTotp(input) {
  if (input === null || typeof input !== 'object') {
    throw new TypeError('TOTP verification input must be an object');
  }
  const {
    secret,
    code,
    nowMs = Date.now(),
    periodSeconds = 30,
    digits = 6,
    algorithm = 'sha1',
    window = 1,
    lastAcceptedCounter = -1,
  } = input;
  assertEpochMilliseconds(nowMs, 'nowMs');
  validatePeriod(periodSeconds);
  validateOtpOptions({ digits, algorithm });
  if (!Number.isSafeInteger(window) || window < 0 || window > 10) {
    throw new RangeError('TOTP window is outside the allowed range');
  }
  if (!Number.isSafeInteger(lastAcceptedCounter) || lastAcceptedCounter < -1) {
    throw new RangeError('lastAcceptedCounter is invalid');
  }

  if (typeof code !== 'string' || code.length !== digits || !/^\d+$/.test(code)) {
    return INVALID_RESULT;
  }

  const codeBytes = Buffer.from(code, 'ascii');
  const centerCounter = Math.floor(nowMs / (periodSeconds * 1000));
  let matchedCounter = null;
  try {
    // Evaluate the whole window and retain the highest match. This avoids early
    // exit timing and prevents a rare cross-counter collision from moving the
    // replay counter backwards.
    for (let offset = -window; offset <= window; offset += 1) {
      const candidate = centerCounter + offset;
      if (candidate < 0) {
        continue;
      }
      const expected = Buffer.from(generateHotp(secret, candidate, { digits, algorithm }), 'ascii');
      try {
        if (timingSafeEqual(codeBytes, expected)) {
          matchedCounter = matchedCounter === null ? candidate : Math.max(matchedCounter, candidate);
        }
      } finally {
        expected.fill(0);
      }
    }
  } finally {
    codeBytes.fill(0);
  }

  if (matchedCounter === null) {
    return INVALID_RESULT;
  }
  if (matchedCounter <= lastAcceptedCounter) {
    return Object.freeze({ status: TOTP_VERIFICATION_STATUS.REPLAYED, counter: matchedCounter });
  }
  return Object.freeze({ status: TOTP_VERIFICATION_STATUS.ACCEPTED, counter: matchedCounter });
}

/**
 * @param {unknown} options
 * @returns {{ digits: number, algorithm: 'sha1' | 'sha256' | 'sha512' }}
 */
function validateOtpOptions(options) {
  if (options === null || typeof options !== 'object') {
    throw new TypeError('OTP options must be an object');
  }
  const { digits = 6, algorithm = 'sha1' } = options;
  if (!Number.isSafeInteger(digits) || digits < 6 || digits > 8) {
    throw new RangeError('OTP digits must be between six and eight');
  }
  if (typeof algorithm !== 'string' || !SUPPORTED_ALGORITHMS.includes(algorithm)) {
    throw new RangeError('OTP algorithm is not supported');
  }
  return { digits, algorithm };
}

/** @param {unknown} periodSeconds */
function validatePeriod(periodSeconds) {
  if (!Number.isSafeInteger(periodSeconds) || periodSeconds < 15 || periodSeconds > 300) {
    throw new RangeError('TOTP period is outside the allowed range');
  }
}

/**
 * @param {number | bigint} value
 * @returns {bigint}
 */
function normalizeCounter(value) {
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new RangeError('HOTP counter is invalid');
    }
    return BigInt(value);
  }
  if (typeof value !== 'bigint' || value < 0n || value > MAX_UINT64) {
    throw new RangeError('HOTP counter is invalid');
  }
  return value;
}

/**
 * @param {unknown} userId
 * @returns {Buffer}
 */
function encodeStableUserId(userId) {
  if (typeof userId !== 'string' || userId.length === 0 || userId.length > 128) {
    throw new TypeError('userId must be a stable non-empty identifier');
  }
  if (!/^[\x21-\x7e]+$/.test(userId)) {
    throw new TypeError('userId must use canonical printable ASCII');
  }
  return Buffer.from(userId, 'ascii');
}
