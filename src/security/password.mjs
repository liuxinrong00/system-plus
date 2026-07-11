import { randomBytes, scrypt } from 'node:crypto';
import { constantTimeEqualBytes } from './constant-time.mjs';
import { copyBytes, decodeBase64Url, encodeBase64Url } from './bytes.mjs';

export const PASSWORD_HASH_SCHEME = 'scrypt-v1';
export const MAX_PASSWORD_BYTES = 1024;
export const DEFAULT_SCRYPT_PARAMS = Object.freeze({
  N: 32_768,
  r: 8,
  p: 1,
  keyLength: 32,
});

const MIN_MEMORY_BYTES = 16 * 1024 * 1024;
const MAX_MEMORY_BYTES = 256 * 1024 * 1024;
const ALLOWED_PARAM_KEYS = Object.freeze(['N', 'keyLength', 'p', 'r']);
const RECORD_KEYS = Object.freeze(['hash', 'params', 'salt']);

/**
 * @typedef {object} ScryptParams
 * @property {number} N
 * @property {number} r
 * @property {number} p
 * @property {number} keyLength
 */

/**
 * @typedef {object} PasswordHashRecord
 * @property {string} salt Canonical unpadded Base64url.
 * @property {string} hash Canonical unpadded Base64url.
 * @property {ScryptParams} params
 */

/**
 * Validates stored scrypt parameters before they can influence memory or CPU
 * allocation. Only the persisted cryptographic parameters are accepted;
 * maxmem is derived locally and cannot be supplied by stored data.
 *
 * @param {unknown} value
 * @returns {Readonly<ScryptParams>}
 */
export function validateScryptParams(value) {
  assertPlainDataRecord(value, 'scrypt parameters', ALLOWED_PARAM_KEYS);
  const { N, r, p, keyLength } = value;
  if (!Number.isSafeInteger(N) || N < 16_384 || N > 262_144 || (N & (N - 1)) !== 0) {
    throw new RangeError('scrypt N must be an allowed power of two');
  }
  if (!Number.isSafeInteger(r) || r < 1 || r > 16) {
    throw new RangeError('scrypt r is outside the allowed range');
  }
  if (!Number.isSafeInteger(p) || p < 1 || p > 4) {
    throw new RangeError('scrypt p is outside the allowed range');
  }
  if (!Number.isSafeInteger(keyLength) || keyLength < 32 || keyLength > 64) {
    throw new RangeError('scrypt keyLength is outside the allowed range');
  }

  const memoryBytes = 128 * N * r;
  if (memoryBytes < MIN_MEMORY_BYTES || memoryBytes > MAX_MEMORY_BYTES) {
    throw new RangeError('scrypt memory cost is outside the allowed range');
  }
  return Object.freeze({ N, r, p, keyLength });
}

/**
 * Hashes a non-empty password using a fresh 128-bit salt unless a test or
 * migration supplies an explicit salt. The returned object maps directly to
 * password_salt, password_hash, and scrypt_params_json.
 *
 * @param {string | Uint8Array} password
 * @param {{ params?: unknown, salt?: Uint8Array }} [options]
 * @returns {Promise<Readonly<PasswordHashRecord>>}
 */
export async function hashPassword(password, options = {}) {
  assertPlainDataRecord(options, 'password hash options', ['params', 'salt'], true);
  const params = validateScryptParams(options.params ?? DEFAULT_SCRYPT_PARAMS);
  const passwordBytes = copyPassword(password);
  const salt = options.salt === undefined
    ? randomBytes(16)
    : copyBytes(options.salt, 'password salt', { minLength: 16, maxLength: 64 });

  try {
    const derived = await deriveScrypt(passwordBytes, salt, params);
    try {
      return Object.freeze({
        salt: encodeBase64Url(salt),
        hash: encodeBase64Url(derived),
        params,
      });
    } finally {
      derived.fill(0);
    }
  } finally {
    passwordBytes.fill(0);
    salt.fill(0);
  }
}

/**
 * Verifies a password against a validated stored record. Malformed records are
 * rejected before scrypt is invoked rather than being allowed to select
 * attacker-controlled resource costs.
 *
 * @param {string | Uint8Array} password
 * @param {unknown} record
 * @returns {Promise<boolean>}
 */
export async function verifyPassword(password, record) {
  const validated = validatePasswordHashRecord(record);
  const passwordBytes = copyPassword(password);
  const salt = decodeBase64Url(validated.salt, 'password salt', { minLength: 16, maxLength: 64 });
  const expected = decodeBase64Url(validated.hash, 'password hash', {
    exactLength: validated.params.keyLength,
  });

  try {
    const actual = await deriveScrypt(passwordBytes, salt, validated.params);
    try {
      return constantTimeEqualBytes(actual, expected);
    } finally {
      actual.fill(0);
    }
  } finally {
    passwordBytes.fill(0);
    salt.fill(0);
    expected.fill(0);
  }
}

/**
 * @param {unknown} record
 * @returns {Readonly<PasswordHashRecord>}
 */
export function validatePasswordHashRecord(record) {
  assertPlainDataRecord(record, 'password hash record', RECORD_KEYS);
  const params = validateScryptParams(record.params);
  const salt = decodeBase64Url(record.salt, 'password salt', { minLength: 16, maxLength: 64 });
  const hash = decodeBase64Url(record.hash, 'password hash', { exactLength: params.keyLength });
  salt.fill(0);
  hash.fill(0);
  return Object.freeze({ salt: record.salt, hash: record.hash, params });
}

/**
 * @param {unknown} record
 * @param {unknown} [desired]
 * @returns {boolean}
 */
export function passwordHashNeedsUpgrade(record, desired = DEFAULT_SCRYPT_PARAMS) {
  const current = validatePasswordHashRecord(record).params;
  const target = validateScryptParams(desired);
  return current.N !== target.N
    || current.r !== target.r
    || current.p !== target.p
    || current.keyLength !== target.keyLength;
}

/**
 * @param {string | Uint8Array} password
 * @returns {Buffer}
 */
function copyPassword(password) {
  let bytes;
  if (typeof password === 'string') {
    bytes = Buffer.from(password, 'utf8');
  } else if (password instanceof Uint8Array) {
    bytes = Buffer.from(password);
  } else {
    throw new TypeError('password must be text or a byte array');
  }
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_PASSWORD_BYTES) {
    bytes.fill(0);
    throw new RangeError('password byte length is outside the allowed range');
  }
  return bytes;
}

/**
 * @param {Buffer} password
 * @param {Buffer} salt
 * @param {Readonly<ScryptParams>} params
 * @returns {Promise<Buffer>}
 */
function deriveScrypt(password, salt, params) {
  const memoryBytes = 128 * params.N * params.r;
  const maxmem = memoryBytes + Math.max(8 * 1024 * 1024, 128 * params.r * params.p + 1024);
  return new Promise((resolve, reject) => {
    scrypt(password, salt, params.keyLength, {
      N: params.N,
      r: params.r,
      p: params.p,
      maxmem,
    }, (error, derivedKey) => {
      if (error) {
        reject(error);
        return;
      }
      resolve(derivedKey);
    });
  });
}

/**
 * Reads only own enumerable data properties and enforces an exact key set.
 *
 * @param {unknown} value
 * @param {string} name
 * @param {readonly string[]} allowedKeys
 * @param {boolean} [optionalKeys]
 */
function assertPlainDataRecord(value, name, allowedKeys, optionalKeys = false) {
  if (value === null || typeof value !== 'object') {
    throw new TypeError(`${name} must be a plain object`);
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError(`${name} must be a plain object`);
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const keys = Object.keys(descriptors).filter((key) => descriptors[key].enumerable).sort();
  const expected = [...allowedKeys].sort();
  if (keys.some((key) => !expected.includes(key)) || (!optionalKeys && keys.length !== expected.length)) {
    throw new TypeError(`${name} has unknown or missing fields`);
  }
  for (const key of keys) {
    if (!('value' in descriptors[key])) {
      throw new TypeError(`${name} must not contain accessors`);
    }
  }
}
