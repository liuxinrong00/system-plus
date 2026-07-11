import { createHash, randomBytes } from 'node:crypto';
import { constantTimeEqualBytes } from './constant-time.mjs';
import { copyBytes, decodeBase64Url, encodeBase64Url } from './bytes.mjs';

export const OPAQUE_TOKEN_BYTES = 32;
export const OPAQUE_TOKEN_PURPOSE = Object.freeze({
  SESSION: 'session',
  CSRF: 'csrf',
  REAUTH: 'reauth',
});

const PURPOSES = new Set(Object.values(OPAQUE_TOKEN_PURPOSE));

/**
 * Issues a 256-bit opaque token and its purpose-separated SHA-256 storage hash.
 * Only the hash belongs in persistence.
 *
 * @param {'session' | 'csrf' | 'reauth'} purpose
 * @param {{ randomBytesFn?: (size: number) => Uint8Array }} [options]
 * @returns {Readonly<{ token: string, tokenHash: string }>}
 */
export function issueOpaqueToken(purpose, options = {}) {
  validatePurpose(purpose);
  if (options === null || typeof options !== 'object') {
    throw new TypeError('opaque token options must be an object');
  }
  const randomBytesFn = options.randomBytesFn ?? randomBytes;
  if (typeof randomBytesFn !== 'function') {
    throw new TypeError('randomBytesFn must be a function');
  }

  const generated = randomBytesFn(OPAQUE_TOKEN_BYTES);
  const bytes = copyBytes(generated, 'generated opaque token', {
    minLength: OPAQUE_TOKEN_BYTES,
    maxLength: OPAQUE_TOKEN_BYTES,
  });
  try {
    const token = encodeBase64Url(bytes);
    return Object.freeze({ token, tokenHash: hashOpaqueToken(token, purpose) });
  } finally {
    bytes.fill(0);
    if (generated instanceof Uint8Array) {
      generated.fill(0);
    }
  }
}

/**
 * @param {string} token
 * @param {'session' | 'csrf' | 'reauth'} purpose
 * @returns {string} Canonical unpadded Base64url SHA-256 digest.
 */
export function hashOpaqueToken(token, purpose) {
  validatePurpose(purpose);
  const tokenBytes = decodeBase64Url(token, `${purpose} token`, { exactLength: OPAQUE_TOKEN_BYTES });
  const domain = Buffer.from(`system-plus:opaque-token:v1:${purpose}\0`, 'ascii');
  try {
    return createHash('sha256').update(domain).update(tokenBytes).digest('base64url');
  } finally {
    domain.fill(0);
    tokenBytes.fill(0);
  }
}

/**
 * @param {string} token
 * @param {string} expectedHash
 * @param {'session' | 'csrf' | 'reauth'} purpose
 * @returns {boolean}
 */
export function verifyOpaqueTokenHash(token, expectedHash, purpose) {
  let actualBytes;
  let expectedBytes;
  try {
    const actualHash = hashOpaqueToken(token, purpose);
    actualBytes = decodeBase64Url(actualHash, 'computed token hash', { exactLength: 32 });
    expectedBytes = decodeBase64Url(expectedHash, 'stored token hash', { exactLength: 32 });
    return constantTimeEqualBytes(actualBytes, expectedBytes);
  } catch (error) {
    if (error instanceof TypeError || error instanceof RangeError) {
      return false;
    }
    throw error;
  } finally {
    actualBytes?.fill(0);
    expectedBytes?.fill(0);
  }
}

/** @param {unknown} purpose */
function validatePurpose(purpose) {
  if (typeof purpose !== 'string' || !PURPOSES.has(purpose)) {
    throw new TypeError('opaque token purpose is invalid');
  }
}
