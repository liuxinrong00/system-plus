/**
 * Returns an owned Buffer copy of byte-oriented input.
 *
 * @param {Uint8Array | ArrayBuffer} value
 * @param {string} name
 * @param {{ minLength?: number, maxLength?: number }} [limits]
 * @returns {Buffer}
 */
export function copyBytes(value, name, limits = {}) {
  const { minLength = 0, maxLength = Number.MAX_SAFE_INTEGER } = limits;
  let bytes;
  if (value instanceof Uint8Array) {
    bytes = Buffer.from(value);
  } else if (value instanceof ArrayBuffer) {
    bytes = Buffer.from(new Uint8Array(value));
  } else {
    throw new TypeError(`${name} must be a byte array`);
  }

  if (bytes.byteLength < minLength || bytes.byteLength > maxLength) {
    bytes.fill(0);
    throw new RangeError(`${name} length is outside the allowed range`);
  }
  return bytes;
}

/**
 * @param {Uint8Array} value
 * @returns {string}
 */
export function encodeBase64Url(value) {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError('value must be a byte array');
  }
  return Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString('base64url');
}

/**
 * Strictly decodes canonical, unpadded Base64url text.
 *
 * @param {string} value
 * @param {string} name
 * @param {{ exactLength?: number, minLength?: number, maxLength?: number }} [limits]
 * @returns {Buffer}
 */
export function decodeBase64Url(value, name, limits = {}) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TypeError(`${name} must be non-empty Base64url text`);
  }
  if (!/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) {
    throw new TypeError(`${name} must be canonical unpadded Base64url text`);
  }

  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) {
    bytes.fill(0);
    throw new TypeError(`${name} must be canonical unpadded Base64url text`);
  }

  const { exactLength, minLength = 0, maxLength = Number.MAX_SAFE_INTEGER } = limits;
  const invalidLength = exactLength === undefined
    ? bytes.byteLength < minLength || bytes.byteLength > maxLength
    : bytes.byteLength !== exactLength;
  if (invalidLength) {
    bytes.fill(0);
    throw new RangeError(`${name} length is outside the allowed range`);
  }
  return bytes;
}

/**
 * @param {unknown} value
 * @param {string} name
 * @returns {number}
 */
export function assertEpochMilliseconds(value, name) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`${name} must be UTC epoch milliseconds`);
  }
  return value;
}

/**
 * Best-effort overwrite of application-owned bytes.
 *
 * @param {Uint8Array} value
 */
export function wipeBytes(value) {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError('value must be a byte array');
  }
  value.fill(0);
}
