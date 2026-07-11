import { createHash, timingSafeEqual } from 'node:crypto';

/**
 * Compares byte sequences without an early exit. The input lengths are not
 * treated as secret; callers comparing credentials should use fixed-size
 * digests or tokens.
 *
 * @param {Uint8Array} left
 * @param {Uint8Array} right
 * @returns {boolean}
 */
export function constantTimeEqualBytes(left, right) {
  if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array)) {
    throw new TypeError('constant-time comparison requires byte arrays');
  }

  if (left.byteLength === right.byteLength) {
    return timingSafeEqual(
      Buffer.from(left.buffer, left.byteOffset, left.byteLength),
      Buffer.from(right.buffer, right.byteOffset, right.byteLength),
    );
  }

  // Always perform a fixed-size comparison so a length mismatch does not skip
  // the cryptographic operation. Hashing is also safe for unusually sized
  // attacker-controlled values because it does not allocate to their length.
  const leftDigest = createHash('sha256').update(left).digest();
  const rightDigest = createHash('sha256').update(right).digest();
  const equalDigest = timingSafeEqual(leftDigest, rightDigest);
  leftDigest.fill(0);
  rightDigest.fill(0);
  return equalDigest && left.byteLength === right.byteLength;
}

/**
 * Compares UTF-8 text without an early exit.
 *
 * @param {string} left
 * @param {string} right
 * @returns {boolean}
 */
export function constantTimeEqualText(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') {
    throw new TypeError('constant-time text comparison requires strings');
  }

  const leftBytes = Buffer.from(left, 'utf8');
  const rightBytes = Buffer.from(right, 'utf8');
  try {
    return constantTimeEqualBytes(leftBytes, rightBytes);
  } finally {
    leftBytes.fill(0);
    rightBytes.fill(0);
  }
}
