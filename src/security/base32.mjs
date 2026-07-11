const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const DECODE = new Map([...ALPHABET].map((character, index) => [character, index]));

/**
 * Encodes RFC 4648 Base32 without padding by default.
 *
 * @param {Uint8Array} input
 * @param {{ padding?: boolean }} [options]
 * @returns {string}
 */
export function encodeBase32(input, options = {}) {
  if (!(input instanceof Uint8Array)) {
    throw new TypeError('Base32 input must be a byte array');
  }
  const { padding = false } = options;
  if (typeof padding !== 'boolean') {
    throw new TypeError('padding must be a boolean');
  }

  let accumulator = 0;
  let bits = 0;
  let output = '';
  for (const byte of input) {
    accumulator = (accumulator << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += ALPHABET[(accumulator >>> bits) & 31];
      accumulator &= (1 << bits) - 1;
    }
  }
  if (bits > 0) {
    output += ALPHABET[(accumulator << (5 - bits)) & 31];
  }
  if (padding) {
    output = output.padEnd(Math.ceil(output.length / 8) * 8, '=');
  }
  return output;
}

/**
 * Strictly decodes canonical RFC 4648 Base32. Lowercase input is accepted;
 * whitespace and non-zero unused bits are rejected.
 *
 * @param {string} input
 * @returns {Buffer}
 */
export function decodeBase32(input) {
  if (typeof input !== 'string' || input.length === 0) {
    throw new TypeError('Base32 input must be non-empty text');
  }
  if (/\s/.test(input)) {
    throw new TypeError('Base32 input must not contain whitespace');
  }

  const firstPadding = input.indexOf('=');
  const unpadded = (firstPadding === -1 ? input : input.slice(0, firstPadding)).toUpperCase();
  const padding = firstPadding === -1 ? '' : input.slice(firstPadding);
  if (padding && !/^=+$/.test(padding)) {
    throw new TypeError('Base32 padding is malformed');
  }
  if (firstPadding !== -1 && input.length % 8 !== 0) {
    throw new TypeError('Padded Base32 length must be a multiple of eight');
  }
  if (unpadded.length === 0 || !/^[A-Z2-7]+$/.test(unpadded)) {
    throw new TypeError('Base32 input contains an invalid character');
  }

  const remainder = unpadded.length % 8;
  if (![0, 2, 4, 5, 7].includes(remainder)) {
    throw new TypeError('Base32 input has an invalid encoded length');
  }
  const expectedPadding = remainder === 0 ? 0 : 8 - remainder;
  if (padding && padding.length !== expectedPadding) {
    throw new TypeError('Base32 input has non-canonical padding');
  }

  const output = Buffer.alloc(Math.floor((unpadded.length * 5) / 8));
  let accumulator = 0;
  let bits = 0;
  let offset = 0;
  for (const character of unpadded) {
    const value = DECODE.get(character);
    accumulator = (accumulator << 5) | value;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      output[offset] = (accumulator >>> bits) & 0xff;
      offset += 1;
      accumulator &= (1 << bits) - 1;
    }
  }
  if (bits > 0 && accumulator !== 0) {
    output.fill(0);
    throw new TypeError('Base32 input has non-zero unused bits');
  }

  const canonical = encodeBase32(output);
  if (canonical !== unpadded) {
    output.fill(0);
    throw new TypeError('Base32 input is not canonical');
  }
  return output;
}
