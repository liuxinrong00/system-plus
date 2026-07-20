import { HttpProblem } from './problem.mjs';

const COOKIE_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const COOKIE_VALUE = /^[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]*$/;

/**
 * Parses a Cookie header without URL decoding. Duplicate names fail closed so
 * an attacker cannot make the proxy and application select different tokens.
 *
 * @param {string | undefined} header
 * @returns {Readonly<Record<string, string>>}
 */
export function parseCookies(header) {
  const result = Object.create(null);
  if (header === undefined || header === '') return Object.freeze(result);
  if (typeof header !== 'string' || header.length > 8192 || /[\r\n\0]/.test(header)) {
    throw new HttpProblem(400, 'INVALID_COOKIE', 'The Cookie header is invalid.');
  }

  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator <= 0) {
      throw new HttpProblem(400, 'INVALID_COOKIE', 'The Cookie header is invalid.');
    }
    const name = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    if (!COOKIE_NAME.test(name) || !COOKIE_VALUE.test(value)) {
      throw new HttpProblem(400, 'INVALID_COOKIE', 'The Cookie header is invalid.');
    }
    if (Object.hasOwn(result, name)) {
      throw new HttpProblem(400, 'DUPLICATE_COOKIE', 'Duplicate cookie names are not accepted.');
    }
    result[name] = value;
  }
  return Object.freeze(result);
}

/**
 * Serializes an opaque cookie. Values are not encoded because session tokens
 * are required to already use the cookie-safe alphabet.
 *
 * @param {string} name
 * @param {string} value
 * @param {{httpOnly?: boolean, secure?: boolean, sameSite?: 'Strict'|'Lax'|'None', path?: string, maxAge?: number, expires?: Date}} [options]
 * @returns {string}
 */
export function serializeCookie(name, value, options = {}) {
  if (!COOKIE_NAME.test(name)) throw new TypeError('cookie name is invalid');
  if (typeof value !== 'string' || !COOKIE_VALUE.test(value)) throw new TypeError('cookie value is invalid');

  const parts = [`${name}=${value}`];
  const path = options.path ?? '/';
  if (typeof path !== 'string' || !path.startsWith('/') || /[;\r\n\0]/.test(path)) {
    throw new TypeError('cookie path is invalid');
  }
  parts.push(`Path=${path}`);

  if (options.maxAge !== undefined) {
    if (!Number.isSafeInteger(options.maxAge)) throw new TypeError('cookie maxAge must be an integer');
    parts.push(`Max-Age=${options.maxAge}`);
  }
  if (options.expires !== undefined) {
    if (!(options.expires instanceof Date) || Number.isNaN(options.expires.getTime())) {
      throw new TypeError('cookie expires must be a valid Date');
    }
    parts.push(`Expires=${options.expires.toUTCString()}`);
  }
  if (options.httpOnly !== false) parts.push('HttpOnly');
  if (options.secure === true) parts.push('Secure');

  const sameSite = options.sameSite ?? 'Strict';
  if (!['Strict', 'Lax', 'None'].includes(sameSite)) throw new TypeError('cookie sameSite is invalid');
  if (sameSite === 'None' && options.secure !== true) throw new TypeError('SameSite=None requires Secure');
  parts.push(`SameSite=${sameSite}`);
  return parts.join('; ');
}

/** @param {string} name @param {{secure?: boolean}} [options] */
export function clearCookie(name, options = {}) {
  return serializeCookie(name, '', {
    httpOnly: true,
    secure: options.secure === true,
    sameSite: 'Strict',
    path: '/',
    maxAge: 0,
    expires: new Date(0),
  });
}
