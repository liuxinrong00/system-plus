import { createHash, createHmac, randomUUID } from 'node:crypto';

export class SafeError extends Error {
  constructor(code, message, status = 422) {
    super(message);
    this.name = 'SafeError';
    this.code = code;
    this.status = status;
    this.safe = true;
  }
}

export function assertRecord(value, label, allowedKeys) {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
    throw new SafeError('VALIDATION_ERROR', `${label} must be an object`);
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  for (const key of Object.keys(descriptors)) {
    if (!allowedKeys.includes(key) || !Object.hasOwn(descriptors[key], 'value')) throw new SafeError('VALIDATION_ERROR', `${label} has unsupported fields`);
  }
  return value;
}

export function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new SafeError('VALIDATION_ERROR', 'Non-finite values are not allowed');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object' && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  throw new SafeError('VALIDATION_ERROR', 'Unsupported canonical value');
}

export function sha256(value) { return createHash('sha256').update(typeof value === 'string' ? value : canonicalJson(value), 'utf8').digest('hex'); }
export function hmacSha256(key, value) { return createHmac('sha256', key).update(value instanceof Uint8Array ? value : (typeof value === 'string' ? value : canonicalJson(value)), value instanceof Uint8Array ? undefined : 'utf8').digest('hex'); }
export function newId() { return randomUUID(); }
export function nowMs(clock = Date) { return clock.now(); }
export function requireString(value, field, max = 512) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max || /[\u0000-\u001f\u007f]/.test(value)) throw new SafeError('VALIDATION_ERROR', `${field} is invalid`);
  return value;
}
export function requireBoolean(value, field) { if (typeof value !== 'boolean') throw new SafeError('VALIDATION_ERROR', `${field} must be boolean`); return value; }
export function requireInteger(value, field, min = 0, max = Number.MAX_SAFE_INTEGER) { if (!Number.isSafeInteger(value) || value < min || value > max) throw new SafeError('VALIDATION_ERROR', `${field} is invalid`); return value; }
export function safeText(value, max = 240) { return typeof value === 'string' ? value.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : ''; }
