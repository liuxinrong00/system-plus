import { HttpProblem } from './problem.mjs';

export const DEFAULT_JSON_LIMIT = 64 * 1024;
export const APPLY_CREDENTIAL_LIMIT = 8 * 1024;

const FORBIDDEN_KEYS = new Set(['__proto__', 'prototype', 'constructor']);
const DECIMAL = /^(?:0|[1-9][0-9]*)$/;

/**
 * Reads a request into one owned buffer. Sensitive callers receive the owned
 * allocation and must clear it; all error paths clear it inside this function.
 *
 * @param {import('node:http').IncomingMessage} request
 * @param {{limit: number, mediaType: string, allowUtf8Charset?: boolean, requireNonEmpty?: boolean, sensitive?: boolean}} options
 * @returns {Promise<Buffer>}
 */
export async function readBoundedBytes(request, options) {
  const limit = normalizeLimit(options.limit);
  assertContentEncoding(request);
  assertMediaType(request, options.mediaType, options.allowUtf8Charset === true);
  const declaredLength = parseContentLength(request);
  if (declaredLength !== null && declaredLength > limit) {
    throw new HttpProblem(413, 'BODY_TOO_LARGE', `The request body exceeds the ${limit}-byte limit.`);
  }
  if (options.requireNonEmpty === true && declaredLength === 0) {
    throw new HttpProblem(400, 'BODY_REQUIRED', 'A request body is required.');
  }

  // Chunked bodies do not reveal a useful allocation size. Allocate the hard
  // bound once so the credential path never creates uncleared concatenations.
  const capacity = declaredLength ?? limit;
  const owned = Buffer.allocUnsafe(Math.max(capacity, 1));
  let offset = 0;
  let returned = false;
  try {
    for await (const chunk of request) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (offset + bytes.byteLength > limit || offset + bytes.byteLength > owned.byteLength) {
        throw new HttpProblem(413, 'BODY_TOO_LARGE', `The request body exceeds the ${limit}-byte limit.`);
      }
      bytes.copy(owned, offset);
      offset += bytes.byteLength;
    }
    if (request.aborted) {
      throw new HttpProblem(400, 'REQUEST_ABORTED', 'The request body was not received completely.');
    }
    if (declaredLength !== null && offset !== declaredLength) {
      throw new HttpProblem(400, 'INCOMPLETE_BODY', 'The request body was not received completely.');
    }
    if (options.requireNonEmpty === true && offset === 0) {
      throw new HttpProblem(400, 'BODY_REQUIRED', 'A request body is required.');
    }
    returned = true;
    return owned.subarray(0, offset);
  } finally {
    if (!returned || options.sensitive !== true) owned.fill(0);
  }
}

/**
 * Reads and parses bounded JSON, then enforces structural limits before the
 * value reaches a service or domain parser.
 *
 * @param {import('node:http').IncomingMessage} request
 * @param {{limit?: number, maxDepth?: number, maxStringLength?: number, maxArrayLength?: number, maxObjectKeys?: number, maxNodes?: number, requireObject?: boolean}} [options]
 * @returns {Promise<unknown>}
 */
export async function readJson(request, options = {}) {
  const bytes = await readBoundedBytes(request, {
    limit: options.limit ?? DEFAULT_JSON_LIMIT,
    mediaType: 'application/json',
    allowUtf8Charset: true,
    requireNonEmpty: true,
    sensitive: false,
  });

  let value;
  try {
    const text = bytes.toString('utf8');
    // A round trip catches replacement characters from malformed UTF-8. JSON
    // is Unicode text and this service accepts UTF-8 only.
    if (Buffer.byteLength(text, 'utf8') !== bytes.byteLength || text.includes('\uFFFD')) {
      throw new HttpProblem(400, 'INVALID_UTF8', 'The JSON body must be valid UTF-8.');
    }
    try {
      value = JSON.parse(text);
    } catch {
      throw new HttpProblem(400, 'INVALID_JSON', 'The request body is not valid JSON.');
    }
  } finally {
    bytes.fill(0);
  }

  assertJsonShape(value, {
    maxDepth: options.maxDepth ?? 16,
    maxStringLength: options.maxStringLength ?? 4096,
    maxArrayLength: options.maxArrayLength ?? 256,
    maxObjectKeys: options.maxObjectKeys ?? 128,
    maxNodes: options.maxNodes ?? 2048,
  });
  if (options.requireObject !== false && (!value || typeof value !== 'object' || Array.isArray(value))) {
    throw new HttpProblem(422, 'JSON_OBJECT_REQUIRED', 'The JSON body must be an object.');
  }
  return value;
}

/**
 * Reads the one-time apply credential. The returned buffer is owned by the
 * caller and must be overwritten in a finally block.
 *
 * @param {import('node:http').IncomingMessage} request
 * @param {number} [limit]
 */
export function readApplyCredential(request, limit = APPLY_CREDENTIAL_LIMIT) {
  return readBoundedBytes(request, {
    limit,
    mediaType: 'application/octet-stream',
    allowUtf8Charset: false,
    requireNonEmpty: true,
    sensitive: true,
  });
}

/**
 * Rejects unknown top-level fields. Domain-specific nested validation remains
 * owned by the receiving service.
 *
 * @param {unknown} value
 * @param {readonly string[]} allowedKeys
 * @param {readonly string[]} [requiredKeys]
 */
export function assertExactObject(value, allowedKeys, requiredKeys = []) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new HttpProblem(422, 'JSON_OBJECT_REQUIRED', 'The JSON body must be an object.');
  }
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new HttpProblem(422, 'UNKNOWN_FIELD', `The field "${safeFieldName(key)}" is not accepted.`, {
        errors: [{ field: safeFieldName(key), code: 'UNKNOWN_FIELD', message: 'This field is not accepted.' }],
      });
    }
  }
  for (const key of requiredKeys) {
    if (!Object.hasOwn(value, key)) {
      throw new HttpProblem(422, 'MISSING_FIELD', `The field "${key}" is required.`, {
        errors: [{ field: key, code: 'MISSING_FIELD', message: 'This field is required.' }],
      });
    }
  }
  return value;
}

function assertJsonShape(root, limits) {
  const stack = [{ value: root, depth: 0 }];
  let nodes = 0;
  while (stack.length > 0) {
    const { value, depth } = stack.pop();
    nodes += 1;
    if (nodes > limits.maxNodes) throw structureLimit('JSON_NODES_LIMIT', 'The JSON body has too many values.');
    if (depth > limits.maxDepth) throw structureLimit('JSON_DEPTH_LIMIT', 'The JSON body is nested too deeply.');

    if (typeof value === 'string') {
      if (value.length > limits.maxStringLength) throw structureLimit('JSON_STRING_LIMIT', 'A JSON string is too long.');
      continue;
    }
    if (value === null || typeof value === 'boolean' || typeof value === 'number') continue;
    if (Array.isArray(value)) {
      if (value.length > limits.maxArrayLength) throw structureLimit('JSON_ARRAY_LIMIT', 'A JSON array has too many items.');
      for (let index = value.length - 1; index >= 0; index -= 1) stack.push({ value: value[index], depth: depth + 1 });
      continue;
    }
    if (typeof value === 'object') {
      const keys = Object.keys(value);
      if (keys.length > limits.maxObjectKeys) throw structureLimit('JSON_KEYS_LIMIT', 'A JSON object has too many fields.');
      for (let index = keys.length - 1; index >= 0; index -= 1) {
        const key = keys[index];
        if (FORBIDDEN_KEYS.has(key)) throw new HttpProblem(422, 'FORBIDDEN_FIELD', 'The JSON body contains a forbidden field name.');
        if (key.length > 128) throw structureLimit('JSON_KEY_LIMIT', 'A JSON field name is too long.');
        stack.push({ value: value[key], depth: depth + 1 });
      }
      continue;
    }
    throw new HttpProblem(422, 'INVALID_JSON_VALUE', 'The JSON body contains an unsupported value.');
  }
}

function assertMediaType(request, expected, allowUtf8Charset) {
  const values = request.headersDistinct?.['content-type'];
  if (Array.isArray(values) && values.length !== 1) {
    throw new HttpProblem(415, 'UNSUPPORTED_MEDIA_TYPE', `Content-Type must be ${expected}.`);
  }
  const header = request.headers['content-type'];
  if (typeof header !== 'string') {
    throw new HttpProblem(415, 'CONTENT_TYPE_REQUIRED', `Content-Type must be ${expected}.`);
  }
  const parts = header.split(';').map((part) => part.trim().toLowerCase());
  if (parts[0] !== expected || parts.some((part, index) => index > 0 && (!allowUtf8Charset || part !== 'charset=utf-8')) || parts.length > 2) {
    throw new HttpProblem(415, 'UNSUPPORTED_MEDIA_TYPE', `Content-Type must be ${expected}${allowUtf8Charset ? ' with optional UTF-8 charset' : ''}.`);
  }
}

function assertContentEncoding(request) {
  const value = request.headers['content-encoding'];
  if (value !== undefined && String(value).toLowerCase().trim() !== 'identity') {
    throw new HttpProblem(415, 'CONTENT_ENCODING_UNSUPPORTED', 'Compressed request bodies are not accepted.');
  }
}

function parseContentLength(request) {
  const values = request.headersDistinct?.['content-length'];
  if (Array.isArray(values) && values.length !== 1) {
    throw new HttpProblem(400, 'INVALID_CONTENT_LENGTH', 'Content-Length must appear exactly once.');
  }
  const value = request.headers['content-length'];
  if (value === undefined) return null;
  if (typeof value !== 'string' || !DECIMAL.test(value)) {
    throw new HttpProblem(400, 'INVALID_CONTENT_LENGTH', 'Content-Length is invalid.');
  }
  const length = Number(value);
  if (!Number.isSafeInteger(length)) throw new HttpProblem(413, 'BODY_TOO_LARGE', 'The request body is too large.');
  return length;
}

function normalizeLimit(limit) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1024 * 1024) {
    throw new TypeError('body limit must be a positive integer no greater than one MiB');
  }
  return limit;
}

function structureLimit(code, detail) {
  return new HttpProblem(422, code, detail);
}

function safeFieldName(value) {
  if (typeof value !== 'string') return 'field';
  const safe = value.replace(/[^A-Za-z0-9_.-]/g, '?');
  return safe.slice(0, 80) || 'field';
}
