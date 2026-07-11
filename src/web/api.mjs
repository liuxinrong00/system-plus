import { ContractError, parseProblemDocument, parseSuccessEnvelope } from './contracts.mjs';
import { classifyHttpProblem, safeApiPath } from './state.mjs';

const MAX_RESPONSE_CHARACTERS = 1_048_576;
const MAX_CREDENTIAL_BYTES = 32_768;
const SAFE_HEADER_VALUE = /^[\u0020-\u007e]{1,512}$/;

export class ApiProblem extends Error {
  /**
   * @param {{status: number, code?: string, title?: string, message?: string, requestId?: string, retryAfterMs?: number | null, fieldErrors?: Array<{field: string, message: string}>, cause?: unknown}} detail
   */
  constructor(detail) {
    const presentation = classifyHttpProblem(detail.status, detail.code);
    super(detail.message || presentation.message, detail.cause ? { cause: detail.cause } : undefined);
    this.name = 'ApiProblem';
    this.status = detail.status;
    this.code = detail.code || 'REQUEST_FAILED';
    this.title = detail.title || presentation.title;
    this.safeMessage = detail.message || presentation.message;
    this.requestId = detail.requestId || '';
    this.retryAfterMs = detail.retryAfterMs ?? null;
    this.fieldErrors = detail.fieldErrors ?? [];
    this.presentation = presentation;
  }
}

/** @param {unknown} value @returns {value is ApiProblem} */
export function isApiProblem(value) {
  return value instanceof ApiProblem;
}

/** @param {unknown} error @returns {ApiProblem} */
export function asApiProblem(error) {
  if (error instanceof ApiProblem) return error;
  if (error instanceof ContractError) {
    return new ApiProblem({
      status: 502,
      code: 'INVALID_RESPONSE',
      title: 'Invalid service response',
      message: 'System Plus returned data that did not match the safe console contract. No change has been assumed.',
      cause: error,
    });
  }
  return new ApiProblem({
    status: 0,
    code: 'NETWORK_UNAVAILABLE',
    title: 'Connection unavailable',
    message: 'The console could not reach System Plus. No change has been assumed.',
    cause: error,
  });
}

/** @param {unknown} value @param {string} name @returns {string | undefined} */
function safeHeader(value, name) {
  if (value === undefined || value === null || value === '') return undefined;
  if (typeof value !== 'string' || !SAFE_HEADER_VALUE.test(value)) {
    throw new TypeError(`${name} must be a bounded printable value.`);
  }
  return value;
}

/** @param {Response} response */
async function readResponseValue(response) {
  const declaredLength = Number(response.headers.get('content-length'));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_CHARACTERS) {
    throw new ContractError('API response exceeds the console size limit.');
  }
  const text = await response.text();
  if (text.length > MAX_RESPONSE_CHARACTERS) throw new ContractError('API response exceeds the console size limit.');
  if (!text) return null;
  const contentType = response.headers.get('content-type')?.toLowerCase() ?? '';
  if (!contentType.includes('application/json') && !contentType.includes('application/problem+json')) {
    throw new ContractError('API response is not JSON.');
  }
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new ContractError('API response contains invalid JSON.', { cause: error });
  }
}

/** @param {Response} response */
async function decodeResponse(response) {
  let value;
  try {
    value = await readResponseValue(response);
  } catch (error) {
    throw asApiProblem(error);
  }

  if (!response.ok) {
    const detail = parseProblemDocument(value, response.status);
    const retryAfterHeader = response.headers.get('retry-after');
    const retrySeconds = retryAfterHeader && /^\d+$/.test(retryAfterHeader) ? Number(retryAfterHeader) : null;
    throw new ApiProblem({
      ...detail,
      retryAfterMs: detail.retryAfterMs ?? (retrySeconds === null ? null : retrySeconds * 1_000),
    });
  }

  try {
    const envelope = parseSuccessEnvelope(value);
    return {
      ...envelope,
      status: response.status,
      etag: response.headers.get('etag') ?? '',
    };
  } catch (error) {
    throw asApiProblem(error);
  }
}

/**
 * Create the sole same-origin API boundary. CSRF remains in this closure only;
 * it is never written to DOM attributes, URLs, or browser storage.
 * @param {{fetchImpl?: typeof fetch, origin?: string}} options
 */
export function createApiClient(options = {}) {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const origin = options.origin ?? globalThis.location?.origin;
  if (typeof fetchImpl !== 'function') throw new TypeError('A fetch implementation is required.');
  if (typeof origin !== 'string' || !/^https?:\/\//.test(origin)) throw new TypeError('A valid console origin is required.');

  let csrfToken = '';

  /** @param {unknown} value */
  function setCsrfToken(value) {
    if (typeof value !== 'string' || value.length < 16 || value.length > 512 || !SAFE_HEADER_VALUE.test(value)) {
      throw new ContractError('Session CSRF token is invalid.');
    }
    csrfToken = value;
  }

  function clearCsrfToken() {
    csrfToken = '';
  }

  /** @param {string} path */
  function toUrl(path) {
    const safePath = safeApiPath(path);
    if (!safePath) throw new TypeError('Only versioned same-origin API paths are permitted.');
    return new URL(safePath, origin).href;
  }

  /**
   * @param {string} path
   * @param {{method?: 'GET'|'POST', body?: unknown, etag?: string, idempotencyKey?: string, reauthTicket?: string, signal?: AbortSignal}} options
   */
  function requestJson(path, options = {}) {
    const method = options.method ?? 'GET';
    if (method !== 'GET' && method !== 'POST') return Promise.reject(new TypeError('Unsupported API method.'));

    /** @type {Record<string, string>} */
    const headers = { Accept: 'application/json, application/problem+json' };
    let body;
    try {
      if (method === 'POST') {
        headers['Content-Type'] = 'application/json';
        body = JSON.stringify(options.body ?? {});
        if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
      }
      const etag = safeHeader(options.etag, 'ETag');
      const idempotencyKey = safeHeader(options.idempotencyKey, 'Idempotency key');
      const reauthTicket = safeHeader(options.reauthTicket, 'Reauthentication ticket');
      if (etag) headers['If-Match'] = etag;
      if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;
      if (reauthTicket) headers['X-Reauth-Ticket'] = reauthTicket;

      const pending = fetchImpl(toUrl(path), {
        method,
        headers,
        body,
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        signal: options.signal,
      });
      return Promise.resolve(pending).then(decodeResponse, (error) => { throw asApiProblem(error); }).catch((error) => {
        const problem = asApiProblem(error);
        if (problem.status === 401) clearCsrfToken();
        throw problem;
      });
    } catch (error) {
      return Promise.reject(asApiProblem(error));
    }
  }

  /**
   * Start a raw-byte credential request synchronously and return its response
   * promise. Callers can clear the input/string/byte view immediately after
   * this function returns, before any response continuation runs.
   * @param {string} path
   * @param {Uint8Array} bytes
   * @param {{etag: string, idempotencyKey: string, reauthTicket: string, signal?: AbortSignal}} options
   */
  function requestRawCredential(path, bytes, options) {
    if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > MAX_CREDENTIAL_BYTES) {
      return Promise.reject(new TypeError('Credential bytes are outside the accepted size range.'));
    }

    try {
      const etag = safeHeader(options.etag, 'ETag');
      const idempotencyKey = safeHeader(options.idempotencyKey, 'Idempotency key');
      const reauthTicket = safeHeader(options.reauthTicket, 'Reauthentication ticket');
      if (!csrfToken || !etag || !idempotencyKey || !reauthTicket) {
        throw new TypeError('Credential handoff requires CSRF, version, idempotency, and reauthentication proofs.');
      }
      const pending = fetchImpl(toUrl(path), {
        method: 'POST',
        headers: {
          Accept: 'application/json, application/problem+json',
          'Content-Type': 'application/octet-stream',
          'X-CSRF-Token': csrfToken,
          'If-Match': etag,
          'Idempotency-Key': idempotencyKey,
          'X-Reauth-Ticket': reauthTicket,
        },
        body: bytes,
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        signal: options.signal,
      });
      return Promise.resolve(pending).then(decodeResponse, (error) => { throw asApiProblem(error); }).catch((error) => {
        const problem = asApiProblem(error);
        if (problem.status === 401) clearCsrfToken();
        throw problem;
      });
    } catch (error) {
      return Promise.reject(asApiProblem(error));
    }
  }

  return Object.freeze({ requestJson, requestRawCredential, setCsrfToken, clearCsrfToken });
}
