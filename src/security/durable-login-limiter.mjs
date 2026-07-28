import { randomUUID } from 'node:crypto';
import {
  DEFAULT_LOGIN_LIMIT_POLICY,
  LOGIN_LIMIT_OUTCOME,
  LOGIN_LIMIT_STORAGE_BOUNDS,
  LOGIN_LIMIT_VALIDATION,
  validateLoginLimitPolicy,
} from './login-limiter.mjs';

const BUCKET_STORAGE_PREFIX = 'system-plus/login-limiter/bucket/v1/';
const RESERVATION_STORAGE_PREFIX = 'system-plus/login-limiter/reservation/v1/';
const OBJECT_NAME = 'system-plus-login-limiter-v1';
const MAX_REQUEST_CHARACTERS = 16_384;
const STORAGE_LIST_PAGE = 128;
const MAX_RESPONSE_CHARACTERS = 4_096;
const BUCKET_ID_PATTERN = /^(pair|network|global):[0-9a-f]{64}$/;

function nullRecord() {
  return Object.create(null);
}

function newState() {
  return { version: 1, buckets: nullRecord(), reservations: nullRecord() };
}

function record(value, name) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new TypeError(`${name} is invalid.`);
  return value;
}

function closedRecord(value, name, keys) {
  const source = record(value, name);
  const actual = Object.keys(source);
  if (actual.length !== keys.length || actual.some((key) => !keys.includes(key))) throw new TypeError(`${name} is invalid.`);
  return source;
}

function safeInteger(value, name) {
  if (!Number.isSafeInteger(value) || value < 0) throw new TypeError(`${name} is invalid.`);
  return value;
}

function checkedAdd(value, addition) {
  const result = value + addition;
  if (!Number.isSafeInteger(result)) throw new TypeError('Limiter deadline overflowed.');
  return result;
}

function decodeState(value) {
  if (value === undefined) return newState();
  const source = closedRecord(value, 'Limiter state', ['version', 'buckets', 'reservations']);
  if (source.version !== 1) throw new TypeError('Limiter state version is invalid.');
  const buckets = record(source.buckets, 'Limiter buckets');
  const reservations = record(source.reservations, 'Limiter reservations');
  const bucketEntries = Object.entries(buckets);
  const reservationEntries = Object.entries(reservations);
  if (bucketEntries.length > LOGIN_LIMIT_STORAGE_BOUNDS.maximumBuckets || reservationEntries.length > LOGIN_LIMIT_STORAGE_BOUNDS.maximumReservations) {
    throw new TypeError('Limiter state exceeds its implementation bounds.');
  }

  const expectedInFlight = nullRecord();
  for (const [reservationId, rawReservation] of reservationEntries) {
    LOGIN_LIMIT_VALIDATION.reservationId(reservationId);
    const reservation = closedRecord(rawReservation, 'Limiter reservation', ['bucketIds', 'expiresAt']);
    if (
      !Array.isArray(reservation.bucketIds)
      || reservation.bucketIds.length !== 3
      || !reservation.bucketIds[0]?.startsWith('pair:')
      || !reservation.bucketIds[1]?.startsWith('network:')
      || !reservation.bucketIds[2]?.startsWith('global:')
      || new Set(reservation.bucketIds).size !== 3
    ) {
      throw new TypeError('Limiter reservation buckets are invalid.');
    }
    for (const bucketId of reservation.bucketIds) {
      if (typeof bucketId !== 'string' || !BUCKET_ID_PATTERN.test(bucketId) || !Object.hasOwn(buckets, bucketId)) {
        throw new TypeError('Limiter reservation bucket is invalid.');
      }
      expectedInFlight[bucketId] = (expectedInFlight[bucketId] ?? 0) + 1;
    }
    safeInteger(reservation.expiresAt, 'Limiter reservation expiry');
  }

  for (const [bucketId, rawBucket] of bucketEntries) {
    if (!BUCKET_ID_PATTERN.test(bucketId)) throw new TypeError('Limiter bucket key is invalid.');
    const bucket = closedRecord(rawBucket, 'Limiter bucket', ['failures', 'windowEndsAt', 'inFlight', 'expiresAt']);
    safeInteger(bucket.failures, 'Limiter failure count');
    safeInteger(bucket.windowEndsAt, 'Limiter window expiry');
    safeInteger(bucket.inFlight, 'Limiter in-flight count');
    safeInteger(bucket.expiresAt, 'Limiter bucket expiry');
    if (bucket.inFlight !== (expectedInFlight[bucketId] ?? 0)) throw new TypeError('Limiter in-flight state is inconsistent.');
  }
  return source;
}

function removeReservation(state, reservationId) {
  const reservation = state.reservations[reservationId];
  if (!reservation) return false;
  for (const bucketId of reservation.bucketIds) {
    const bucket = state.buckets[bucketId];
    if (!bucket || bucket.inFlight < 1) throw new TypeError('Limiter reservation state is inconsistent.');
    bucket.inFlight -= 1;
  }
  delete state.reservations[reservationId];
  return true;
}

function prune(state, now) {
  for (const [reservationId, reservation] of Object.entries(state.reservations)) {
    if (reservation.expiresAt <= now) removeReservation(state, reservationId);
  }
  for (const [bucketId, bucket] of Object.entries(state.buckets)) {
    if (bucket.inFlight === 0 && bucket.expiresAt <= now) delete state.buckets[bucketId];
  }
}

function resetWindow(bucket, now, policy) {
  if (bucket.windowEndsAt <= now) {
    bucket.failures = 0;
    bucket.windowEndsAt = checkedAdd(now, policy.windowMs);
  }
}

function bucketId(dimension, key) {
  LOGIN_LIMIT_VALIDATION.hmacKey(key, `${dimension} key`);
  return `${dimension}:${key}`;
}

function materializeBuckets(state, ids, now, policy) {
  for (const id of ids) {
    let bucket = state.buckets[id];
    if (!bucket) {
      bucket = { failures:0, windowEndsAt:checkedAdd(now,policy.windowMs), inFlight:0, expiresAt:checkedAdd(now,policy.bucketTtlMs) };
      state.buckets[id] = bucket;
    } else {
      bucket.expiresAt = Math.max(bucket.expiresAt, checkedAdd(now, policy.bucketTtlMs));
    }
  }
}

function capacityRetryAfter(state, now, policy) {
  let deadline = checkedAdd(now, policy.bucketTtlMs);
  for (const reservation of Object.values(state.reservations)) deadline = Math.min(deadline, reservation.expiresAt);
  for (const bucket of Object.values(state.buckets)) {
    if (bucket.inFlight === 0) deadline = Math.min(deadline, bucket.expiresAt);
  }
  return Math.min(Math.max(deadline - now, 1), 60 * 60_000);
}

function earliestReservationExpiry(state, id, fallback) {
  let earliest = fallback;
  for (const reservation of Object.values(state.reservations)) {
    if (reservation.bucketIds.includes(id)) earliest = Math.min(earliest, reservation.expiresAt);
  }
  return earliest;
}

/**
 * Pure state transition used by the Durable Object. It persists only HMAC keys,
 * bounded counters/deadlines, and opaque reservation identifiers.
 */
export function reserveDurableLoginAttempt(stateValue, input, policyValue = DEFAULT_LOGIN_LIMIT_POLICY) {
  const policy = validateLoginLimitPolicy(policyValue);
  const now = LOGIN_LIMIT_VALIDATION.time(input.now);
  const reservationId = LOGIN_LIMIT_VALIDATION.reservationId(input.reservationId);
  const ids = [
    bucketId('pair', input.pairKey),
    bucketId('network', input.networkKey),
    bucketId('global', input.globalKey),
  ];
  const state = decodeState(stateValue);
  prune(state, now);
  if (Object.hasOwn(state.reservations, reservationId)) throw new TypeError('Limiter reservation already exists.');

  const limits = [
    [policy.pairFailureLimit, policy.pairInFlightLimit],
    [policy.networkFailureLimit, policy.networkInFlightLimit],
    [policy.globalFailureLimit, policy.globalInFlightLimit],
  ];
  let retryAfterMs = 0;
  for (let index = 0; index < ids.length; index += 1) {
    const bucket = state.buckets[ids[index]];
    if (!bucket) continue;
    resetWindow(bucket, now, policy);
    const [failureLimit, inFlightLimit] = limits[index];
    if (bucket.failures >= failureLimit) retryAfterMs = Math.max(retryAfterMs, bucket.windowEndsAt - now);
    if (bucket.inFlight >= inFlightLimit) {
      retryAfterMs = Math.max(retryAfterMs, earliestReservationExpiry(state, ids[index], checkedAdd(now, policy.reservationTtlMs)) - now);
    }
  }
  if (retryAfterMs > 0) return { state, result:{ reservationId:null, allowed:false, retryAfterMs:Math.min(retryAfterMs,60*60_000) } };

  const missing = ids.filter((id)=>!Object.hasOwn(state.buckets,id)).length;
  if (Object.keys(state.buckets).length + missing > policy.maximumBuckets || Object.keys(state.reservations).length >= policy.maximumReservations) {
    return { state, result:{ reservationId:null, allowed:false, retryAfterMs:capacityRetryAfter(state,now,policy) } };
  }
  materializeBuckets(state, ids, now, policy);
  const expiresAt = checkedAdd(now, policy.reservationTtlMs);
  for (const id of ids) state.buckets[id].inFlight += 1;
  state.reservations[reservationId] = { bucketIds:ids, expiresAt };
  return { state, result:{ reservationId, allowed:true, retryAfterMs:0 } };
}

export function finishDurableLoginAttempt(stateValue, input, policyValue = DEFAULT_LOGIN_LIMIT_POLICY) {
  const policy = validateLoginLimitPolicy(policyValue);
  const now = LOGIN_LIMIT_VALIDATION.time(input.now);
  const reservationId = LOGIN_LIMIT_VALIDATION.reservationId(input.reservationId);
  if (input.outcome !== LOGIN_LIMIT_OUTCOME.FAILURE && input.outcome !== LOGIN_LIMIT_OUTCOME.SUCCESS) throw new TypeError('Limiter outcome is invalid.');
  const state = decodeState(stateValue);
  prune(state, now);
  const reservation = state.reservations[reservationId];
  if (!reservation) return { state, result: { finished: false } };
  const ids = [...reservation.bucketIds];
  removeReservation(state, reservationId);

  if (input.outcome === LOGIN_LIMIT_OUTCOME.FAILURE) {
    for (const id of ids) {
      const bucket = state.buckets[id];
      resetWindow(bucket, now, policy);
      bucket.failures += 1;
      bucket.expiresAt = Math.max(bucket.expiresAt, checkedAdd(now, policy.bucketTtlMs));
    }
  } else {
    const pairBucket = state.buckets[ids[0]];
    pairBucket.failures = 0;
    pairBucket.windowEndsAt = checkedAdd(now, policy.windowMs);
    pairBucket.expiresAt = Math.max(pairBucket.expiresAt, checkedAdd(now, policy.bucketTtlMs));
    if (pairBucket.inFlight === 0) delete state.buckets[ids[0]];
  }
  return { state, result: { finished: true } };
}

function cloneState(state) {
  const copy = newState();
  for (const [id,bucket] of Object.entries(state.buckets)) copy.buckets[id]={...bucket};
  for (const [id,reservation] of Object.entries(state.reservations)) copy.reservations[id]={bucketIds:[...reservation.bucketIds],expiresAt:reservation.expiresAt};
  return copy;
}

async function listStoredRecords(transaction, prefix, maximum) {
  const rows=new Map();
  let startAfter;
  while(rows.size<=maximum){
    const limit=Math.min(STORAGE_LIST_PAGE,(maximum+1)-rows.size);
    const page=await transaction.list({prefix,limit,...(startAfter===undefined?{}:{startAfter})});
    if(!(page instanceof Map))throw new TypeError('Durable Object storage listing is invalid.');
    if(page.size===0)return rows;
    let lastKey=startAfter;
    for(const [key,value] of page){
      if(typeof key!=='string'||!key.startsWith(prefix)||rows.has(key))throw new TypeError('Durable Object storage listing is invalid.');
      rows.set(key,value);
      lastKey=key;
    }
    if(rows.size>maximum)throw new TypeError('Durable Object storage capacity is invalid.');
    if(page.size<limit)return rows;
    if(lastKey===startAfter)throw new TypeError('Durable Object storage pagination did not advance.');
    startAfter=lastKey;
  }
  throw new TypeError('Durable Object storage capacity is invalid.');
}

async function loadStoredState(transaction) {
  if (typeof transaction.list !== 'function' || typeof transaction.put !== 'function' || typeof transaction.delete !== 'function') {
    throw new TypeError('Durable Object transaction is incomplete.');
  }
  const bucketRows = await listStoredRecords(transaction,BUCKET_STORAGE_PREFIX,LOGIN_LIMIT_STORAGE_BOUNDS.maximumBuckets);
  const reservationRows = await listStoredRecords(transaction,RESERVATION_STORAGE_PREFIX,LOGIN_LIMIT_STORAGE_BOUNDS.maximumReservations);
  const state = newState();
  for (const [key,value] of bucketRows) state.buckets[key.slice(BUCKET_STORAGE_PREFIX.length)]=value;
  for (const [key,value] of reservationRows) state.reservations[key.slice(RESERVATION_STORAGE_PREFIX.length)]=value;
  return decodeState(state);
}

function sameRecord(left,right) {
  return JSON.stringify(left)===JSON.stringify(right);
}

async function persistCollection(transaction, prefix, before, after) {
  for (const id of Object.keys(before)) {
    if (!Object.hasOwn(after,id)) await transaction.delete(`${prefix}${id}`);
  }
  for (const [id,value] of Object.entries(after)) {
    if (!Object.hasOwn(before,id) || !sameRecord(before[id],value)) await transaction.put(`${prefix}${id}`,value);
  }
}

async function persistStoredState(transaction, before, after) {
  await persistCollection(transaction,BUCKET_STORAGE_PREFIX,before.buckets,after.buckets);
  await persistCollection(transaction,RESERVATION_STORAGE_PREFIX,before.reservations,after.reservations);
}

async function requestDocument(request) {
  if (!(request instanceof Request) || request.method !== 'POST') throw new TypeError('Limiter request is invalid.');
  const type = request.headers.get('content-type')?.toLowerCase() ?? '';
  if (!type.startsWith('application/json')) throw new TypeError('Limiter request media type is invalid.');
  const declaredLength = Number(request.headers.get('content-length'));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_REQUEST_CHARACTERS) throw new TypeError('Limiter request is too large.');
  const text = await request.text();
  if (text.length > MAX_REQUEST_CHARACTERS) throw new TypeError('Limiter request is too large.');
  return JSON.parse(text);
}

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

/**
 * Cloudflare Durable Object implementation. The Worker adapter always targets
 * one deployment-wide object, so a per-location RateLimit binding can never be
 * mistaken for the authoritative decision.
 */
export class LoginRateLimitDurableObject {
  constructor(state, env = {}) {
    if (!state?.storage || typeof state.storage.list !== 'function' || typeof state.storage.put !== 'function' || typeof state.storage.delete !== 'function' || typeof state.storage.transaction !== 'function') {
      throw new TypeError('Durable Object transactional storage is required.');
    }
    this.storage = state.storage;
    this.policy = validateLoginLimitPolicy(env.loginLimitPolicy ?? DEFAULT_LOGIN_LIMIT_POLICY);
  }

  async fetch(request) {
    try {
      const url = new URL(request.url);
      const body = await requestDocument(request);
      if (url.pathname === '/v1/reserve') {
        const input = closedRecord(body, 'Reserve request', ['reservationId', 'pairKey', 'networkKey', 'globalKey', 'now']);
        const result = await this.storage.transaction(async (transaction) => {
          const stored = await loadStoredState(transaction);
          const before = cloneState(stored);
          const transition = reserveDurableLoginAttempt(stored,input,this.policy);
          await persistStoredState(transaction,before,transition.state);
          return transition.result;
        });
        return jsonResponse(200, result);
      }
      if (url.pathname === '/v1/finish') {
        const input = closedRecord(body, 'Finish request', ['reservationId', 'outcome', 'now']);
        const result = await this.storage.transaction(async (transaction) => {
          const stored = await loadStoredState(transaction);
          const before = cloneState(stored);
          const transition = finishDurableLoginAttempt(stored,input,this.policy);
          await persistStoredState(transaction,before,transition.state);
          return transition.result;
        });
        return jsonResponse(result.finished ? 200 : 409, result);
      }
      return jsonResponse(404, { code: 'ROUTE_NOT_FOUND' });
    } catch {
      return jsonResponse(503, { code: 'AUTH_RATE_LIMIT_UNAVAILABLE' });
    }
  }
}

async function decodeAdapterResponse(response) {
  if (!(response instanceof Response)) throw new TypeError('Durable Object returned an invalid response.');
  const text = await response.text();
  if (text.length > MAX_RESPONSE_CHARACTERS) throw new TypeError('Durable Object response is too large.');
  if (!response.ok) throw new TypeError('Durable Object limiter is unavailable.');
  const type = response.headers.get('content-type')?.toLowerCase() ?? '';
  if (!type.includes('application/json')) throw new TypeError('Durable Object response media type is invalid.');
  return JSON.parse(text);
}

export class DurableObjectLoginAttemptLimiter {
  constructor({ namespace, objectName = OBJECT_NAME }) {
    if (!namespace || typeof namespace.idFromName !== 'function' || typeof namespace.get !== 'function') {
      throw new TypeError('An authoritative Durable Object namespace is required; a RateLimit binding is insufficient.');
    }
    const name = typeof objectName === 'string' && /^[a-z0-9][a-z0-9-]{0,127}$/.test(objectName) ? objectName : null;
    if (!name) throw new TypeError('Durable Object name is invalid.');
    this.stub = namespace.get(namespace.idFromName(name));
    if (!this.stub || typeof this.stub.fetch !== 'function') throw new TypeError('Durable Object stub is invalid.');
  }

  async reserve({ pairKey, networkKey, globalKey, now }) {
    const reservationId = randomUUID();
    const body = {
      reservationId,
      pairKey: LOGIN_LIMIT_VALIDATION.hmacKey(pairKey, 'Pair key'),
      networkKey: LOGIN_LIMIT_VALIDATION.hmacKey(networkKey, 'Network key'),
      globalKey: LOGIN_LIMIT_VALIDATION.hmacKey(globalKey, 'Global key'),
      now: LOGIN_LIMIT_VALIDATION.time(now),
    };
    const response = await this.stub.fetch(new Request('https://login-limiter.invalid/v1/reserve', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }));
    return LOGIN_LIMIT_VALIDATION.reservationResult(await decodeAdapterResponse(response), reservationId);
  }

  async finish({ reservationId, outcome, now }) {
    const body = {
      reservationId: LOGIN_LIMIT_VALIDATION.reservationId(reservationId),
      outcome,
      now: LOGIN_LIMIT_VALIDATION.time(now),
    };
    if (outcome !== LOGIN_LIMIT_OUTCOME.FAILURE && outcome !== LOGIN_LIMIT_OUTCOME.SUCCESS) throw new TypeError('Limiter outcome is invalid.');
    const response = await this.stub.fetch(new Request('https://login-limiter.invalid/v1/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }));
    const result = await decodeAdapterResponse(response);
    if (result === null || typeof result !== 'object' || Array.isArray(result) || Object.keys(result).length!==1 || result.finished!==true) throw new TypeError('Durable Object finish response is invalid.');
  }
}

export const DURABLE_LOGIN_LIMITER_OBJECT_NAME = OBJECT_NAME;
