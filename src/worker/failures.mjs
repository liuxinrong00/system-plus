import { FAILURE_CLASSES } from "./contracts.mjs";

const ALIASES = new Map([
  ["AUTHENTICATION", FAILURE_CLASSES.AUTHENTICATION],
  ["UNAUTHORIZED", FAILURE_CLASSES.AUTHENTICATION],
  ["AUTH_401", FAILURE_CLASSES.AUTHENTICATION],
  ["HTTP_401", FAILURE_CLASSES.AUTHENTICATION],
  ["AUTHORIZATION", FAILURE_CLASSES.AUTHORIZATION],
  ["FORBIDDEN", FAILURE_CLASSES.AUTHORIZATION],
  ["AUTH_403", FAILURE_CLASSES.AUTHORIZATION],
  ["HTTP_403", FAILURE_CLASSES.AUTHORIZATION],
  ["RATE_LIMITED", FAILURE_CLASSES.RATE_LIMITED],
  ["RATE_LIMIT", FAILURE_CLASSES.RATE_LIMITED],
  ["HTTP_429", FAILURE_CLASSES.RATE_LIMITED],
  ["UPSTREAM_UNAVAILABLE", FAILURE_CLASSES.UPSTREAM_UNAVAILABLE],
  ["UNAVAILABLE", FAILURE_CLASSES.UPSTREAM_UNAVAILABLE],
  ["OUTAGE", FAILURE_CLASSES.UPSTREAM_UNAVAILABLE],
  ["NETWORK", FAILURE_CLASSES.UPSTREAM_UNAVAILABLE],
  ["TIMEOUT", FAILURE_CLASSES.UPSTREAM_UNAVAILABLE],
  ["ECONNRESET", FAILURE_CLASSES.UPSTREAM_UNAVAILABLE],
  ["ECONNREFUSED", FAILURE_CLASSES.UPSTREAM_UNAVAILABLE],
  ["ETIMEDOUT", FAILURE_CLASSES.UPSTREAM_UNAVAILABLE],
  ["INCOMPATIBLE_RESPONSE", FAILURE_CLASSES.INCOMPATIBLE_RESPONSE],
  ["INVALID_RESPONSE", FAILURE_CLASSES.INCOMPATIBLE_RESPONSE],
  ["CONTRACT", FAILURE_CLASSES.INCOMPATIBLE_RESPONSE],
  ["CHANNEL_FAILURE", FAILURE_CLASSES.CHANNEL_FAILURE],
  ["LOW_BALANCE", FAILURE_CLASSES.LOW_BALANCE],
  ["DRIFT", FAILURE_CLASSES.DRIFT],
  ["OUTCOME_UNKNOWN", FAILURE_CLASSES.OUTCOME_UNKNOWN],
  ["AMBIGUOUS", FAILURE_CLASSES.OUTCOME_UNKNOWN],
  ["CAPABILITY_DISABLED", FAILURE_CLASSES.CAPABILITY_DISABLED],
  ["NEWAPI_AUTH", FAILURE_CLASSES.AUTHENTICATION],
  ["NEWAPI_RATE_LIMIT", FAILURE_CLASSES.RATE_LIMITED],
  ["NEWAPI_UNAVAILABLE", FAILURE_CLASSES.UPSTREAM_UNAVAILABLE],
  ["NEWAPI_TIMEOUT", FAILURE_CLASSES.UPSTREAM_UNAVAILABLE],
  ["NEWAPI_INCOMPATIBLE", FAILURE_CLASSES.INCOMPATIBLE_RESPONSE],
  ["NEWAPI_RESPONSE_LIMIT", FAILURE_CLASSES.INCOMPATIBLE_RESPONSE],
  ["NEWAPI_PROFILE_INVALID", FAILURE_CLASSES.INCOMPATIBLE_RESPONSE],
  ["NEWAPI_CHANNEL_FAILURE", FAILURE_CLASSES.CHANNEL_FAILURE],
  ["NEWAPI_LOW_BALANCE", FAILURE_CLASSES.LOW_BALANCE],
  ["NEWAPI_DRIFT", FAILURE_CLASSES.DRIFT],
  ["NEWAPI_DESTINATION_DENIED", FAILURE_CLASSES.CAPABILITY_DISABLED],
]);

export class WorkerFailure extends Error {
  constructor(failureClass, { retryAfterMs = 0, requestBytesSent = false } = {}) {
    if (!Object.values(FAILURE_CLASSES).includes(failureClass)) {
      throw new TypeError("unsupported worker failure class");
    }
    super(failureClass);
    this.name = "WorkerFailure";
    this.failureClass = failureClass;
    this.retryAfterMs = boundedRetryAfter(retryAfterMs);
    this.requestBytesSent = requestBytesSent === true;
  }
}

export class CapabilityDisabledError extends WorkerFailure {
  constructor() {
    super(FAILURE_CLASSES.CAPABILITY_DISABLED);
    this.name = "CapabilityDisabledError";
  }
}

function boundedRetryAfter(value) {
  return Number.isSafeInteger(value) && value > 0 ? Math.min(value, 86_400_000) : 0;
}

/** Reads only closed classifier fields. Raw messages, bodies, and headers are ignored. */
export function classifyFailure(error) {
  if (error && typeof error === "object") {
    const status = Number(error.status ?? error.statusCode);
    if (status === 401) return FAILURE_CLASSES.AUTHENTICATION;
    if (status === 403) return FAILURE_CLASSES.AUTHORIZATION;
    if (status === 429) return FAILURE_CLASSES.RATE_LIMITED;
    if (status >= 500 && status <= 599) return FAILURE_CLASSES.UPSTREAM_UNAVAILABLE;
    for (const candidate of [error.failureClass, error.classification, error.kind, error.code]) {
      if (typeof candidate !== "string") continue;
      const normalized = candidate.toUpperCase().replaceAll("-", "_");
      if (ALIASES.has(normalized)) return ALIASES.get(normalized);
    }
    if (error.requestBytesSent === true && error.outcomeKnown !== true) {
      return FAILURE_CLASSES.OUTCOME_UNKNOWN;
    }
  }
  return FAILURE_CLASSES.INTERNAL;
}

export function retryAfterFrom(error) {
  if (!error || typeof error !== "object") return 0;
  return boundedRetryAfter(error.retryAfterMs);
}

export function isPermanentReadFailure(failureClass) {
  return failureClass === FAILURE_CLASSES.AUTHENTICATION
    || failureClass === FAILURE_CLASSES.AUTHORIZATION
    || failureClass === FAILURE_CLASSES.INCOMPATIBLE_RESPONSE;
}

export function isRetryableReadFailure(failureClass) {
  return failureClass === FAILURE_CLASSES.RATE_LIMITED
    || failureClass === FAILURE_CLASSES.UPSTREAM_UNAVAILABLE;
}
