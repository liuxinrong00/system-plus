import http from "node:http";
import https from "node:https";

import { resolvePinnedDestination } from "./address-policy.mjs";
import {
  NEWAPI_OUTCOMES,
  NewApiAuthError,
  NewApiChannelError,
  NewApiDestinationError,
  NewApiError,
  NewApiIncompatibleError,
  NewApiRateLimitError,
  NewApiResponseLimitError,
  NewApiTimeoutError,
  NewApiUnavailableError,
  classifyDispatchOutcome,
} from "./errors.mjs";
import {
  DEFAULT_JSON_LIMITS,
  compileJsonLimits,
  decodeBoundedJson,
} from "./json-safety.mjs";

const CLIENT_KEYS = new Set([
  "policy",
  "adminToken",
  "adminUserId",
  "limits",
  "lookup",
  "tlsCa",
]);
const LIMIT_KEYS = new Set([
  ...Object.keys(DEFAULT_JSON_LIMITS),
  "timeoutMs",
  "requestBytes",
]);
const REQUEST_KEYS = new Set([
  "method",
  "path",
  "body",
  "authenticated",
  "mutation",
  "capability",
]);
const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH"]);
const JSON_CONTENT_TYPE = /^application\/(?:[a-z0-9!#$&^_.+-]+\+)?json(?:\s*;|$)/iu;

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function rejectUnknownKeys(value, allowed, ErrorClass = TypeError) {
  if (!isRecord(value)) throw new ErrorClass();
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) throw new ErrorClass();
  }
}

function compileClientLimits(input = {}) {
  rejectUnknownKeys(input, LIMIT_KEYS);
  const timeoutMs = input.timeoutMs ?? 10_000;
  const requestBytes = input.requestBytes ?? 256 * 1024;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 50 || timeoutMs > 300_000) {
    throw new TypeError("Invalid NewAPI timeout limit");
  }
  if (
    !Number.isInteger(requestBytes) ||
    requestBytes < 1024 ||
    requestBytes > 16 * 1024 * 1024
  ) {
    throw new TypeError("Invalid NewAPI request limit");
  }
  const jsonInput = {};
  for (const key of Object.keys(DEFAULT_JSON_LIMITS)) {
    if (input[key] !== undefined) jsonInput[key] = input[key];
  }
  return Object.freeze({
    timeoutMs,
    requestBytes,
    json: compileJsonLimits(jsonInput),
  });
}

function validateCredential(value, required) {
  if (value === undefined || value === null) {
    if (required) throw new TypeError("Missing NewAPI administrator token");
    return undefined;
  }
  if (typeof value !== "string" && !Buffer.isBuffer(value)) {
    throw new TypeError("Invalid NewAPI administrator token");
  }
  const length = Buffer.isBuffer(value)
    ? value.length
    : Buffer.byteLength(value, "utf8");
  if (length < 1 || length > 64 * 1024) {
    throw new TypeError("Invalid NewAPI administrator token");
  }
  const text = Buffer.isBuffer(value) ? value.toString("utf8") : value;
  if (text.includes("\r") || text.includes("\n")) {
    throw new TypeError("Invalid NewAPI administrator token");
  }
  return value;
}

function validateAdminUserId(value) {
  if (value === undefined || value === null) return undefined;
  if (
    typeof value !== "string" ||
    value.length < 1 ||
    value.length > 128 ||
    value.includes("\r") ||
    value.includes("\n")
  ) {
    throw new TypeError("Invalid NewAPI administrator user ID");
  }
  return value;
}

function validateRequestPath(path) {
  if (
    typeof path !== "string" ||
    path.length < 1 ||
    path.length > 4096 ||
    !path.startsWith("/") ||
    path.startsWith("//") ||
    path.includes("\\") ||
    path.includes("#") ||
    /[\r\n\0]/u.test(path)
  ) {
    throw new NewApiDestinationError();
  }
  const pathOnly = path.split("?", 1)[0];
  for (const encodedSegment of pathOnly.split("/")) {
    let segment;
    try {
      segment = decodeURIComponent(encodedSegment);
    } catch {
      throw new NewApiDestinationError();
    }
    if (
      segment === "." ||
      segment === ".." ||
      segment.includes("/") ||
      segment.includes("\\")
    ) {
      throw new NewApiDestinationError();
    }
  }
  return path;
}

function encodeBody(body, limit) {
  if (body === undefined) return undefined;
  let serialized;
  try {
    serialized = JSON.stringify(body);
  } catch {
    throw new NewApiIncompatibleError({ requestBytesSent: false });
  }
  if (serialized === undefined) {
    throw new NewApiIncompatibleError({ requestBytesSent: false });
  }
  const bytes = Buffer.from(serialized, "utf8");
  if (bytes.length > limit) {
    throw new NewApiResponseLimitError({ requestBytesSent: false });
  }
  return bytes;
}

function parseRetryAfter(value) {
  if (Array.isArray(value)) value = value[0];
  if (typeof value !== "string" || value.length > 128) return null;
  if (/^\d{1,9}$/u.test(value.trim())) {
    return Math.min(Number(value.trim()) * 1000, 24 * 60 * 60 * 1000);
  }
  const timestamp = Date.parse(value);
  if (!Number.isFinite(timestamp)) return null;
  return Math.max(0, Math.min(timestamp - Date.now(), 24 * 60 * 60 * 1000));
}

function classifyStatus(status, headers, state) {
  const common = {
    status,
    requestBytesSent: true,
    capability: state.capability,
  };
  if (status === 401 || status === 403) {
    return new NewApiAuthError(common);
  }
  if (status === 429) {
    return new NewApiRateLimitError({
      ...common,
      retryAfterMs: parseRetryAfter(headers["retry-after"]),
    });
  }
  if (status >= 500 && status <= 599) {
    return new NewApiUnavailableError({
      ...common,
      outcome: classifyDispatchOutcome({
        mutation: state.mutation,
        requestBytesSent: true,
      }),
    });
  }
  if (status >= 300 && status <= 399) {
    return new NewApiDestinationError({ ...common, status });
  }
  return new NewApiChannelError({
    ...common,
    outcome: state.mutation
      ? NEWAPI_OUTCOMES.FAILED_SAFE
      : NEWAPI_OUTCOMES.FAILED_SAFE,
  });
}

function withLookupDeadline(promise, timeoutMs, capability) {
  let timer;
  return Promise.race([
    promise,
    new Promise((resolve, reject) => {
      timer = setTimeout(() => {
        reject(new NewApiTimeoutError({
          requestBytesSent: false,
          outcome: NEWAPI_OUTCOMES.FAILED_SAFE,
          capability,
        }));
      }, timeoutMs);
      timer.unref?.();
    }),
  ]).finally(() => clearTimeout(timer));
}

function wrapDecodedFailure(error, state) {
  if (!(error instanceof NewApiError)) {
    return new NewApiIncompatibleError({
      requestBytesSent: true,
      outcome: classifyDispatchOutcome({
        mutation: state.mutation,
        requestBytesSent: true,
      }),
      capability: state.capability,
    });
  }
  error.requestBytesSent = true;
  error.outcome = classifyDispatchOutcome({
    mutation: state.mutation,
    requestBytesSent: true,
  });
  error.capability = state.capability;
  return error;
}

function buildAuthHeaders(token, adminUserId) {
  const tokenText = Buffer.isBuffer(token) ? token.toString("utf8") : token;
  const headers = { Authorization: `Bearer ${tokenText}` };
  if (adminUserId !== undefined) headers["New-Api-User"] = adminUserId;
  return headers;
}

function dispatchRequest({
  policy,
  pinned,
  spec,
  bodyBytes,
  token,
  adminUserId,
  limits,
  tlsCa,
  timeoutMs,
}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let requestBytesSent = false;
    let socket;
    let initialSocketBytes = 0;
    const state = {
      mutation: spec.mutation,
      capability: spec.capability,
    };

    // Authentication is deliberately materialized only after DNS/address
    // validation has completed and one pinned socket address was selected.
    const headers = {
      Accept: "application/json",
      Connection: "close",
      Host: policy.hostHeader,
      ...(spec.authenticated ? buildAuthHeaders(token, adminUserId) : {}),
    };
    if (bodyBytes !== undefined) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = String(bodyBytes.length);
    }

    const transport = policy.protocol === "https:" ? https : http;
    const requestOptions = {
      protocol: policy.protocol,
      hostname: pinned.address,
      family: pinned.family,
      port: policy.port,
      method: spec.method,
      path: spec.path,
      headers,
      agent: false,
    };
    if (policy.protocol === "https:") {
      requestOptions.servername = policy.tlsServerName;
      requestOptions.rejectUnauthorized = true;
      if (tlsCa !== undefined) requestOptions.ca = tlsCa;
    }

    let timer;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) reject(error);
      else resolve(value);
    };

    const request = transport.request(requestOptions, (response) => {
      requestBytesSent = true;
      const status = response.statusCode ?? 0;
      if (status < 200 || status > 299) {
        response.destroy();
        finish(classifyStatus(status, response.headers, state));
        return;
      }

      const contentType = response.headers["content-type"];
      const normalizedContentType = Array.isArray(contentType)
        ? contentType[0]
        : contentType;
      if (
        typeof normalizedContentType !== "string" ||
        !JSON_CONTENT_TYPE.test(normalizedContentType)
      ) {
        response.destroy();
        finish(new NewApiIncompatibleError({
          status,
          requestBytesSent: true,
          outcome: classifyDispatchOutcome({
            mutation: spec.mutation,
            requestBytesSent: true,
          }),
          capability: spec.capability,
        }));
        return;
      }

      const contentLength = response.headers["content-length"];
      if (
        typeof contentLength === "string" &&
        /^\d+$/u.test(contentLength) &&
        Number(contentLength) > limits.json.responseBytes
      ) {
        response.destroy();
        finish(new NewApiResponseLimitError({
          status,
          requestBytesSent: true,
          outcome: classifyDispatchOutcome({
            mutation: spec.mutation,
            requestBytesSent: true,
          }),
          capability: spec.capability,
        }));
        return;
      }

      let total = 0;
      const chunks = [];
      response.on("data", (chunk) => {
        if (settled) return;
        total += chunk.length;
        if (total > limits.json.responseBytes) {
          response.destroy();
          request.destroy();
          finish(new NewApiResponseLimitError({
            status,
            requestBytesSent: true,
            outcome: classifyDispatchOutcome({
              mutation: spec.mutation,
              requestBytesSent: true,
            }),
            capability: spec.capability,
          }));
          return;
        }
        chunks.push(chunk);
      });
      response.once("end", () => {
        if (settled) return;
        try {
          const body = decodeBoundedJson(Buffer.concat(chunks, total), limits.json);
          finish(null, Object.freeze({
            status,
            body,
            requestBytesSent: true,
          }));
        } catch (error) {
          finish(wrapDecodedFailure(error, state));
        }
      });
      response.once("error", () => {
        finish(new NewApiUnavailableError({
          status,
          requestBytesSent: true,
          outcome: classifyDispatchOutcome({
            mutation: spec.mutation,
            requestBytesSent: true,
          }),
          capability: spec.capability,
        }));
      });
    });

    request.once("socket", (assignedSocket) => {
      socket = assignedSocket;
      initialSocketBytes = assignedSocket.bytesWritten;
    });
    request.once("finish", () => {
      requestBytesSent = true;
    });
    request.once("error", () => {
      const sent = requestBytesSent ||
        (socket !== undefined && socket.bytesWritten > initialSocketBytes);
      finish(new NewApiUnavailableError({
        requestBytesSent: sent,
        outcome: classifyDispatchOutcome({
          mutation: spec.mutation,
          requestBytesSent: sent,
        }),
        capability: spec.capability,
      }));
    });

    timer = setTimeout(() => {
      const sent = requestBytesSent ||
        (socket !== undefined && socket.bytesWritten > initialSocketBytes);
      request.destroy();
      finish(new NewApiTimeoutError({
        requestBytesSent: sent,
        outcome: classifyDispatchOutcome({
          mutation: spec.mutation,
          requestBytesSent: sent,
        }),
        capability: spec.capability,
      }));
    }, timeoutMs);
    timer.unref?.();

    if (bodyBytes === undefined) request.end();
    else request.end(bodyBytes);
  });
}

/**
 * Creates the pinned JSON transport used exclusively by the closed adapter.
 * The returned client has no URL, header, proxy, dispatcher, or redirect API.
 *
 * @param {unknown} input
 */
export function createNewApiHttpClient(input) {
  rejectUnknownKeys(input, CLIENT_KEYS);
  if (!isRecord(input.policy) || typeof input.policy.origin !== "string") {
    throw new TypeError("A compiled target policy is required");
  }
  const token = validateCredential(input.adminToken, true);
  const adminUserId = validateAdminUserId(input.adminUserId);
  const limits = compileClientLimits(input.limits);
  const lookup = input.lookup;
  if (lookup !== undefined && typeof lookup !== "function") {
    throw new TypeError("Invalid DNS lookup function");
  }
  const tlsCa = input.tlsCa;
  if (
    tlsCa !== undefined &&
    typeof tlsCa !== "string" &&
    !Buffer.isBuffer(tlsCa)
  ) {
    throw new TypeError("Invalid TLS CA");
  }
  let closed = false;

  return Object.freeze({
    /** @param {unknown} requestInput */
    async requestJson(requestInput) {
      if (closed) {
        throw new NewApiUnavailableError({ requestBytesSent: false });
      }
      rejectUnknownKeys(requestInput, REQUEST_KEYS, NewApiDestinationError);
      const method = requestInput.method;
      if (!ALLOWED_METHODS.has(method)) throw new NewApiDestinationError();
      const path = validateRequestPath(requestInput.path);
      const authenticated = requestInput.authenticated === true;
      const mutation = requestInput.mutation === true;
      if (requestInput.authenticated !== authenticated ||
          requestInput.mutation !== mutation) {
        throw new NewApiDestinationError();
      }
      const capability = requestInput.capability;
      if (
        typeof capability !== "string" ||
        capability.length < 1 ||
        capability.length > 64
      ) {
        throw new NewApiDestinationError();
      }
      if (method === "GET" && requestInput.body !== undefined) {
        throw new NewApiDestinationError();
      }
      if (mutation && method === "GET") throw new NewApiDestinationError();
      const bodyBytes = encodeBody(requestInput.body, limits.requestBytes);

      const startedAt = Date.now();
      const pinned = await withLookupDeadline(
        resolvePinnedDestination(input.policy, { lookup }),
        limits.timeoutMs,
        capability,
      );
      const elapsed = Date.now() - startedAt;
      const remaining = Math.max(1, limits.timeoutMs - elapsed);
      return dispatchRequest({
        policy: input.policy,
        pinned,
        spec: { method, path, authenticated, mutation, capability },
        bodyBytes,
        token,
        adminUserId,
        limits,
        tlsCa,
        timeoutMs: remaining,
      });
    },

    close() {
      closed = true;
    },
  });
}
