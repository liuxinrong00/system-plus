import { createHash } from "node:crypto";
import { TextDecoder } from "node:util";

import {
  NewApiIncompatibleError,
  NewApiResponseLimitError,
} from "./errors.mjs";

export const DEFAULT_JSON_LIMITS = Object.freeze({
  responseBytes: 1024 * 1024,
  maxDepth: 16,
  maxCollectionItems: 1000,
  maxObjectKeys: 200,
  maxStringBytes: 64 * 1024,
  maxTotalNodes: 10000,
  shapeDepth: 4,
  shapeEntries: 64,
});

const SENSITIVE_FIELD = /(?:auth|bearer|credential|key|pass|secret|token)/iu;
const SAFE_FIELD = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/u;
const decoder = new TextDecoder("utf-8", { fatal: true });

function isJsonObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** @param {unknown} value */
export function jsonType(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") {
    return Number.isInteger(value) ? "integer" : "number";
  }
  return typeof value;
}

function safeFieldLabel(name) {
  if (SENSITIVE_FIELD.test(name)) return "[sensitive]";
  if (SAFE_FIELD.test(name)) return name;
  return `#${createHash("sha256").update(name).digest("hex").slice(0, 12)}`;
}

function assertLimitInteger(value, name, minimum, maximum) {
  if (!Number.isInteger(value) || value < minimum || value > maximum) {
    throw new TypeError(`Invalid JSON limit: ${name}`);
  }
  return value;
}

/**
 * Validates and fills JSON safety limits.
 *
 * @param {unknown} input
 */
export function compileJsonLimits(input = {}) {
  if (!isJsonObject(input)) throw new TypeError("Invalid JSON limits");
  const allowed = new Set(Object.keys(DEFAULT_JSON_LIMITS));
  for (const key of Object.keys(input)) {
    if (!allowed.has(key)) throw new TypeError("Unknown JSON limit");
  }
  const limits = {};
  for (const [key, fallback] of Object.entries(DEFAULT_JSON_LIMITS)) {
    limits[key] = assertLimitInteger(
      input[key] ?? fallback,
      key,
      key === "shapeDepth" ? 1 : 8,
      key === "responseBytes" || key === "maxStringBytes"
        ? 16 * 1024 * 1024
        : 1_000_000,
    );
  }
  if (limits.shapeDepth > limits.maxDepth) {
    throw new TypeError("Shape depth exceeds JSON depth");
  }
  return Object.freeze(limits);
}

function validateJsonTree(root, limits) {
  let nodes = 0;
  const stack = [{ value: root, depth: 0 }];
  while (stack.length > 0) {
    const current = stack.pop();
    nodes += 1;
    if (nodes > limits.maxTotalNodes) {
      throw new NewApiResponseLimitError();
    }
    if (current.depth > limits.maxDepth) {
      throw new NewApiResponseLimitError();
    }

    const value = current.value;
    if (typeof value === "string") {
      if (Buffer.byteLength(value, "utf8") > limits.maxStringBytes) {
        throw new NewApiResponseLimitError();
      }
      continue;
    }
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new NewApiIncompatibleError();
    }
    if (Array.isArray(value)) {
      if (value.length > limits.maxCollectionItems) {
        throw new NewApiResponseLimitError();
      }
      for (let index = value.length - 1; index >= 0; index -= 1) {
        stack.push({ value: value[index], depth: current.depth + 1 });
      }
      continue;
    }
    if (isJsonObject(value)) {
      const keys = Object.keys(value);
      if (keys.length > limits.maxObjectKeys) {
        throw new NewApiResponseLimitError();
      }
      for (const key of keys) {
        if (
          key === "__proto__" ||
          key === "prototype" ||
          key === "constructor" ||
          Buffer.byteLength(key, "utf8") > 256
        ) {
          throw new NewApiIncompatibleError();
        }
      }
      for (let index = keys.length - 1; index >= 0; index -= 1) {
        stack.push({ value: value[keys[index]], depth: current.depth + 1 });
      }
      continue;
    }
    if (
      value !== null &&
      typeof value !== "boolean" &&
      typeof value !== "number"
    ) {
      throw new NewApiIncompatibleError();
    }
  }
}

/**
 * Decodes one bounded UTF-8 JSON response and validates its complete tree.
 *
 * @param {Buffer} bytes
 * @param {ReturnType<typeof compileJsonLimits>} limits
 */
export function decodeBoundedJson(bytes, limits) {
  if (!Buffer.isBuffer(bytes) || bytes.length > limits.responseBytes) {
    throw new NewApiResponseLimitError();
  }
  let text;
  try {
    text = decoder.decode(bytes);
  } catch {
    throw new NewApiIncompatibleError();
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new NewApiIncompatibleError();
  }
  validateJsonTree(value, limits);
  return value;
}

function summarizeValue(value, state, depth) {
  const type = jsonType(value);
  if (state.entries >= state.limit || depth >= state.depthLimit) {
    state.truncated = true;
    return Object.freeze({ type });
  }
  state.entries += 1;

  if (Array.isArray(value)) {
    const itemTypes = [...new Set(value.slice(0, 32).map(jsonType))].sort();
    if (value.length > 32) state.truncated = true;
    return Object.freeze({
      type,
      length: value.length,
      itemTypes: Object.freeze(itemTypes),
      sample: value.length === 0
        ? undefined
        : summarizeValue(value[0], state, depth + 1),
    });
  }

  if (isJsonObject(value)) {
    const fields = [];
    const keys = Object.keys(value).sort();
    for (const key of keys) {
      if (state.entries >= state.limit) {
        state.truncated = true;
        break;
      }
      fields.push(Object.freeze({
        name: safeFieldLabel(key),
        shape: summarizeValue(value[key], state, depth + 1),
      }));
    }
    return Object.freeze({ type, fields: Object.freeze(fields) });
  }

  return Object.freeze({ type });
}

/**
 * Produces a bounded, value-free summary. Sensitive or non-identifier field
 * names are redacted/digested, and scalar values are never retained.
 *
 * @param {unknown} value
 * @param {{ shapeDepth: number, shapeEntries: number }} limits
 */
export function summarizeJsonShape(value, limits) {
  const state = {
    depthLimit: limits.shapeDepth,
    limit: limits.shapeEntries,
    entries: 0,
    truncated: false,
  };
  const root = summarizeValue(value, state, 0);
  return Object.freeze({
    root,
    truncated: state.truncated,
    entries: state.entries,
  });
}

/**
 * Reads an own-property-only JSON path.
 *
 * @param {unknown} value
 * @param {readonly (string | number)[]} path
 * @returns {{ found: boolean, value: unknown }}
 */
export function readJsonPath(value, path) {
  let current = value;
  for (const segment of path) {
    if (typeof segment === "number") {
      if (!Array.isArray(current) || segment < 0 || segment >= current.length) {
        return { found: false, value: undefined };
      }
      current = current[segment];
      continue;
    }
    if (
      !isJsonObject(current) ||
      !Object.prototype.hasOwnProperty.call(current, segment)
    ) {
      return { found: false, value: undefined };
    }
    current = current[segment];
  }
  return { found: true, value: current };
}

/** @param {unknown} value */
export function isPlainJsonObject(value) {
  return isJsonObject(value);
}
