import { createHash } from "node:crypto";

import {
  NewApiChannelError,
  NewApiIncompatibleError,
  NewApiLowBalanceError,
  NewApiProfileError,
} from "./errors.mjs";
import {
  isPlainJsonObject,
  readJsonPath,
  summarizeJsonShape,
} from "./json-safety.mjs";

const PROFILE_KEYS = new Set([
  "schemaVersion",
  "profileId",
  "targetVersion",
  "writesEnabled",
  "writeProof",
  "compatibility",
  "channel",
  "capabilities",
]);
const CAPABILITY_NAMES = Object.freeze([
  "status",
  "channels",
  "groups",
  "logs",
  "tasks",
  "queryChannel",
  "models",
  "testChannel",
  "balance",
  "createDisabled",
  "updateChannel",
]);
const CAPABILITY_SET = new Set(CAPABILITY_NAMES);
const DEFAULT_READS = Object.freeze({
  status: Object.freeze({ method: "GET", path: "/api/status", authenticated: false }),
  channels: Object.freeze({ method: "GET", path: "/api/channel/", authenticated: true }),
  groups: Object.freeze({ method: "GET", path: "/api/group/", authenticated: true }),
  logs: Object.freeze({ method: "GET", path: "/api/log/", authenticated: true }),
  tasks: Object.freeze({ method: "GET", path: "/api/task/", authenticated: true }),
});
const SINGLE_CHANNEL_READS = Object.freeze({
  testChannel: Object.freeze({
    method: "GET",
    path: "/api/channel/test/{channelId}",
    authenticated: true,
  }),
  balance: Object.freeze({
    method: "GET",
    path: "/api/channel/update_balance/{channelId}",
    authenticated: true,
  }),
});
const READ_CAPABILITY_KEYS = new Set(["response", "query"]);
const GATED_READ_CAPABILITY_KEYS = new Set(["enabled", "response"]);
const CONFIGURED_READ_CAPABILITY_KEYS = new Set(["request", "response"]);
const CREATE_CAPABILITY_KEYS = new Set([
  "request",
  "response",
  "idField",
  "disabled",
]);
const UPDATE_CAPABILITY_KEYS = new Set([
  "request",
  "response",
  "stateInput",
]);
const REQUEST_KEYS = new Set([
  "method",
  "path",
  "pathParams",
  "query",
  "body",
  "constants",
]);
const MAPPING_KEYS = Object.freeze({
  path: new Set(["input", "placeholder", "type", "required"]),
  query: new Set(["input", "name", "type", "required"]),
  body: new Set(["input", "path", "type", "required", "sensitive"]),
});
const CONSTANT_KEYS = new Set(["path", "value"]);
const RESPONSE_KEYS = new Set(["envelope", "shape", "outcomes"]);
const ENVELOPE_KEYS = new Set(["kind", "dataPath", "success"]);
const SUCCESS_KEYS = new Set(["path", "values"]);
const OUTCOME_KEYS = new Set(["path", "values", "error"]);
const SHAPE_KEYS = new Set(["kind", "fields", "item", "field"]);
const ITEM_KEYS = new Set(["fields"]);
const FIELD_KEYS = new Set([
  "output",
  "path",
  "type",
  "required",
  "nullable",
  "maxLength",
  "enum",
  "lockOnUnknown",
]);
const ENUM_KEYS = new Set(["wire", "output"]);
const WRITE_PROOF_KEYS = new Set([
  "statusProbe",
  "channelProbe",
  "disabledSandboxProbe",
]);
const COMPATIBILITY_KEYS = new Set(["statusField", "acceptedValues"]);
const CHANNEL_KEYS = new Set([
  "idField",
  "statusField",
  "disabledValue",
  "enabledValue",
  "comparisonFields",
]);
const DISABLED_KEYS = new Set(["path", "value"]);
const STATE_INPUT_KEYS = new Set([
  "input",
  "enabledValue",
  "disabledValue",
]);
const INPUT_TYPES = new Set([
  "string",
  "integer",
  "number",
  "boolean",
  "stringArray",
  "scalar",
  "secret",
]);
const FIELD_TYPES = new Set([
  "string",
  "integer",
  "number",
  "boolean",
  "stringArray",
  "scalar",
  "enum",
]);
const OUTCOME_ERRORS = new Set(["CHANNEL", "LOW_BALANCE", "INCOMPATIBLE"]);
const IDENTIFIER = /^[A-Za-z][A-Za-z0-9_]{0,63}$/u;
const QUERY_NAME = /^[A-Za-z0-9_.~-]{1,64}$/u;
const PLACEHOLDER = /\{([A-Za-z][A-Za-z0-9_]{0,63})\}/gu;
const FORBIDDEN_PATH = /(?:^|\/)(?:option|user|users|token|tokens|delete|deletion|bulk|batch|multi_key)(?:\/|$|\{)/iu;
const SENSITIVE_PATH = /(?:auth|bearer|credential|key|pass|secret|token)/iu;

function failProfile() {
  throw new NewApiProfileError();
}

function exactRecord(value, allowed) {
  if (!isPlainJsonObject(value)) failProfile();
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) failProfile();
  }
  return value;
}

function identifier(value) {
  if (typeof value !== "string" || !IDENTIFIER.test(value)) failProfile();
  if (value === "__proto__" || value === "prototype" || value === "constructor") {
    failProfile();
  }
  return value;
}

function boundedString(value, maximum = 128) {
  if (typeof value !== "string" || value.length < 1 || value.length > maximum) {
    failProfile();
  }
  return value;
}

function boolean(value) {
  if (typeof value !== "boolean") failProfile();
  return value;
}

function primitive(value) {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  ) {
    return value;
  }
  failProfile();
}

function samePrimitive(left, right) {
  return typeof left === typeof right && Object.is(left, right);
}

function compilePrimitiveArray(value, minimum = 1, maximum = 32) {
  if (!Array.isArray(value) || value.length < minimum || value.length > maximum) {
    failProfile();
  }
  const result = value.map(primitive);
  for (let index = 0; index < result.length; index += 1) {
    for (let other = index + 1; other < result.length; other += 1) {
      if (samePrimitive(result[index], result[other])) failProfile();
    }
  }
  return Object.freeze(result);
}

function compilePath(value, allowEmpty = false) {
  if (!Array.isArray(value) || value.length > 16 || (!allowEmpty && value.length === 0)) {
    failProfile();
  }
  const result = value.map((segment) => {
    if (typeof segment === "number") {
      if (!Number.isInteger(segment) || segment < 0 || segment > 10_000) failProfile();
      return segment;
    }
    return identifier(segment);
  });
  return Object.freeze(result);
}

function pathKey(path) {
  return JSON.stringify(path);
}

function compileEnum(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 64) failProfile();
  const mappings = value.map((entry) => {
    exactRecord(entry, ENUM_KEYS);
    return Object.freeze({ wire: primitive(entry.wire), output: primitive(entry.output) });
  });
  for (let index = 0; index < mappings.length; index += 1) {
    for (let other = index + 1; other < mappings.length; other += 1) {
      if (samePrimitive(mappings[index].wire, mappings[other].wire)) failProfile();
    }
  }
  return Object.freeze(mappings);
}

function compileField(input) {
  exactRecord(input, FIELD_KEYS);
  const output = identifier(input.output);
  const path = compilePath(input.path, true);
  const type = input.type;
  if (!FIELD_TYPES.has(type)) failProfile();
  const required = input.required === undefined ? true : boolean(input.required);
  const nullable = input.nullable === undefined ? false : boolean(input.nullable);
  const lockOnUnknown = input.lockOnUnknown === undefined
    ? false
    : boolean(input.lockOnUnknown);
  let maxLength = input.maxLength;
  if (maxLength === undefined) maxLength = 4096;
  if (!Number.isInteger(maxLength) || maxLength < 1 || maxLength > 65_536) {
    failProfile();
  }
  const enumValues = type === "enum" ? compileEnum(input.enum) : undefined;
  if (type !== "enum" && input.enum !== undefined) failProfile();
  if (type !== "enum" && lockOnUnknown) failProfile();
  return Object.freeze({
    output,
    path,
    type,
    required,
    nullable,
    maxLength,
    enum: enumValues,
    lockOnUnknown,
  });
}

function compileFields(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 128) failProfile();
  const fields = value.map(compileField);
  const names = new Set();
  for (const field of fields) {
    if (names.has(field.output)) failProfile();
    names.add(field.output);
  }
  return Object.freeze(fields);
}

function compileShape(input) {
  exactRecord(input, SHAPE_KEYS);
  if (input.kind === "object") {
    if (input.item !== undefined || input.field !== undefined) failProfile();
    return Object.freeze({ kind: "object", fields: compileFields(input.fields) });
  }
  if (input.kind === "collection") {
    if (input.fields !== undefined || input.field !== undefined) failProfile();
    exactRecord(input.item, ITEM_KEYS);
    return Object.freeze({
      kind: "collection",
      item: Object.freeze({ fields: compileFields(input.item.fields) }),
    });
  }
  if (input.kind === "value") {
    if (input.fields !== undefined || input.item !== undefined) failProfile();
    return Object.freeze({ kind: "value", field: compileField(input.field) });
  }
  failProfile();
}

function compileEnvelope(input) {
  exactRecord(input, ENVELOPE_KEYS);
  if (input.kind !== "bare" && input.kind !== "path") failProfile();
  if (input.kind === "bare" && input.dataPath !== undefined) failProfile();
  if (input.kind === "path" && input.dataPath === undefined) failProfile();
  let success;
  if (input.success !== undefined) {
    exactRecord(input.success, SUCCESS_KEYS);
    success = Object.freeze({
      path: compilePath(input.success.path, true),
      values: compilePrimitiveArray(input.success.values),
    });
  }
  return Object.freeze({
    kind: input.kind,
    dataPath: input.kind === "path" ? compilePath(input.dataPath, true) : undefined,
    success,
  });
}

function compileOutcomes(input) {
  if (input === undefined) return Object.freeze([]);
  if (!Array.isArray(input) || input.length > 16) failProfile();
  return Object.freeze(input.map((entry) => {
    exactRecord(entry, OUTCOME_KEYS);
    if (!OUTCOME_ERRORS.has(entry.error)) failProfile();
    return Object.freeze({
      path: compilePath(entry.path, true),
      values: compilePrimitiveArray(entry.values),
      error: entry.error,
    });
  }));
}

function compileResponse(input) {
  exactRecord(input, RESPONSE_KEYS);
  return Object.freeze({
    envelope: compileEnvelope(input.envelope),
    shape: compileShape(input.shape),
    outcomes: compileOutcomes(input.outcomes),
  });
}

function assertRoutePath(path) {
  if (
    typeof path !== "string" ||
    path.length < 2 ||
    path.length > 2048 ||
    !path.startsWith("/") ||
    path.startsWith("//") ||
    path.includes("?") ||
    path.includes("#") ||
    path.includes("\\") ||
    /[\r\n\0]/u.test(path) ||
    FORBIDDEN_PATH.test(path)
  ) {
    failProfile();
  }
  const lower = path.toLowerCase().replace(/\/$/u, "");
  if (
    lower === "/api/channel/test" ||
    lower === "/api/channel/update_balance"
  ) {
    failProfile();
  }
  for (const segment of path.split("/")) {
    const withoutPlaceholders = segment.replace(PLACEHOLDER, "x");
    let decoded;
    try {
      decoded = decodeURIComponent(withoutPlaceholders);
    } catch {
      failProfile();
    }
    if (decoded === "." || decoded === ".." || decoded.includes("/") || decoded.includes("\\")) {
      failProfile();
    }
  }
  return path;
}

function compileInputType(value) {
  if (!INPUT_TYPES.has(value)) failProfile();
  return value;
}

function compileMapping(entry, location) {
  exactRecord(entry, MAPPING_KEYS[location]);
  const input = identifier(entry.input);
  const type = compileInputType(entry.type);
  const required = entry.required === undefined ? true : boolean(entry.required);
  if (location === "path") {
    if (type === "secret" || type === "stringArray") failProfile();
    return Object.freeze({
      input,
      placeholder: identifier(entry.placeholder),
      type,
      required: true,
    });
  }
  if (location === "query") {
    if (type === "secret") failProfile();
    if (typeof entry.name !== "string" || !QUERY_NAME.test(entry.name)) failProfile();
    return Object.freeze({ input, name: entry.name, type, required });
  }
  const targetPath = compilePath(entry.path);
  const sensitive = entry.sensitive === undefined ? false : boolean(entry.sensitive);
  if (type === "secret" && !sensitive) failProfile();
  if (type !== "secret" && sensitive) failProfile();
  return Object.freeze({ input, path: targetPath, type, required, sensitive });
}

function compileMappings(value, location) {
  if (value === undefined) return Object.freeze([]);
  if (!Array.isArray(value) || value.length > 128) failProfile();
  const mappings = value.map((entry) => compileMapping(entry, location));
  const inputs = new Set();
  const targets = new Set();
  for (const mapping of mappings) {
    const target = location === "path"
      ? mapping.placeholder
      : location === "query" ? mapping.name : pathKey(mapping.path);
    if (inputs.has(mapping.input) || targets.has(target)) failProfile();
    inputs.add(mapping.input);
    targets.add(target);
  }
  return Object.freeze(mappings);
}

function compileConstants(value) {
  if (value === undefined) return Object.freeze([]);
  if (!Array.isArray(value) || value.length > 64) failProfile();
  const constants = value.map((entry) => {
    exactRecord(entry, CONSTANT_KEYS);
    const path = compilePath(entry.path);
    if (path.some((segment) => typeof segment === "string" && SENSITIVE_PATH.test(segment))) {
      failProfile();
    }
    return Object.freeze({ path, value: primitive(entry.value) });
  });
  const targets = new Set();
  for (const constant of constants) {
    const key = pathKey(constant.path);
    if (targets.has(key)) failProfile();
    targets.add(key);
  }
  return Object.freeze(constants);
}

function placeholdersIn(path) {
  const result = [];
  for (const match of path.matchAll(PLACEHOLDER)) result.push(match[1]);
  return result;
}

function compileRequest(input, mode) {
  exactRecord(input, REQUEST_KEYS);
  const method = input.method;
  const allowedMethods = mode === "write"
    ? new Set(["POST", "PUT", "PATCH"])
    : new Set(["GET", "POST"]);
  if (!allowedMethods.has(method)) failProfile();
  const path = assertRoutePath(input.path);
  const pathParams = compileMappings(input.pathParams, "path");
  const query = compileMappings(input.query, "query");
  const body = compileMappings(input.body, "body");
  const constants = compileConstants(input.constants);
  if (method === "GET" && (body.length > 0 || constants.length > 0)) failProfile();

  const placeholders = placeholdersIn(path).sort();
  const mapped = pathParams.map((entry) => entry.placeholder).sort();
  if (
    placeholders.length !== mapped.length ||
    placeholders.some((value, index) => value !== mapped[index])
  ) {
    failProfile();
  }
  const bodyTargets = new Set(body.map((entry) => pathKey(entry.path)));
  for (const constant of constants) {
    if (bodyTargets.has(pathKey(constant.path))) failProfile();
  }
  const inputNames = new Set();
  for (const mapping of [...pathParams, ...query, ...body]) {
    if (inputNames.has(mapping.input)) failProfile();
    inputNames.add(mapping.input);
  }

  return Object.freeze({
    method,
    path,
    authenticated: true,
    pathParams,
    query,
    body,
    constants,
    inputNames: Object.freeze([...inputNames].sort()),
  });
}

function compileQueryMappings(value) {
  return compileMappings(value, "query");
}

function defaultReadRequest(definition, queryInput) {
  const query = compileQueryMappings(queryInput);
  return Object.freeze({
    ...definition,
    pathParams: Object.freeze([]),
    query,
    body: Object.freeze([]),
    constants: Object.freeze([]),
    inputNames: Object.freeze(query.map((mapping) => mapping.input).sort()),
  });
}

function compileDefaultRead(name, input) {
  exactRecord(input, READ_CAPABILITY_KEYS);
  return Object.freeze({
    name,
    kind: "read",
    request: defaultReadRequest(DEFAULT_READS[name], input.query),
    response: compileResponse(input.response),
  });
}

function compileSingleChannelRead(name, input) {
  exactRecord(input, GATED_READ_CAPABILITY_KEYS);
  if (input.enabled !== true) failProfile();
  const source = SINGLE_CHANNEL_READS[name];
  const request = Object.freeze({
    ...source,
    pathParams: Object.freeze([Object.freeze({
      input: "channelId",
      placeholder: "channelId",
      type: "scalar",
      required: true,
    })]),
    query: Object.freeze([]),
    body: Object.freeze([]),
    constants: Object.freeze([]),
    inputNames: Object.freeze(["channelId"]),
  });
  return Object.freeze({
    name,
    kind: "operational",
    request,
    response: compileResponse(input.response),
  });
}

function compileConfiguredRead(name, input) {
  exactRecord(input, CONFIGURED_READ_CAPABILITY_KEYS);
  return Object.freeze({
    name,
    kind: "read",
    request: compileRequest(input.request, "read"),
    response: compileResponse(input.response),
  });
}

function compileCreate(input) {
  exactRecord(input, CREATE_CAPABILITY_KEYS);
  exactRecord(input.disabled, DISABLED_KEYS);
  const request = compileRequest(input.request, "write");
  const disabledPath = compilePath(input.disabled.path);
  const disabled = Object.freeze({
    path: disabledPath,
    value: primitive(input.disabled.value),
  });
  const target = pathKey(disabledPath);
  if (
    request.body.some((mapping) => pathKey(mapping.path) === target) ||
    request.constants.some((constant) => pathKey(constant.path) === target)
  ) {
    failProfile();
  }
  return Object.freeze({
    name: "createDisabled",
    kind: "write",
    request: Object.freeze({
      ...request,
      constants: Object.freeze([...request.constants, disabled]),
    }),
    response: compileResponse(input.response),
    idField: identifier(input.idField),
    disabled,
  });
}

function compileUpdate(input) {
  exactRecord(input, UPDATE_CAPABILITY_KEYS);
  exactRecord(input.stateInput, STATE_INPUT_KEYS);
  const request = compileRequest(input.request, "write");
  const stateInput = Object.freeze({
    input: identifier(input.stateInput.input),
    enabledValue: primitive(input.stateInput.enabledValue),
    disabledValue: primitive(input.stateInput.disabledValue),
  });
  if (!request.inputNames.includes("channelId") || !request.inputNames.includes(stateInput.input)) {
    failProfile();
  }
  return Object.freeze({
    name: "updateChannel",
    kind: "write",
    request,
    response: compileResponse(input.response),
    stateInput,
  });
}

function compileCapabilities(input) {
  if (!isPlainJsonObject(input)) failProfile();
  for (const name of Object.keys(input)) {
    if (!CAPABILITY_SET.has(name)) failProfile();
  }
  const capabilities = Object.create(null);
  for (const name of Object.keys(input)) {
    const raw = input[name];
    if (Object.hasOwn(DEFAULT_READS, name)) {
      capabilities[name] = compileDefaultRead(name, raw);
    } else if (Object.hasOwn(SINGLE_CHANNEL_READS, name)) {
      capabilities[name] = compileSingleChannelRead(name, raw);
    } else if (name === "queryChannel" || name === "models") {
      capabilities[name] = compileConfiguredRead(name, raw);
    } else if (name === "createDisabled") {
      capabilities[name] = compileCreate(raw);
    } else if (name === "updateChannel") {
      capabilities[name] = compileUpdate(raw);
    }
  }
  return Object.freeze(capabilities);
}

function compileWriteProof(input) {
  if (input === undefined) return undefined;
  exactRecord(input, WRITE_PROOF_KEYS);
  return Object.freeze({
    statusProbe: boolean(input.statusProbe),
    channelProbe: boolean(input.channelProbe),
    disabledSandboxProbe: boolean(input.disabledSandboxProbe),
  });
}

function compileCompatibility(input) {
  if (input === undefined) return undefined;
  exactRecord(input, COMPATIBILITY_KEYS);
  return Object.freeze({
    statusField: identifier(input.statusField),
    acceptedValues: compilePrimitiveArray(input.acceptedValues),
  });
}

function compileChannel(input) {
  if (input === undefined) return undefined;
  exactRecord(input, CHANNEL_KEYS);
  const comparisonFields = input.comparisonFields;
  if (!Array.isArray(comparisonFields) || comparisonFields.length < 2 || comparisonFields.length > 64) {
    failProfile();
  }
  const fields = comparisonFields.map(identifier);
  if (new Set(fields).size !== fields.length) failProfile();
  const idField = identifier(input.idField);
  const statusField = identifier(input.statusField);
  if (!fields.includes(idField) || !fields.includes(statusField)) failProfile();
  const disabledValue = primitive(input.disabledValue);
  const enabledValue = primitive(input.enabledValue);
  if (samePrimitive(disabledValue, enabledValue)) failProfile();
  return Object.freeze({
    idField,
    statusField,
    disabledValue,
    enabledValue,
    comparisonFields: Object.freeze(fields),
  });
}

function canonicalize(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  if (isPlainJsonObject(value)) {
    return `{${Object.keys(value).sort().map((key) =>
      `${JSON.stringify(key)}:${canonicalize(value[key])}`
    ).join(",")}}`;
  }
  return JSON.stringify(value);
}

function profileHash(raw) {
  return createHash("sha256").update(canonicalize(raw)).digest("hex");
}

function responseOutputs(response) {
  if (response.shape.kind === "object") {
    return new Set(response.shape.fields.map((field) => field.output));
  }
  if (response.shape.kind === "collection") {
    return new Set(response.shape.item.fields.map((field) => field.output));
  }
  return new Set([response.shape.field.output]);
}

function validateWriteProfile(profile) {
  if (!profile.writesEnabled) return;
  if (
    profile.writeProof === undefined ||
    !profile.writeProof.statusProbe ||
    !profile.writeProof.channelProbe ||
    !profile.writeProof.disabledSandboxProbe ||
    profile.compatibility === undefined ||
    profile.channel === undefined
  ) {
    failProfile();
  }
  for (const name of [
    "status",
    "channels",
    "queryChannel",
    "createDisabled",
    "updateChannel",
  ]) {
    if (profile.capabilities[name] === undefined) failProfile();
  }
  if (!responseOutputs(profile.capabilities.status.response).has(profile.compatibility.statusField)) {
    failProfile();
  }
  const queryOutputs = responseOutputs(profile.capabilities.queryChannel.response);
  for (const field of profile.channel.comparisonFields) {
    if (!queryOutputs.has(field)) failProfile();
  }
  if (!profile.capabilities.queryChannel.request.inputNames.includes("channelId")) {
    failProfile();
  }
  if (!responseOutputs(profile.capabilities.createDisabled.response).has(profile.capabilities.createDisabled.idField)) {
    failProfile();
  }
}

/**
 * Compiles an exact, closed, versioned capability profile. Only the five
 * source-confirmed ordinary read routes are defaulted. Every version-sensitive
 * route, wire field, envelope, and state value must be present in the profile.
 *
 * @param {unknown} input
 */
export function compileCapabilityProfile(input) {
  exactRecord(input, PROFILE_KEYS);
  if (input.schemaVersion !== 1) failProfile();
  const rawCapabilities = input.capabilities;
  const profile = {
    schemaVersion: 1,
    profileId: boundedString(input.profileId, 128),
    targetVersion: boundedString(input.targetVersion, 256),
    writesEnabled: boolean(input.writesEnabled),
    writeProof: compileWriteProof(input.writeProof),
    compatibility: compileCompatibility(input.compatibility),
    channel: compileChannel(input.channel),
    capabilities: compileCapabilities(rawCapabilities),
    hash: profileHash(input),
  };
  validateWriteProfile(profile);
  return Object.freeze(profile);
}

function assertInputValue(value, type) {
  if (type === "secret") {
    if (
      (typeof value !== "string" && !Buffer.isBuffer(value)) ||
      (typeof value === "string" ? value.length : value.length) < 1
    ) {
      throw new NewApiIncompatibleError({ requestBytesSent: false });
    }
    return Buffer.isBuffer(value) ? value.toString("utf8") : value;
  }
  if (type === "string") {
    if (typeof value !== "string" || value.length > 65_536) {
      throw new NewApiIncompatibleError({ requestBytesSent: false });
    }
    return value;
  }
  if (type === "integer") {
    if (!Number.isSafeInteger(value)) throw new NewApiIncompatibleError({ requestBytesSent: false });
    return value;
  }
  if (type === "number") {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      throw new NewApiIncompatibleError({ requestBytesSent: false });
    }
    return value;
  }
  if (type === "boolean") {
    if (typeof value !== "boolean") throw new NewApiIncompatibleError({ requestBytesSent: false });
    return value;
  }
  if (type === "stringArray") {
    if (
      !Array.isArray(value) ||
      value.length > 1000 ||
      value.some((item) => typeof item !== "string" || item.length > 4096)
    ) {
      throw new NewApiIncompatibleError({ requestBytesSent: false });
    }
    return [...value];
  }
  return primitiveRuntime(value);
}

function primitiveRuntime(value) {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  ) {
    return value;
  }
  throw new NewApiIncompatibleError({ requestBytesSent: false });
}

function setOwnPath(target, path, value) {
  let current = target;
  for (let index = 0; index < path.length - 1; index += 1) {
    const segment = path[index];
    if (typeof segment !== "string") failProfile();
    if (!Object.hasOwn(current, segment)) current[segment] = Object.create(null);
    if (!isPlainJsonObject(current[segment])) failProfile();
    current = current[segment];
  }
  const last = path[path.length - 1];
  if (typeof last !== "string" || Object.hasOwn(current, last)) failProfile();
  current[last] = value;
}

function exactRuntimeInputs(request, values) {
  if (!isPlainJsonObject(values)) {
    throw new NewApiIncompatibleError({ requestBytesSent: false });
  }
  const allowed = new Set(request.inputNames);
  for (const key of Object.keys(values)) {
    if (!allowed.has(key)) throw new NewApiIncompatibleError({ requestBytesSent: false });
  }
  return values;
}

/**
 * Materializes only a compiled request contract. No caller-supplied path,
 * method, query name, body field, header, or URL is accepted.
 *
 * @param {ReturnType<typeof compileCapabilityProfile>["capabilities"][string]} capability
 * @param {unknown} input
 */
export function buildCapabilityRequest(capability, input = {}) {
  const values = exactRuntimeInputs(capability.request, input);
  let path = capability.request.path;
  for (const mapping of capability.request.pathParams) {
    if (!Object.hasOwn(values, mapping.input)) {
      throw new NewApiIncompatibleError({ requestBytesSent: false });
    }
    const value = assertInputValue(values[mapping.input], mapping.type);
    const encoded = encodeURIComponent(String(value));
    if (encoded.length < 1 || encoded.length > 512) {
      throw new NewApiIncompatibleError({ requestBytesSent: false });
    }
    path = path.replace(`{${mapping.placeholder}}`, encoded);
  }

  const query = new URLSearchParams();
  for (const mapping of capability.request.query) {
    if (!Object.hasOwn(values, mapping.input)) {
      if (mapping.required) throw new NewApiIncompatibleError({ requestBytesSent: false });
      continue;
    }
    const value = assertInputValue(values[mapping.input], mapping.type);
    if (Array.isArray(value)) {
      for (const item of value) query.append(mapping.name, item);
    } else {
      query.append(mapping.name, String(value));
    }
  }
  const queryText = query.toString();
  if (queryText !== "") path += `?${queryText}`;

  let body;
  if (capability.request.body.length > 0 || capability.request.constants.length > 0) {
    body = Object.create(null);
    for (const mapping of capability.request.body) {
      if (!Object.hasOwn(values, mapping.input)) {
        if (mapping.required) throw new NewApiIncompatibleError({ requestBytesSent: false });
        continue;
      }
      setOwnPath(body, mapping.path, assertInputValue(values[mapping.input], mapping.type));
    }
    for (const constant of capability.request.constants) {
      setOwnPath(body, constant.path, constant.value);
    }
  }

  return Object.freeze({
    method: capability.request.method,
    path,
    body,
    authenticated: capability.request.authenticated,
    mutation: capability.kind === "write",
    capability: capability.name,
  });
}

function matchesAny(value, candidates) {
  return candidates.some((candidate) => samePrimitive(value, candidate));
}

function throwOutcome(error) {
  if (error === "CHANNEL") throw new NewApiChannelError();
  if (error === "LOW_BALANCE") throw new NewApiLowBalanceError();
  throw new NewApiIncompatibleError();
}

function normalizeField(source, field, locks) {
  const located = readJsonPath(source, field.path);
  if (!located.found) {
    if (field.required) throw new NewApiIncompatibleError();
    return undefined;
  }
  const value = located.value;
  if (value === null && field.nullable) return null;
  if (value === null) throw new NewApiIncompatibleError();

  if (field.type === "enum") {
    const mapping = field.enum.find((entry) => samePrimitive(entry.wire, value));
    if (mapping === undefined) {
      if (field.lockOnUnknown) locks.add(`UNKNOWN_${field.output}`);
      return "UNKNOWN";
    }
    return mapping.output;
  }
  if (field.type === "string") {
    if (typeof value !== "string" || value.length > field.maxLength) {
      throw new NewApiIncompatibleError();
    }
    return value;
  }
  if (field.type === "integer") {
    if (!Number.isSafeInteger(value)) throw new NewApiIncompatibleError();
    return value;
  }
  if (field.type === "number") {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      throw new NewApiIncompatibleError();
    }
    return value;
  }
  if (field.type === "boolean") {
    if (typeof value !== "boolean") throw new NewApiIncompatibleError();
    return value;
  }
  if (field.type === "stringArray") {
    if (
      !Array.isArray(value) ||
      value.length > 1000 ||
      value.some((item) => typeof item !== "string" || item.length > field.maxLength)
    ) {
      throw new NewApiIncompatibleError();
    }
    return Object.freeze([...value]);
  }
  return primitiveRuntime(value);
}

function normalizeObject(value, fields, locks) {
  if (!isPlainJsonObject(value)) throw new NewApiIncompatibleError();
  const result = Object.create(null);
  for (const field of fields) {
    const normalized = normalizeField(value, field, locks);
    if (normalized !== undefined) result[field.output] = normalized;
  }
  return Object.freeze(result);
}

/**
 * Normalizes unknown JSON through a compiled envelope/shape contract and keeps
 * only allowlisted projections plus a bounded value-free shape summary.
 *
 * @param {ReturnType<typeof compileCapabilityProfile>["capabilities"][string]} capability
 * @param {unknown} raw
 * @param {{ shapeDepth: number, shapeEntries: number }} limits
 */
export function normalizeCapabilityResponse(capability, raw, limits) {
  for (const outcome of capability.response.outcomes) {
    const located = readJsonPath(raw, outcome.path);
    if (located.found && matchesAny(located.value, outcome.values)) {
      throwOutcome(outcome.error);
    }
  }

  const envelope = capability.response.envelope;
  if (envelope.success !== undefined) {
    const indicator = readJsonPath(raw, envelope.success.path);
    if (!indicator.found || !matchesAny(indicator.value, envelope.success.values)) {
      throw new NewApiIncompatibleError();
    }
  }
  let payload = raw;
  if (envelope.kind === "path") {
    const located = readJsonPath(raw, envelope.dataPath);
    if (!located.found) throw new NewApiIncompatibleError();
    payload = located.value;
  }

  const locks = new Set();
  const shape = capability.response.shape;
  let data;
  if (shape.kind === "object") {
    data = normalizeObject(payload, shape.fields, locks);
  } else if (shape.kind === "collection") {
    if (!Array.isArray(payload)) throw new NewApiIncompatibleError();
    data = Object.freeze(payload.map((item) =>
      normalizeObject(item, shape.item.fields, locks)
    ));
  } else {
    data = normalizeField(payload, shape.field, locks);
  }

  return Object.freeze({
    data,
    shapeSummary: summarizeJsonShape(raw, limits),
    writeLockReasons: Object.freeze([...locks].sort()),
  });
}

export const SOURCE_CONFIRMED_READ_ROUTES = DEFAULT_READS;
export const SOURCE_CONFIRMED_SINGLE_CHANNEL_ROUTES = SINGLE_CHANNEL_READS;
