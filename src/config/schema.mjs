import { isIP } from 'node:net';
import { dirname, resolve } from 'node:path';
import { SafeError } from '../shared/core.mjs';

export const RUNTIME_CONFIG_VERSION = 1;
export const RUNTIME_EXECUTION_MODES = Object.freeze(['active', 'frozen', 'restore-verify']);
export const RUNTIME_CONFIG_KEYS = Object.freeze([
  'version',
  'host',
  'port',
  'production',
  'origin',
  'tlsTermination',
  'trustProxyHeaders',
  'sessionCookieSecure',
  'dataDirectory',
  'secretDirectory',
  'databasePath',
  'webRoot',
  'targetConfigPath',
  'auditPrivateKeyPath',
  'auditPublicKeyPath',
  'sessionIdleMs',
  'sessionAbsoluteMs',
  'reauthMs',
  'planMs',
  'workerIntervalMs',
  'workerLeaseMs',
  'reconciliationDelayMs',
  'executionMode',
  'writerEpoch',
]);

const RUNTIME_CONFIG_KEY_SET = new Set(RUNTIME_CONFIG_KEYS);
const EXECUTION_MODE_SET = new Set(RUNTIME_EXECUTION_MODES);
const TLS_TERMINATIONS = new Set(['none', 'trusted-reverse-proxy']);
const MAX_PATH_BYTES = 4_096;
const DEFAULTS = Object.freeze({
  host: '127.0.0.1',
  port: 3_100,
  production: false,
  tlsTermination: 'none',
  trustProxyHeaders: false,
  sessionCookieSecure: false,
  sessionIdleMs: 30 * 60_000,
  sessionAbsoluteMs: 8 * 60 * 60_000,
  reauthMs: 5 * 60_000,
  planMs: 60 * 60_000,
  workerIntervalMs: 250,
  workerLeaseMs: 30_000,
  reconciliationDelayMs: 1_000,
  executionMode: 'active',
  writerEpoch: 1,
});

function fail(code, message) {
  throw new SafeError(code, message, 503);
}

function exactRuntimeRecord(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
      || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
    fail('RUNTIME_CONFIG_TYPE_INVALID', 'Runtime configuration must be an object.');
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== 'string' || !RUNTIME_CONFIG_KEY_SET.has(key)) {
      fail('RUNTIME_CONFIG_UNKNOWN_KEY', 'Runtime configuration contains an unsupported field.');
    }
    if (!Object.hasOwn(descriptors[key], 'value')) {
      fail('RUNTIME_CONFIG_TYPE_INVALID', 'Runtime configuration fields must be data values.');
    }
  }
  return value;
}

function stringValue(value, field, fallback) {
  const selected = value === undefined ? fallback : value;
  if (typeof selected !== 'string' || selected.length === 0 || selected.length > 512
      || /[\u0000-\u001f\u007f]/.test(selected)) {
    fail('RUNTIME_CONFIG_TYPE_INVALID', `Runtime configuration field ${field} must be a bounded string.`);
  }
  return selected;
}

function booleanValue(value, field, fallback) {
  const selected = value === undefined ? fallback : value;
  if (typeof selected !== 'boolean') {
    fail('RUNTIME_CONFIG_TYPE_INVALID', `Runtime configuration field ${field} must be boolean.`);
  }
  return selected;
}

function integerValue(value, field, fallback, min, max) {
  const selected = value === undefined ? fallback : value;
  if (!Number.isSafeInteger(selected)) {
    fail('RUNTIME_CONFIG_TYPE_INVALID', `Runtime configuration field ${field} must be an integer.`);
  }
  if (selected < min || selected > max) {
    fail('RUNTIME_CONFIG_RANGE_INVALID', `Runtime configuration field ${field} is outside its supported range.`);
  }
  return selected;
}

function enumValue(value, field, fallback, allowed) {
  const selected = value === undefined ? fallback : value;
  if (typeof selected !== 'string') {
    fail('RUNTIME_CONFIG_TYPE_INVALID', `Runtime configuration field ${field} must be a string.`);
  }
  if (!allowed.has(selected)) {
    fail('RUNTIME_CONFIG_ENUM_INVALID', `Runtime configuration field ${field} is unsupported.`);
  }
  return selected;
}

function pathValue(value, field, fallback, baseDirectory) {
  const selected = value === undefined ? fallback : value;
  if (typeof selected !== 'string' || selected.length === 0 || Buffer.byteLength(selected, 'utf8') > MAX_PATH_BYTES
      || /[\u0000-\u001f\u007f]/.test(selected)) {
    fail('RUNTIME_CONFIG_PATH_INVALID', `Runtime configuration path ${field} is invalid.`);
  }
  return resolve(baseDirectory, selected);
}

function normalizedHost(value) {
  const host = stringValue(value, 'host', DEFAULTS.host);
  if (host.length > 253 || /[\s/\\]/.test(host)) {
    fail('INSECURE_TRANSPORT_CONFIG', 'The listen host is invalid.');
  }
  return host.toLowerCase();
}

export function isLoopbackHost(value) {
  const host = normalizedHost(value);
  if (host === '::1') return true;
  if (isIP(host) !== 4) return false;
  return Number(host.split('.')[0]) === 127;
}

function originHost(url) {
  return url.hostname.startsWith('[') && url.hostname.endsWith(']')
    ? url.hostname.slice(1, -1).toLowerCase()
    : url.hostname.toLowerCase();
}

function normalizeOrigin(value, host, port, loopback, production) {
  const input = value ?? (loopback ? `http://${host.includes(':') ? `[${host}]` : host}:${port}` : null);
  if (typeof input !== 'string') fail('INSECURE_TRANSPORT_CONFIG', 'A fixed trusted origin is required.');
  let url;
  try {
    url = new URL(input);
  } catch {
    fail('INSECURE_TRANSPORT_CONFIG', 'The trusted origin is invalid.');
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password
      || url.pathname !== '/' || url.search || url.hash) {
    fail('INSECURE_TRANSPORT_CONFIG', 'The trusted origin must be an HTTP(S) origin without credentials, path, query, or fragment.');
  }
  if (loopback && !production && originHost(url) !== host) {
    fail('INSECURE_TRANSPORT_CONFIG', 'A loopback development origin must match the listen host.');
  }
  return url.origin;
}

export function validateRuntimeTransport(configured = {}) {
  if (configured === null || typeof configured !== 'object' || Array.isArray(configured)) {
    fail('INSECURE_TRANSPORT_CONFIG', 'Runtime transport configuration is invalid.');
  }
  const host = normalizedHost(configured.host);
  const port = integerValue(configured.port, 'port', DEFAULTS.port, 1, 65_535);
  const production = booleanValue(configured.production, 'production', DEFAULTS.production);
  const tlsTermination = enumValue(configured.tlsTermination, 'tlsTermination', DEFAULTS.tlsTermination, TLS_TERMINATIONS);
  const trustProxyHeaders = booleanValue(configured.trustProxyHeaders, 'trustProxyHeaders', DEFAULTS.trustProxyHeaders);
  const sessionCookieSecure = booleanValue(configured.sessionCookieSecure, 'sessionCookieSecure', DEFAULTS.sessionCookieSecure);
  const loopback = isLoopbackHost(host);
  const origin = normalizeOrigin(configured.origin, host, port, loopback, production);
  const originProtocol = new URL(origin).protocol;

  if (trustProxyHeaders) fail('INSECURE_TRANSPORT_CONFIG', 'Proxy headers are not trusted; configure the fixed origin instead.');
  if (!loopback && !production) fail('INSECURE_TRANSPORT_CONFIG', 'Non-loopback listening requires production TLS termination.');
  if (production && tlsTermination !== 'trusted-reverse-proxy') fail('INSECURE_TRANSPORT_CONFIG', 'Production requires trusted reverse-proxy TLS termination.');
  if (!production && tlsTermination !== 'none') fail('INSECURE_TRANSPORT_CONFIG', 'TLS termination may only be declared in production mode.');
  if (production && sessionCookieSecure !== true) fail('INSECURE_TRANSPORT_CONFIG', 'Production requires an explicit Secure session-cookie policy.');
  if (production && originProtocol !== 'https:') fail('INSECURE_TRANSPORT_CONFIG', 'Production requires a fixed HTTPS origin.');

  return Object.freeze({
    host,
    port,
    production,
    tlsTermination,
    trustProxyHeaders: false,
    sessionCookieSecure,
    origin,
  });
}

export function parseRuntimeConfigV1(value, options = {}) {
  const input = exactRuntimeRecord(value);
  if (!Object.hasOwn(input, 'version')) {
    fail('RUNTIME_CONFIG_VERSION_REQUIRED', 'Runtime configuration version is required.');
  }
  if (input.version !== RUNTIME_CONFIG_VERSION) {
    fail('RUNTIME_CONFIG_VERSION_UNSUPPORTED', 'Runtime configuration version is unsupported.');
  }

  const baseDirectory = resolve(options.baseDirectory ?? process.cwd());
  const transport = validateRuntimeTransport(input);
  const root = resolve(baseDirectory, '.runtime');
  const dataDirectory = pathValue(input.dataDirectory, 'dataDirectory', root, baseDirectory);
  const secretDirectory = pathValue(input.secretDirectory, 'secretDirectory', resolve(root, 'secrets'), baseDirectory);
  const sessionIdleMs = integerValue(input.sessionIdleMs, 'sessionIdleMs', DEFAULTS.sessionIdleMs, 1_000, 24 * 60 * 60_000);
  const sessionAbsoluteMs = integerValue(input.sessionAbsoluteMs, 'sessionAbsoluteMs', DEFAULTS.sessionAbsoluteMs, 1_000, 30 * 24 * 60 * 60_000);
  const reauthMs = integerValue(input.reauthMs, 'reauthMs', DEFAULTS.reauthMs, 1_000, 15 * 60_000);
  const planMs = integerValue(input.planMs, 'planMs', DEFAULTS.planMs, 1_000, 7 * 24 * 60 * 60_000);
  const workerIntervalMs = integerValue(input.workerIntervalMs, 'workerIntervalMs', DEFAULTS.workerIntervalMs, 50, 60_000);
  const workerLeaseMs = integerValue(input.workerLeaseMs, 'workerLeaseMs', DEFAULTS.workerLeaseMs, 1_000, 5 * 60_000);
  const reconciliationDelayMs = integerValue(input.reconciliationDelayMs, 'reconciliationDelayMs', DEFAULTS.reconciliationDelayMs, 0, 5 * 60_000);
  const executionMode = enumValue(input.executionMode, 'executionMode', DEFAULTS.executionMode, EXECUTION_MODE_SET);
  const writerEpoch = integerValue(input.writerEpoch, 'writerEpoch', DEFAULTS.writerEpoch, 1, Number.MAX_SAFE_INTEGER);

  if (sessionIdleMs > sessionAbsoluteMs) {
    fail('RUNTIME_CONFIG_RELATION_INVALID', 'Session idle duration cannot exceed the absolute session duration.');
  }
  if (workerIntervalMs > workerLeaseMs) {
    fail('RUNTIME_CONFIG_RELATION_INVALID', 'Worker interval cannot exceed the worker lease duration.');
  }

  return Object.freeze({
    version: RUNTIME_CONFIG_VERSION,
    ...transport,
    dataDirectory,
    secretDirectory,
    databasePath: pathValue(input.databasePath, 'databasePath', resolve(dataDirectory, 'system-plus.sqlite'), baseDirectory),
    webRoot: pathValue(input.webRoot, 'webRoot', resolve(baseDirectory, 'src', 'web'), baseDirectory),
    targetConfigPath: input.targetConfigPath === undefined
      ? undefined
      : pathValue(input.targetConfigPath, 'targetConfigPath', undefined, baseDirectory),
    auditPrivateKeyPath: pathValue(input.auditPrivateKeyPath, 'auditPrivateKeyPath', resolve(secretDirectory, 'audit-signing-private.pem'), baseDirectory),
    auditPublicKeyPath: pathValue(input.auditPublicKeyPath, 'auditPublicKeyPath', resolve(dirname(secretDirectory), 'config', 'audit-signing-public.pem'), baseDirectory),
    sessionIdleMs,
    sessionAbsoluteMs,
    reauthMs,
    planMs,
    workerIntervalMs,
    workerLeaseMs,
    reconciliationDelayMs,
    executionMode,
    writerEpoch,
  });
}

export function projectRuntimeEnvironment(document, environment = process.env) {
  const input = exactRuntimeRecord(document);
  if (Object.hasOwn(input, 'port') || environment?.PORT === undefined || environment.PORT === '') {
    return { ...input };
  }
  if (typeof environment.PORT !== 'string' || !/^[0-9]{1,5}$/.test(environment.PORT)) {
    fail('RUNTIME_CONFIG_ENV_INVALID', 'The PORT environment projection is invalid.');
  }
  const port = Number(environment.PORT);
  if (port < 1 || port > 65_535) {
    fail('RUNTIME_CONFIG_ENV_INVALID', 'The PORT environment projection is invalid.');
  }
  return { ...input, port };
}

export function parseRuntimeConfigJson(text, options = {}) {
  if (typeof text !== 'string') {
    fail('RUNTIME_CONFIG_MALFORMED', 'Runtime configuration JSON is malformed.');
  }
  let document;
  try {
    document = JSON.parse(text);
  } catch {
    fail('RUNTIME_CONFIG_MALFORMED', 'Runtime configuration JSON is malformed.');
  }
  return parseRuntimeConfigV1(projectRuntimeEnvironment(document, options.environment), options);
}
