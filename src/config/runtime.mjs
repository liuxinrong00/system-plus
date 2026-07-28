import { mkdir, readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { SafeError } from '../shared/core.mjs';
import { DEVELOPMENT_SOURCE_SHA } from '../shared/release-metadata.mjs';
import { loadOrCreateSecretFile, readSecretFile } from './secret-file.mjs';
import {
  RUNTIME_CONFIG_KEYS,
  RUNTIME_CONFIG_VERSION,
  RUNTIME_EXECUTION_MODES,
  isLoopbackHost,
  parseRuntimeConfigJson,
  parseRuntimeConfigV1,
  projectRuntimeEnvironment,
  validateRuntimeTransport,
} from './schema.mjs';
import {
  CLOUDFLARE_BINDING_NAMES,
  CLOUDFLARE_BINDING_PROJECTION_KEYS,
  CLOUDFLARE_BINDING_PROJECTION_VERSION,
  projectCloudflareBindings,
  validateCloudflareBindingProjection,
} from './bindings.mjs';

export {
  RUNTIME_CONFIG_KEYS,
  RUNTIME_CONFIG_VERSION,
  RUNTIME_EXECUTION_MODES,
  CLOUDFLARE_BINDING_NAMES,
  CLOUDFLARE_BINDING_PROJECTION_KEYS,
  CLOUDFLARE_BINDING_PROJECTION_VERSION,
  isLoopbackHost,
  parseRuntimeConfigJson,
  parseRuntimeConfigV1,
  projectCloudflareBindings,
  projectRuntimeEnvironment,
  validateCloudflareBindingProjection,
  validateRuntimeTransport,
};

export const RUNTIME_ASSEMBLY_KEYS = Object.freeze([
  'authRoot',
  'fingerprintKey',
  'loginRateLimitKey',
  'clock',
  'adapters',
  'bindings',
  'releaseMetadata',
]);
export const RUNTIME_ASSEMBLY_SOURCES = Object.freeze(['local', 'cloudflare', 'test']);
export const EXPECTED_RELEASE_SOURCE_SHA_ENV = 'SYSTEM_PLUS_EXPECTED_SOURCE_SHA';

const RUNTIME_KEY_SET = new Set(RUNTIME_CONFIG_KEYS);
const ASSEMBLY_KEY_SET = new Set(RUNTIME_ASSEMBLY_KEYS);
const FULL_SOURCE_SHA = /^[0-9a-f]{40}$/;

function invalidReleaseMetadata() {
  throw new SafeError('RELEASE_METADATA_INVALID', 'Release metadata is invalid.', 503);
}

/**
 * Validate the closed assembly-only release expectation used by local, test,
 * and Cloudflare composition. This value is intentionally not runtime JSON.
 * @param {unknown} value
 * @param {{production?: boolean}} options
 */
export function validateExpectedReleaseIdentity(value, options = {}) {
  const production = options.production === true;
  if (value === undefined) {
    if (production) invalidReleaseMetadata();
    return undefined;
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)
      || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
    invalidReleaseMetadata();
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const keys = Reflect.ownKeys(descriptors);
  if (keys.length !== 2 || !keys.includes('version') || !keys.includes('sourceSha')
      || keys.some((key) => typeof key !== 'string' || !Object.hasOwn(descriptors[key], 'value'))) {
    invalidReleaseMetadata();
  }
  const version = descriptors.version.value;
  const sourceSha = descriptors.sourceSha.value;
  if (version !== 1 || typeof sourceSha !== 'string'
      || (sourceSha !== DEVELOPMENT_SOURCE_SHA && !FULL_SOURCE_SHA.test(sourceSha))
      || (production && sourceSha === DEVELOPMENT_SOURCE_SHA)) {
    invalidReleaseMetadata();
  }
  return Object.freeze({ version:1, sourceSha });
}

/**
 * Project the one process-owned local deployment input without validating or
 * copying the provider-owned environment object around it.
 * @param {unknown} environment
 * @param {{production?: boolean}} options
 */
export function loadExpectedReleaseIdentity(environment, options = {}) {
  if (environment === null || (typeof environment !== 'object' && typeof environment !== 'function')) {
    invalidReleaseMetadata();
  }
  const descriptor = Object.getOwnPropertyDescriptor(environment, EXPECTED_RELEASE_SOURCE_SHA_ENV);
  if (descriptor === undefined) return validateExpectedReleaseIdentity(undefined, options);
  if (!Object.hasOwn(descriptor, 'value') || typeof descriptor.value !== 'string') invalidReleaseMetadata();
  return validateExpectedReleaseIdentity({ version:1, sourceSha:descriptor.value }, options);
}

function invalidAssembly(message) {
  throw new SafeError('RUNTIME_ASSEMBLY_INVALID', message, 503);
}

function exactAssembly(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
      || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
    invalidAssembly('Runtime assembly must be an object.');
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== 'string' || (!RUNTIME_KEY_SET.has(key) && !ASSEMBLY_KEY_SET.has(key))
        || !Object.hasOwn(descriptors[key], 'value')) {
      throw new SafeError('RUNTIME_ASSEMBLY_UNKNOWN_KEY', 'Runtime assembly contains an unsupported field.', 503);
    }
  }
  return value;
}

function exactSecret(value) {
  if (!(value instanceof Uint8Array) || value.byteLength !== 32) {
    throw new SafeError('RUNTIME_SECRET_INVALID', 'Runtime secrets must be 32-byte values.', 503);
  }
  return value;
}

export function assembleRuntimeConfig(value, options = {}) {
  const input = exactAssembly(value);
  const source = options.source ?? 'local';
  if (!RUNTIME_ASSEMBLY_SOURCES.includes(source)) invalidAssembly('Runtime assembly source is invalid.');
  const hasBindings = Object.hasOwn(input, 'bindings');
  if (source === 'local' && hasBindings) invalidAssembly('Local runtime assembly cannot contain Cloudflare bindings.');
  if (source === 'cloudflare' && !hasBindings) invalidAssembly('Cloudflare runtime assembly requires its owned binding projection.');
  const runtimeDocument = {};
  for (const key of RUNTIME_CONFIG_KEYS) {
    if (Object.hasOwn(input, key)) runtimeDocument[key] = input[key];
  }
  const runtime = parseRuntimeConfigV1(runtimeDocument, options);
  const releaseMetadata = validateExpectedReleaseIdentity(
    Object.hasOwn(input, 'releaseMetadata') ? input.releaseMetadata : undefined,
    { production:runtime.production },
  );
  const requireSecrets = options.requireSecrets !== false;
  const assembly = {};
  for (const key of ['authRoot', 'fingerprintKey', 'loginRateLimitKey']) {
    if (Object.hasOwn(input, key)) assembly[key] = exactSecret(input[key]);
    else if (requireSecrets) throw new SafeError('RUNTIME_SECRET_INVALID', 'Required runtime secrets are unavailable.', 503);
  }
  if (Object.hasOwn(input, 'clock')) {
    if (input.clock === null || (typeof input.clock !== 'object' && typeof input.clock !== 'function')
        || typeof input.clock.now !== 'function') {
      invalidAssembly('Runtime clock is invalid.');
    }
    assembly.clock = input.clock;
  }
  if (hasBindings) assembly.bindings = validateCloudflareBindingProjection(input.bindings, runtime.executionMode);
  if (Object.hasOwn(input, 'adapters')) assembly.adapters = input.adapters;
  if (releaseMetadata !== undefined) assembly.releaseMetadata = releaseMetadata;
  const runtimeSource = source === 'cloudflare' ? 'cloudflare-worker' : 'local-node';
  return Object.freeze({ ...runtime, ...assembly, runtimeSource });
}

export function withValidatedTransport(config) {
  return Object.freeze({ ...config, ...validateRuntimeTransport(config) });
}

async function secret(path, allowCreate) {
  const options = {
    minBytes: 32,
    maxBytes: 32,
    errorCode: 'RUNTIME_SECRET_INVALID',
    errorMessage: 'Runtime secret files must be 32-byte owner-only regular files.',
  };
  return allowCreate
    ? loadOrCreateSecretFile(path, options)
    : readSecretFile(path, options);
}

function unreadableConfig(cause) {
  const error = new SafeError('RUNTIME_CONFIG_UNREADABLE', 'Runtime configuration could not be read.', 503);
  error.cause = cause;
  return error;
}

export async function loadRuntimeConfig(path, options = {}) {
  const environment = options.environment ?? process.env;
  const locator = path === undefined ? environment.SYSTEM_PLUS_CONFIG : path;
  const configuredRuntime = locator !== undefined && locator !== null && locator !== '';
  let runtime;
  if (configuredRuntime) {
    if (typeof locator !== 'string' || locator.length > 4_096 || /[\u0000-\u001f\u007f]/.test(locator)) {
      throw new SafeError('RUNTIME_CONFIG_PATH_INVALID', 'Runtime configuration path is invalid.', 503);
    }
    let text;
    try {
      text = await readFile(resolve(locator), 'utf8');
    } catch (error) {
      throw unreadableConfig(error);
    }
    runtime = parseRuntimeConfigJson(text, {
      baseDirectory: options.baseDirectory ?? process.cwd(),
      environment,
    });
  } else {
    runtime = parseRuntimeConfigV1(
      projectRuntimeEnvironment({ version: RUNTIME_CONFIG_VERSION }, environment),
      { baseDirectory: options.baseDirectory ?? process.cwd() },
    );
  }
  const releaseMetadata = loadExpectedReleaseIdentity(environment, { production:runtime.production });

  let authRoot;
  let fingerprintKey;
  let loginRateLimitKey;
  try {
    authRoot = await secret(resolve(runtime.secretDirectory, 'auth-root.key'), !configuredRuntime);
    fingerprintKey = await secret(resolve(runtime.secretDirectory, 'fingerprint.key'), !configuredRuntime);
    loginRateLimitKey = await secret(resolve(runtime.secretDirectory, 'login-rate-limit.key'), !configuredRuntime);
    await mkdir(runtime.dataDirectory, { recursive: true });
    return assembleRuntimeConfig({
      ...runtime,
      authRoot,
      fingerprintKey,
      loginRateLimitKey,
      ...(releaseMetadata === undefined ? {} : { releaseMetadata }),
    }, { source:'local' });
  } catch (error) {
    authRoot?.fill(0);
    fingerprintKey?.fill(0);
    loginRateLimitKey?.fill(0);
    throw error;
  }
}
