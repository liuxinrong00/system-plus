import { SafeError } from '../shared/core.mjs';

export const CLOUDFLARE_BINDING_PROJECTION_VERSION = 1;
export const CLOUDFLARE_BINDING_NAMES = Object.freeze({
  database: 'SYSTEM_PLUS_DATABASE',
  loginLimiter: 'SYSTEM_PLUS_LOGIN_LIMITER',
  mutationQueue: 'SYSTEM_PLUS_MUTATION_QUEUE',
  backupArchive: 'SYSTEM_PLUS_BACKUP_ARCHIVE',
});
export const CLOUDFLARE_BINDING_PROJECTION_KEYS = Object.freeze([
  'version',
  'database',
  'loginLimiter',
  'mutationQueue',
  'backupArchive',
]);

const PROJECTION_KEYS = new Set(CLOUDFLARE_BINDING_PROJECTION_KEYS);
const ACTIVE_REQUIRED_METHODS = Object.freeze({
  database: Object.freeze(['prepare', 'batch', 'exec']),
  loginLimiter: Object.freeze(['idFromName', 'get']),
  mutationQueue: Object.freeze(['send']),
  backupArchive: Object.freeze(['get', 'put']),
});
const RESTORE_DATABASE_METHODS = Object.freeze(['prepare']);
const RESTORE_FORBIDDEN_BINDINGS = Object.freeze(['loginLimiter', 'mutationQueue', 'backupArchive']);

function fail(code, message) {
  throw new SafeError(code, message, 503);
}

function record(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
      || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
    fail('CLOUDFLARE_BINDING_PROJECTION_INVALID', 'Cloudflare binding projection must be an object.');
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== 'string' || !PROJECTION_KEYS.has(key) || !Object.hasOwn(descriptors[key], 'value')) {
      fail('CLOUDFLARE_BINDING_PROJECTION_INVALID', 'Cloudflare binding projection contains an unsupported field.');
    }
  }
  return value;
}

function requiredCapability(projection, name, methods) {
  const capability = projection[name];
  if (capability === undefined || capability === null) {
    fail('CLOUDFLARE_BINDING_REQUIRED', `Required Cloudflare capability ${name} is unavailable.`);
  }
  if ((typeof capability !== 'object' && typeof capability !== 'function')
      || methods.some((method) => typeof capability[method] !== 'function')) {
    fail('CLOUDFLARE_BINDING_CAPABILITY_INVALID', `Cloudflare capability ${name} has an invalid interface.`);
  }
  return capability;
}

function bindingMode(value) {
  if (value !== 'active' && value !== 'frozen' && value !== 'restore-verify') {
    fail('CLOUDFLARE_BINDING_MODE_INVALID', 'Cloudflare binding execution mode is invalid.');
  }
  return value;
}

function rejectRestoreMutationBindings(projection) {
  for (const name of RESTORE_FORBIDDEN_BINDINGS) {
    if (projection[name] !== undefined && projection[name] !== null) {
      fail('CLOUDFLARE_BINDING_MODE_FORBIDDEN', `Cloudflare capability ${name} is forbidden in restore verification mode.`);
    }
  }
}

export function validateCloudflareBindingProjection(value, executionMode = 'active') {
  const projection = record(value);
  const mode = bindingMode(executionMode);
  if (!Object.hasOwn(projection, 'version')) {
    fail('CLOUDFLARE_BINDING_PROJECTION_INVALID', 'Cloudflare binding projection version is required.');
  }
  if (projection.version !== CLOUDFLARE_BINDING_PROJECTION_VERSION) {
    fail('CLOUDFLARE_BINDING_PROJECTION_VERSION_UNSUPPORTED', 'Cloudflare binding projection version is unsupported.');
  }
  if (mode === 'restore-verify') {
    rejectRestoreMutationBindings(projection);
    return Object.freeze({
      version: CLOUDFLARE_BINDING_PROJECTION_VERSION,
      database: requiredCapability(projection, 'database', RESTORE_DATABASE_METHODS),
    });
  }
  return Object.freeze({
    version: CLOUDFLARE_BINDING_PROJECTION_VERSION,
    database: requiredCapability(projection, 'database', ACTIVE_REQUIRED_METHODS.database),
    loginLimiter: requiredCapability(projection, 'loginLimiter', ACTIVE_REQUIRED_METHODS.loginLimiter),
    mutationQueue: requiredCapability(projection, 'mutationQueue', ACTIVE_REQUIRED_METHODS.mutationQueue),
    backupArchive: requiredCapability(projection, 'backupArchive', ACTIVE_REQUIRED_METHODS.backupArchive),
  });
}

export function projectCloudflareBindings(environment) {
  if (environment === null || (typeof environment !== 'object' && typeof environment !== 'function')) {
    fail('CLOUDFLARE_BINDING_PROJECTION_INVALID', 'Cloudflare environment is invalid.');
  }
  return Object.freeze({
    version: CLOUDFLARE_BINDING_PROJECTION_VERSION,
    database: environment[CLOUDFLARE_BINDING_NAMES.database],
    loginLimiter: environment[CLOUDFLARE_BINDING_NAMES.loginLimiter],
    mutationQueue: environment[CLOUDFLARE_BINDING_NAMES.mutationQueue],
    backupArchive: environment[CLOUDFLARE_BINDING_NAMES.backupArchive],
  });
}
