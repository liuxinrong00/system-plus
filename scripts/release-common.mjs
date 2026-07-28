import { createHash } from 'node:crypto';
import { lstat, readdir, readFile } from 'node:fs/promises';
import { basename, join, relative, resolve, sep } from 'node:path';
import {
  DEVELOPMENT_SOURCE_SHA,
  parseReleaseMetadata,
} from '../src/shared/release-metadata.mjs';

export const BUILD_MANIFEST_VERSION = 1;
export const BUILD_MANIFEST_FORMAT = 'application/vnd.system-plus.build-manifest.v1+json';
export const MANIFEST_FILE = 'manifest.json';

const FULL_GIT_SHA = /^[0-9a-f]{40}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const PORTABLE_PATH_SEGMENT = /^[A-Za-z0-9._+-]+$/;
const MANIFEST_KEYS = Object.freeze(['version', 'format', 'release', 'files']);
const FILE_KEYS = Object.freeze(['path', 'sha256', 'bytes']);

export function comparePortablePaths(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function manifestError(message = 'Build manifest is invalid.') {
  return new Error(message);
}

function exactRecord(value, keys) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
      || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
    throw manifestError();
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const ownKeys = Object.keys(descriptors);
  if (ownKeys.length !== keys.length || ownKeys.some((key) => !keys.includes(key))) throw manifestError();
  for (const key of keys) {
    if (!Object.hasOwn(descriptors, key) || !Object.hasOwn(descriptors[key], 'value')) throw manifestError();
  }
  return value;
}

export function assertSafeRelativePath(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 240
      || value.startsWith('/') || value.includes('\\') || value.includes('\0')
      || value !== value.normalize('NFC')) {
    throw manifestError('Build manifest contains an unsafe path.');
  }
  const segments = value.split('/');
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..' || !PORTABLE_PATH_SEGMENT.test(segment))) {
    throw manifestError('Build manifest contains an unsafe path.');
  }
  return value;
}

export function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export async function readJson(path, label) {
  let text;
  try {
    text = await readFile(path, 'utf8');
    if (Buffer.byteLength(text) > 8 * 1024 * 1024) throw new Error();
    return JSON.parse(text);
  } catch {
    throw new Error(`${label} is invalid.`);
  }
}

export async function collectRegularFiles(root, options = {}) {
  const absoluteRoot = resolve(root);
  const excluded = new Set(options.exclude ?? []);
  const output = [];

  async function visit(path) {
    const info = await lstat(path);
    if (info.isSymbolicLink()) throw new Error('Release inputs must not contain symbolic links.');
    if (info.isFile()) {
      const rel = relative(absoluteRoot, path).split(sep).join('/');
      if (rel === '' || rel.startsWith('../')) throw new Error('Release input escaped its root.');
      assertSafeRelativePath(rel);
      if (!excluded.has(rel)) output.push(Object.freeze({ path: rel, absolute: path, bytes: info.size }));
      return;
    }
    if (!info.isDirectory()) throw new Error('Release inputs must contain only regular files and directories.');
    const entries = await readdir(path, { withFileTypes: true });
    entries.sort((left, right) => comparePortablePaths(left.name, right.name));
    for (const entry of entries) await visit(join(path, entry.name));
  }

  await visit(absoluteRoot);
  output.sort((left, right) => comparePortablePaths(left.path, right.path));
  return output;
}

export function migrationContract(registry, supportedRange) {
  if (!Array.isArray(registry) || registry.length === 0) throw new Error('Migration registry is invalid.');
  const versions = registry.map((entry) => entry?.version);
  if (versions.some((version) => !Number.isSafeInteger(version) || version < 1)) throw new Error('Migration registry is invalid.');
  for (let index = 1; index < versions.length; index += 1) {
    if (versions[index] !== versions[index - 1] + 1) throw new Error('Migration registry is invalid.');
  }
  const minimum = supportedRange?.minimum ?? supportedRange?.min ?? supportedRange?.minimumVersion ?? supportedRange?.minVersion;
  const maximum = supportedRange?.maximum ?? supportedRange?.max ?? supportedRange?.maximumVersion ?? supportedRange?.maxVersion;
  const current = versions.at(-1);
  if (!Number.isSafeInteger(minimum) || !Number.isSafeInteger(maximum)
      || minimum < 1 || minimum > current || maximum !== current) {
    throw new Error('Supported migration range is inconsistent with the migration registry.');
  }
  return Object.freeze({ minimum, maximum, current });
}

function sourceEpoch(value, required) {
  if (value === undefined || value === '') {
    if (required) throw new Error('SOURCE_DATE_EPOCH is required for a release build.');
    return 0;
  }
  if (!/^(0|[1-9]\d*)$/.test(value)) throw new Error('SOURCE_DATE_EPOCH is invalid.');
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 0o77777777777) throw new Error('SOURCE_DATE_EPOCH is invalid.');
  return parsed;
}

export function releaseIdentityFromEnvironment(env, packageVersion) {
  const releaseBuild = env.SYSTEM_PLUS_RELEASE_BUILD === '1';
  if (env.SYSTEM_PLUS_RELEASE_BUILD !== undefined && env.SYSTEM_PLUS_RELEASE_BUILD !== '0' && !releaseBuild) {
    throw new Error('SYSTEM_PLUS_RELEASE_BUILD is invalid.');
  }
  if (!releaseBuild) {
    return Object.freeze({ sourceSha: DEVELOPMENT_SOURCE_SHA, sourceEpoch: sourceEpoch(env.SOURCE_DATE_EPOCH, false), production: false });
  }
  if (env.GITHUB_ACTIONS !== 'true' || env.GITHUB_REF_TYPE !== 'tag') throw new Error('Release builds require a GitHub tag context.');
  if (env.GITHUB_REF_NAME !== `v${packageVersion}` || env.GITHUB_REF !== `refs/tags/${env.GITHUB_REF_NAME}`) {
    throw new Error('Release tag and package version do not match.');
  }
  if (!FULL_GIT_SHA.test(env.GITHUB_SHA ?? '')) throw new Error('Release source SHA must be the exact full Git SHA.');
  return Object.freeze({ sourceSha: env.GITHUB_SHA, sourceEpoch: sourceEpoch(env.SOURCE_DATE_EPOCH, true), production: true });
}

export function parseBuildManifest(value, options = {}) {
  const input = exactRecord(value, MANIFEST_KEYS);
  if (input.version !== BUILD_MANIFEST_VERSION || input.format !== BUILD_MANIFEST_FORMAT || !Array.isArray(input.files)) throw manifestError();
  const release = parseReleaseMetadata(input.release, options);
  const seen = new Set();
  let previous = '';
  const files = input.files.map((raw) => {
    const file = exactRecord(raw, FILE_KEYS);
    const path = assertSafeRelativePath(file.path);
    if (path === MANIFEST_FILE || seen.has(path) || (previous !== '' && comparePortablePaths(previous, path) >= 0)) throw manifestError();
    if (!SHA256.test(file.sha256) || !Number.isSafeInteger(file.bytes) || file.bytes < 0) throw manifestError();
    previous = path;
    seen.add(path);
    return Object.freeze({ path, sha256: file.sha256, bytes: file.bytes });
  });
  if (!seen.has('release.json') || !seen.has('package.json')) throw manifestError();
  return Object.freeze({
    version: BUILD_MANIFEST_VERSION,
    format: BUILD_MANIFEST_FORMAT,
    release,
    files: Object.freeze(files),
  });
}

export function archiveBaseName(packageVersion) {
  if (typeof packageVersion !== 'string' || packageVersion.includes('/') || packageVersion.includes('\\')) throw new Error('Package version is invalid.');
  return `system-plus-${packageVersion}`;
}

export function relativeDisplay(path) {
  return basename(path);
}
