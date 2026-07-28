import { constants as FS_CONSTANTS } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { SafeError } from './core.mjs';

export const RELEASE_METADATA_VERSION = 1;
export const RELEASE_ARTIFACT_FORMAT = 'application/vnd.system-plus.release.v1+tar+gzip';
export const DEVELOPMENT_SOURCE_SHA = 'development';

const RELEASE_KEYS = Object.freeze([
  'version',
  'packageVersion',
  'sourceSha',
  'sourceEpoch',
  'artifactFormat',
  'migrations',
]);
const MIGRATION_KEYS = Object.freeze(['minimum', 'maximum', 'current']);
const HEALTH_MODES = new Set(['active', 'frozen', 'restore-verify']);
const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const FULL_GIT_SHA = /^[0-9a-f]{40}$/;
const MAX_TAR_EPOCH = 0o77777777777;

const MAX_RELEASE_METADATA_BYTES = 64 * 1024;
const UTF8 = new TextDecoder('utf-8', { fatal: true });

function sameFile(left, right) {
  return left.dev === right.dev
    && left.ino === right.ino
    && left.birthtimeNs === right.birthtimeNs;
}

function stableFile(left, right) {
  return sameFile(left, right)
    && left.mode === right.mode
    && left.nlink === right.nlink
    && left.size === right.size
    && left.mtimeNs === right.mtimeNs
    && left.ctimeNs === right.ctimeNs;
}

function immutableRegularFile(info) {
  return info.isFile()
    && !info.isSymbolicLink()
    && info.size >= 2n
    && info.size <= BigInt(MAX_RELEASE_METADATA_BYTES)
    && (process.platform === 'win32' || (info.mode & 0o222n) === 0n);
}

async function readImmutableReleaseBytes(path) {
  let handle;
  try {
    const beforePath = await lstat(path, { bigint: true });
    if (!immutableRegularFile(beforePath)) throw invalid();
    handle = await open(path, FS_CONSTANTS.O_RDONLY | (FS_CONSTANTS.O_NOFOLLOW ?? 0));
    const before = await handle.stat({ bigint: true });
    if (!immutableRegularFile(before) || !sameFile(beforePath, before)) throw invalid();

    const bytes = Buffer.alloc(Number(before.size));
    const result = await handle.read(bytes, 0, bytes.length, 0);
    const after = await handle.stat({ bigint: true });
    const afterPath = await lstat(path, { bigint: true });
    if (result.bytesRead !== bytes.length
        || !stableFile(before, after)
        || !immutableRegularFile(afterPath)
        || !sameFile(after, afterPath)) {
      throw invalid();
    }
    return bytes;
  } catch (error) {
    if (error?.code === 'RELEASE_METADATA_INVALID') throw error;
    throw invalid();
  } finally {
    await handle?.close().catch(() => {});
  }
}

function invalid() {
  return new SafeError('RELEASE_METADATA_INVALID', 'Release metadata is invalid.', 503);
}

function exactRecord(value, keys) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
      || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) {
    throw invalid();
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const ownKeys = Object.keys(descriptors);
  if (ownKeys.length !== keys.length || ownKeys.some((key) => !keys.includes(key))) throw invalid();
  for (const key of keys) {
    if (!Object.hasOwn(descriptors, key) || !Object.hasOwn(descriptors[key], 'value')) throw invalid();
  }
  return value;
}

function positiveInteger(value) {
  if (!Number.isSafeInteger(value) || value < 1) throw invalid();
  return value;
}

function expectedRange(range) {
  if (range === undefined) return null;
  if (range === null || typeof range !== 'object' || Array.isArray(range)) throw invalid();
  const minimum = range.minimum ?? range.min ?? range.minimumVersion ?? range.minVersion;
  const maximum = range.maximum ?? range.max ?? range.maximumVersion ?? range.maxVersion;
  return { minimum: positiveInteger(minimum), maximum: positiveInteger(maximum) };
}

export function parseReleaseMetadata(value, options = {}) {
  const input = exactRecord(value, RELEASE_KEYS);
  if (input.version !== RELEASE_METADATA_VERSION) throw invalid();
  if (typeof input.packageVersion !== 'string' || !SEMVER.test(input.packageVersion)) throw invalid();
  if (input.sourceSha !== DEVELOPMENT_SOURCE_SHA && !FULL_GIT_SHA.test(input.sourceSha)) throw invalid();
  if (!Number.isSafeInteger(input.sourceEpoch) || input.sourceEpoch < 0 || input.sourceEpoch > MAX_TAR_EPOCH) throw invalid();
  if (input.artifactFormat !== RELEASE_ARTIFACT_FORMAT) throw invalid();

  const rawMigrations = exactRecord(input.migrations, MIGRATION_KEYS);
  const migrations = Object.freeze({
    minimum: positiveInteger(rawMigrations.minimum),
    maximum: positiveInteger(rawMigrations.maximum),
    current: positiveInteger(rawMigrations.current),
  });
  if (migrations.minimum > migrations.current || migrations.current > migrations.maximum) throw invalid();
  if (options.production === true && input.sourceSha === DEVELOPMENT_SOURCE_SHA) throw invalid();
  if (options.expectedPackageVersion !== undefined && input.packageVersion !== options.expectedPackageVersion) throw invalid();
  if (options.expectedSourceSha !== undefined && input.sourceSha !== options.expectedSourceSha) throw invalid();
  const range = expectedRange(options.expectedMigrationRange);
  if (range && (migrations.minimum !== range.minimum || migrations.maximum !== range.maximum)) throw invalid();

  return Object.freeze({
    version: RELEASE_METADATA_VERSION,
    packageVersion: input.packageVersion,
    sourceSha: input.sourceSha,
    sourceEpoch: input.sourceEpoch,
    artifactFormat: RELEASE_ARTIFACT_FORMAT,
    migrations,
  });
}

export function createReleaseMetadata(input) {
  return parseReleaseMetadata({
    version: RELEASE_METADATA_VERSION,
    packageVersion: input.packageVersion,
    sourceSha: input.sourceSha,
    sourceEpoch: input.sourceEpoch,
    artifactFormat: RELEASE_ARTIFACT_FORMAT,
    migrations: input.migrations,
  });
}

export async function readReleaseMetadata(path, options = {}) {
  let value;
  try {
    value = JSON.parse(UTF8.decode(await readImmutableReleaseBytes(path)));
  } catch (error) {
    if (error?.code === 'RELEASE_METADATA_INVALID') throw error;
    throw invalid();
  }
  return parseReleaseMetadata(value, options);
}

export function releaseHealthProjection(metadata, input) {
  const release = parseReleaseMetadata(metadata);
  if (input === null || typeof input !== 'object' || Array.isArray(input)) throw invalid();
  const migrationVersion = positiveInteger(input.migrationVersion);
  if (migrationVersion < release.migrations.minimum || migrationVersion > release.migrations.maximum) throw invalid();
  if (!HEALTH_MODES.has(input.executionMode)) throw invalid();
  return Object.freeze({
    packageVersion: release.packageVersion,
    releaseSha: release.sourceSha,
    migrationVersion,
    supportedMigrationVersions: Object.freeze({
      minimum: release.migrations.minimum,
      maximum: release.migrations.maximum,
    }),
    executionMode: input.executionMode,
  });
}
