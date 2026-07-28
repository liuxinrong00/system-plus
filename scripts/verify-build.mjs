import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { MIGRATION_REGISTRY, SUPPORTED_SCHEMA_RANGE } from '../src/db/store.mjs';
import { readReleaseMetadata } from '../src/shared/release-metadata.mjs';
import {
  MANIFEST_FILE,
  collectRegularFiles,
  comparePortablePaths,
  migrationContract,
  parseBuildManifest,
  readJson,
  releaseIdentityFromEnvironment,
} from './release-common.mjs';

const ROOT = resolve(import.meta.dirname, '..');

function packageMetadata(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
      || typeof value.version !== 'string' || value.license !== 'Apache-2.0') {
    throw new Error('Built package metadata is invalid.');
  }
  return value;
}

export async function verifyBuild(options = {}) {
  const root = resolve(options.root ?? ROOT);
  const dist = resolve(options.dist ?? join(root, 'dist'));
  const packageJson = packageMetadata(await readJson(join(dist, 'package.json'), 'Built package metadata'));
  const expectedMigrations = migrationContract(MIGRATION_REGISTRY, SUPPORTED_SCHEMA_RANGE);
  const identity = options.identity ?? releaseIdentityFromEnvironment(options.env ?? process.env, packageJson.version);
  const parseOptions = {
    production: identity.production,
    expectedPackageVersion: packageJson.version,
    expectedSourceSha: identity.sourceSha,
    expectedMigrationRange: expectedMigrations,
  };
  const manifest = parseBuildManifest(await readJson(join(dist, MANIFEST_FILE), 'Build manifest'), parseOptions);

  const actualFiles = await collectRegularFiles(dist);
  const actualPaths = actualFiles.map((file) => file.path);
  const expectedPaths = [...manifest.files.map((file) => file.path), MANIFEST_FILE]
    .sort(comparePortablePaths);
  assert.deepEqual(actualPaths, expectedPaths, 'Build file set does not match the closed manifest.');

  for (const expected of manifest.files) {
    const bytes = await readFile(join(dist, ...expected.path.split('/')));
    if (bytes.length !== expected.bytes) throw new Error(`Build size mismatch: ${expected.path}`);
    const actual = createHash('sha256').update(bytes).digest('hex');
    if (actual !== expected.sha256) throw new Error(`Build manifest mismatch: ${expected.path}`);
  }

  const release = await readReleaseMetadata(join(dist, 'release.json'), parseOptions);
  assert.deepEqual(release, manifest.release, 'Build manifest and release metadata do not match.');
  assert.deepEqual(release.migrations, expectedMigrations, 'Release migration metadata is inconsistent.');
  if (identity.production && release.sourceEpoch !== identity.sourceEpoch) throw new Error('Release source epoch does not match the CI release identity.');
  return Object.freeze({ dist, manifest, release });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = await verifyBuild();
  console.log(`Verified ${result.manifest.files.length} release files.`);
}
