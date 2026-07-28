import { createHash, randomUUID } from 'node:crypto';
import { lstat, mkdir, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { MIGRATION_REGISTRY, SUPPORTED_SCHEMA_RANGE } from '../src/db/store.mjs';
import { createReleaseMetadata } from '../src/shared/release-metadata.mjs';
import {
  BUILD_MANIFEST_FORMAT,
  BUILD_MANIFEST_VERSION,
  MANIFEST_FILE,
  collectRegularFiles,
  comparePortablePaths,
  migrationContract,
  releaseIdentityFromEnvironment,
} from './release-common.mjs';

const ROOT = resolve(import.meta.dirname, '..');
const INCLUDE = Object.freeze([
  'src',
  'ops',
  'package.json',
  'package-lock.json',
  'LICENSE',
  'README.md',
  'SECURITY.md',
  'RELEASES.md',
]);

async function copyInput(source, destination) {
  const info = await lstat(source);
  if (info.isSymbolicLink()) throw new Error('Build inputs must not contain symbolic links.');
  if (info.isFile()) {
    const bytes = await readFile(source);
    await mkdir(dirname(destination), { recursive: true });
    await writeFile(destination, bytes, { mode: 0o644 });
    return;
  }
  if (!info.isDirectory()) throw new Error('Build inputs must contain only regular files and directories.');
  await mkdir(destination, { recursive: true });
  const entries = await readdir(source, { withFileTypes: true });
  entries.sort((left, right) => comparePortablePaths(left.name, right.name));
  for (const entry of entries) await copyInput(join(source, entry.name), join(destination, entry.name));
}

function packageMetadata(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
      || typeof value.version !== 'string' || value.license !== 'Apache-2.0') {
    throw new Error('Package metadata is invalid.');
  }
  return value;
}

export async function build(options = {}) {
  const root = resolve(options.root ?? ROOT);
  const dist = resolve(options.dist ?? join(root, 'dist'));
  const env = options.env ?? process.env;
  const staging = `${dist}.pending-${process.pid}-${randomUUID()}`;
  await rm(staging, { recursive: true, force: true });
  try {
    const packageJson = packageMetadata(JSON.parse(await readFile(join(root, 'package.json'), 'utf8')));
    const identity = releaseIdentityFromEnvironment(env, packageJson.version);
    const migrations = migrationContract(MIGRATION_REGISTRY, SUPPORTED_SCHEMA_RANGE);
    const release = createReleaseMetadata({
      packageVersion: packageJson.version,
      sourceSha: identity.sourceSha,
      sourceEpoch: identity.sourceEpoch,
      migrations,
    });

    for (const item of INCLUDE) await copyInput(join(root, item), join(staging, item));
    await writeFile(join(staging, 'release.json'), `${JSON.stringify(release, null, 2)}\n`, { mode: 0o444 });

    const files = [];
    for (const file of await collectRegularFiles(staging, { exclude: [MANIFEST_FILE] })) {
      const bytes = await readFile(file.absolute);
      files.push(Object.freeze({
        path: file.path,
        sha256: createHash('sha256').update(bytes).digest('hex'),
        bytes: bytes.length,
      }));
    }
    const manifest = Object.freeze({
      version: BUILD_MANIFEST_VERSION,
      format: BUILD_MANIFEST_FORMAT,
      release,
      files: Object.freeze(files),
    });
    await writeFile(join(staging, MANIFEST_FILE), `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o444 });
    await rm(dist, { recursive: true, force: true });
    await rename(staging, dist);
    return Object.freeze({ dist, manifest, release });
  } catch (error) {
    await rm(staging, { recursive: true, force: true });
    throw error;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = await build();
  console.log(`Built ${result.manifest.files.length} release files.`);
}
