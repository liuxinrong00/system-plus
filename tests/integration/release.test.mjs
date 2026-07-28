import test from 'node:test';
import assert from 'node:assert/strict';
import { chmod, cp, mkdir, mkdtemp, readFile, rm, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { build } from '../../scripts/build.mjs';
import { archiveEntriesFromDirectory, createDeterministicArchive } from '../../scripts/archive.mjs';
import { generateSpdxSbom } from '../../scripts/generate-sbom.mjs';
import { packageRelease } from '../../scripts/package-release.mjs';
import { archiveBaseName, sha256, releaseIdentityFromEnvironment } from '../../scripts/release-common.mjs';
import { verifyBuild } from '../../scripts/verify-build.mjs';
import { verifyRelease } from '../../scripts/verify-release.mjs';
import { verifySpdxSbom } from '../../scripts/verify-sbom.mjs';
import {
  RELEASE_ARTIFACT_FORMAT,
  createReleaseMetadata,
  parseReleaseMetadata,
  readReleaseMetadata,
  releaseHealthProjection,
} from '../../src/shared/release-metadata.mjs';

const ROOT = resolve(import.meta.dirname, '..', '..');
const DEV_ENV = Object.freeze({ SYSTEM_PLUS_RELEASE_BUILD: '0', SOURCE_DATE_EPOCH: '1700000000' });

async function workspace(t) {
  const path = await mkdtemp(join(tmpdir(), 'system-plus-release-test-'));
  t.after(() => rm(path, { recursive: true, force: true }));
  return path;
}

async function builtFixture(t, name = 'fixture') {
  const root = await workspace(t);
  const dist = join(root, `${name}-dist`);
  const output = join(root, `${name}-release`);
  await build({ root: ROOT, dist, env: DEV_ENV });
  return { root, dist, output };
}

async function rewriteClosedRelease(dist, change) {
  const releasePath = join(dist, 'release.json');
  const manifestPath = join(dist, 'manifest.json');
  const release = JSON.parse(await readFile(releasePath, 'utf8'));
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  change(release, manifest);
  const bytes = Buffer.from(`${JSON.stringify(release, null, 2)}\n`);
  await chmod(releasePath, 0o644);
  await writeFile(releasePath, bytes);
  const entry = manifest.files.find((file) => file.path === 'release.json');
  entry.sha256 = sha256(bytes);
  entry.bytes = bytes.length;
  manifest.release = release;
  await chmod(manifestPath, 0o644);
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
}

async function cloneCase(base, root, name) {
  const path = join(root, name);
  await cp(base, path, { recursive: true, force: false, errorOnExist: true });
  return path;
}

async function replaceArchive(output, archiveName, bytes) {
  await chmod(join(output, archiveName), 0o644);
  await chmod(join(output, `${archiveName}.sha256`), 0o644);
  await writeFile(join(output, archiveName), bytes);
  await writeFile(join(output, `${archiveName}.sha256`), `${sha256(bytes)}  ${archiveName}\n`);
}

function archiveModes(bytes) {
  const tar = gunzipSync(bytes);
  const modes = new Map();
  for (let offset = 0; offset + 512 <= tar.length;) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    const field = (start, length) => header.subarray(start, start + length)
      .toString('utf8').replace(/\0.*$/s, '');
    const name = field(0, 100);
    const prefix = field(345, 155);
    const path = prefix === '' ? name : `${prefix}/${name}`;
    const mode = Number.parseInt(field(100, 8).trim(), 8);
    const size = Number.parseInt(field(124, 12).trim(), 8);
    modes.set(path, mode);
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return modes;
}

function indentation(line) {
  return line.length - line.trimStart().length;
}

function yamlScalar(value) {
  return value.replace(/\s+#.*$/, '').trim();
}

function literalBlock(lines, start, parentIndent, end) {
  const value = [];
  let index = start + 1;
  for (; index < end; index += 1) {
    const line = lines[index];
    if (line.trim() !== '' && indentation(line) <= parentIndent) break;
    value.push(line.trim() === '' ? '' : line.slice(parentIndent + 2));
  }
  return { value: value.join('\n'), next: index };
}

function parseWorkflowStep(lines, start, end) {
  const step = { name: yamlScalar(lines[start].trimStart().slice('- name:'.length)), with: {} };
  for (let index = start + 1; index < end;) {
    const match = /^ {8}([a-z][a-z0-9-]*):(.*)$/.exec(lines[index]);
    if (!match) {
      index += 1;
      continue;
    }
    const [, key, remainder] = match;
    const value = yamlScalar(remainder);
    if (value === '|') {
      const block = literalBlock(lines, index, 8, end);
      step[key] = block.value;
      index = block.next;
      continue;
    }
    if (key === 'with' && value === '') {
      index += 1;
      while (index < end && (lines[index].trim() === '' || indentation(lines[index]) > 8)) {
        const child = /^ {10}([a-z][a-z0-9-]*):(.*)$/.exec(lines[index]);
        if (!child) {
          index += 1;
          continue;
        }
        const childValue = yamlScalar(child[2]);
        if (childValue === '|') {
          const block = literalBlock(lines, index, 10, end);
          step.with[child[1]] = block.value;
          index = block.next;
        } else {
          step.with[child[1]] = childValue;
          index += 1;
        }
      }
      continue;
    }
    step[key] = value;
    index += 1;
  }
  return step;
}

function parseReleaseWorkflow(source) {
  const lines = source.split(/\r?\n/);
  const jobsStart = lines.findIndex((line) => line === 'jobs:');
  assert.notEqual(jobsStart, -1, 'workflow must define jobs');
  const headers = [];
  for (let index = jobsStart + 1; index < lines.length; index += 1) {
    const match = /^ {2}([a-z][a-z0-9_-]*):$/.exec(lines[index]);
    if (match) headers.push({ name: match[1], start: index });
  }
  const jobs = new Map();
  for (let headerIndex = 0; headerIndex < headers.length; headerIndex += 1) {
    const header = headers[headerIndex];
    const end = headers[headerIndex + 1]?.start ?? lines.length;
    const job = { permissions: {}, outputs: {}, steps: [] };
    for (let index = header.start + 1; index < end;) {
      const scalar = /^ {4}([a-z][a-z0-9-]*):\s*(.+)$/.exec(lines[index]);
      if (scalar) job[scalar[1]] = yamlScalar(scalar[2]);
      const mapping = /^ {4}(permissions|outputs):$/.exec(lines[index]);
      if (mapping) {
        index += 1;
        while (index < end && (lines[index].trim() === '' || indentation(lines[index]) > 4)) {
          const child = /^ {6}([a-z][a-z0-9-]*):\s*(.+)$/.exec(lines[index]);
          if (child) job[mapping[1]][child[1]] = yamlScalar(child[2]);
          index += 1;
        }
        continue;
      }
      if (lines[index] === '    steps:') {
        index += 1;
        while (index < end) {
          if (!/^ {6}- name:/.test(lines[index])) {
            index += 1;
            continue;
          }
          let stepEnd = index + 1;
          while (stepEnd < end && !/^ {6}- name:/.test(lines[stepEnd])) stepEnd += 1;
          job.steps.push(parseWorkflowStep(lines, index, stepEnd));
          index = stepEnd;
        }
        continue;
      }
      index += 1;
    }
    jobs.set(header.name, job);
  }
  return jobs;
}

function namedStep(job, name) {
  const step = job.steps.find((candidate) => candidate.name === name);
  assert.ok(step, `workflow step is missing: ${name}`);
  return step;
}

test('release metadata is closed, production-safe, and exposes only bounded health fields', () => {
  const metadata = createReleaseMetadata({
    packageVersion: '0.1.0',
    sourceSha: 'development',
    sourceEpoch: 0,
    migrations: { minimum: 1, maximum: 4, current: 4 },
  });
  assert.equal(metadata.artifactFormat, RELEASE_ARTIFACT_FORMAT);
  assert.throws(() => parseReleaseMetadata({ ...metadata, unexpected: true }), { code: 'RELEASE_METADATA_INVALID' });
  assert.throws(() => parseReleaseMetadata(metadata, { production: true }), { code: 'RELEASE_METADATA_INVALID' });
  assert.throws(() => parseReleaseMetadata({ ...metadata, sourceSha: 'abc123' }), { code: 'RELEASE_METADATA_INVALID' });
  assert.throws(() => parseReleaseMetadata({ ...metadata, migrations: { minimum: 2, maximum: 3, current: 4 } }), { code: 'RELEASE_METADATA_INVALID' });
  assert.deepEqual(releaseHealthProjection(metadata, { migrationVersion: 4, executionMode: 'frozen' }), {
    packageVersion: '0.1.0',
    releaseSha: 'development',
    migrationVersion: 4,
    supportedMigrationVersions: { minimum: 1, maximum: 4 },
    executionMode: 'frozen',
  });
  assert.throws(() => releaseHealthProjection(metadata, { migrationVersion: 5, executionMode: 'active' }), { code: 'RELEASE_METADATA_INVALID' });
});

test('release metadata file reader is bounded, immutable, and anchored to exact expectations', async (t) => {
  const root = await workspace(t);
  const metadataPath = join(root, 'release.json');
  const metadata = createReleaseMetadata({
    packageVersion: '0.1.0',
    sourceSha: 'a'.repeat(40),
    sourceEpoch: 1_700_000_000,
    migrations: { minimum: 1, maximum: 4, current: 4 },
  });
  await writeFile(metadataPath, `${JSON.stringify(metadata)}\n`);
  await chmod(metadataPath, 0o444);
  const options = {
    production: true,
    expectedPackageVersion: '0.1.0',
    expectedSourceSha: 'a'.repeat(40),
    expectedMigrationRange: { minimum: 1, maximum: 4 },
  };
  assert.deepEqual(await readReleaseMetadata(metadataPath, options), metadata);
  await assert.rejects(readReleaseMetadata(metadataPath, { ...options, expectedPackageVersion: '0.1.1' }), {
    code: 'RELEASE_METADATA_INVALID',
  });
  await assert.rejects(readReleaseMetadata(metadataPath, { ...options, expectedSourceSha: 'b'.repeat(40) }), {
    code: 'RELEASE_METADATA_INVALID',
  });
  await assert.rejects(readReleaseMetadata(metadataPath, {
    ...options,
    expectedMigrationRange: { minimum: 2, maximum: 4 },
  }), { code: 'RELEASE_METADATA_INVALID' });

  if (process.platform !== 'win32') {
    await chmod(metadataPath, 0o644);
    await assert.rejects(readReleaseMetadata(metadataPath, options), { code: 'RELEASE_METADATA_INVALID' });
  }
  const oversizedPath = join(root, 'oversized-release.json');
  await writeFile(oversizedPath, Buffer.alloc(64 * 1024 + 1, 0x20));
  await chmod(oversizedPath, 0o444);
  await assert.rejects(readReleaseMetadata(oversizedPath, options), { code: 'RELEASE_METADATA_INVALID' });
});

test('closed build verifier rejects changed, added, deleted, traversal, and metadata-tampered files', async (t) => {
  const fixture = await builtFixture(t);
  const casesRoot = join(fixture.root, 'cases');

  const changed = await cloneCase(fixture.dist, casesRoot, 'changed');
  await writeFile(join(changed, 'README.md'), 'changed\n');
  await assert.rejects(verifyBuild({ root: ROOT, dist: changed, env: DEV_ENV }), /Build (size|manifest) mismatch/);

  const added = await cloneCase(fixture.dist, casesRoot, 'added');
  await writeFile(join(added, 'unexpected.txt'), 'unexpected\n');
  await assert.rejects(verifyBuild({ root: ROOT, dist: added, env: DEV_ENV }), /file set does not match/);

  const deleted = await cloneCase(fixture.dist, casesRoot, 'deleted');
  await unlink(join(deleted, 'README.md'));
  await assert.rejects(verifyBuild({ root: ROOT, dist: deleted, env: DEV_ENV }), /file set does not match/);

  const traversal = await cloneCase(fixture.dist, casesRoot, 'traversal');
  const traversalManifestPath = join(traversal, 'manifest.json');
  const traversalManifest = JSON.parse(await readFile(traversalManifestPath, 'utf8'));
  traversalManifest.files[0].path = '../outside';
  await chmod(traversalManifestPath, 0o644);
  await writeFile(traversalManifestPath, `${JSON.stringify(traversalManifest, null, 2)}\n`);
  await assert.rejects(verifyBuild({ root: ROOT, dist: traversal, env: DEV_ENV }), /unsafe path/);

  const metadata = await cloneCase(fixture.dist, casesRoot, 'metadata');
  await rewriteClosedRelease(metadata, (release) => {
    release.packageVersion = '9.9.9';
  });
  await assert.rejects(verifyBuild({ root: ROOT, dist: metadata, env: DEV_ENV }), { code: 'RELEASE_METADATA_INVALID' });

  const migration = await cloneCase(fixture.dist, casesRoot, 'migration');
  await rewriteClosedRelease(migration, (release) => {
    release.migrations.minimum = release.migrations.maximum;
  });
  await assert.rejects(verifyBuild({ root: ROOT, dist: migration, env: DEV_ENV }), { code: 'RELEASE_METADATA_INVALID' });
});

test('identical inputs produce identical archives and verifier rejects content, set, traversal, and archive metadata tampering', async (t) => {
  const root = await workspace(t);
  const firstDist = join(root, 'first-dist');
  const secondDist = join(root, 'second-dist');
  const firstOutput = join(root, 'first-release');
  const secondOutput = join(root, 'second-release');
  await build({ root: ROOT, dist: firstDist, env: DEV_ENV });
  await build({ root: ROOT, dist: secondDist, env: DEV_ENV });
  const first = await packageRelease({ root: ROOT, dist: firstDist, output: firstOutput, env: DEV_ENV });
  const second = await packageRelease({ root: ROOT, dist: secondDist, output: secondOutput, env: DEV_ENV });
  assert.equal(first.sha256, second.sha256);
  assert.deepEqual(await readFile(first.archivePath), await readFile(second.archivePath));
  const modes = archiveModes(await readFile(first.archivePath));
  const archiveRoot = `system-plus-${first.release.packageVersion}`;
  assert.equal(modes.get(`${archiveRoot}/release.json`), 0o444);
  assert.equal(modes.get(`${archiveRoot}/manifest.json`), 0o444);
  assert.equal(modes.get(`${archiveRoot}/package.json`), 0o644);
  await verifyRelease({ root: ROOT, dist: firstDist, output: firstOutput, env: DEV_ENV });
  const sbomPath = join(firstOutput, `${archiveBaseName(first.release.packageVersion)}.spdx.json`);
  const generatedSbom = await generateSpdxSbom({
    archivePath: first.archivePath,
    outputPath: sbomPath,
    sourceEpoch: first.release.sourceEpoch,
  });
  assert.equal(generatedSbom.dependencyCount, 0);
  await verifySpdxSbom({ sbomPath, archivePath: first.archivePath });

  const entries = await archiveEntriesFromDirectory(firstDist);
  const changedBytes = Buffer.from(await readFile(first.archivePath));
  changedBytes[changedBytes.length - 1] ^= 0x01;
  await replaceArchive(firstOutput, first.archiveName, changedBytes);
  await assert.rejects(verifyRelease({ root: ROOT, dist: firstDist, output: firstOutput, env: DEV_ENV }), /deterministic build output/);

  const addedArchive = createDeterministicArchive([...entries, { path: 'unexpected.txt', bytes: Buffer.from('added') }], {
    root: `system-plus-${first.release.packageVersion}`,
    sourceEpoch: first.release.sourceEpoch,
  });
  await replaceArchive(firstOutput, first.archiveName, addedArchive);
  await assert.rejects(verifyRelease({ root: ROOT, dist: firstDist, output: firstOutput, env: DEV_ENV }), /deterministic build output/);

  const deletedArchive = createDeterministicArchive(entries.slice(1), {
    root: `system-plus-${first.release.packageVersion}`,
    sourceEpoch: first.release.sourceEpoch,
  });
  await replaceArchive(firstOutput, first.archiveName, deletedArchive);
  await assert.rejects(verifyRelease({ root: ROOT, dist: firstDist, output: firstOutput, env: DEV_ENV }), /deterministic build output/);

  assert.throws(() => createDeterministicArchive([{ path: '../outside', bytes: Buffer.from('escape') }], {
    root: `system-plus-${first.release.packageVersion}`,
    sourceEpoch: first.release.sourceEpoch,
  }), /unsafe path/);

  const wrongEpoch = createDeterministicArchive(entries, {
    root: `system-plus-${first.release.packageVersion}`,
    sourceEpoch: first.release.sourceEpoch + 1,
  });
  await replaceArchive(firstOutput, first.archiveName, wrongEpoch);
  await assert.rejects(verifyRelease({ root: ROOT, dist: firstDist, output: firstOutput, env: DEV_ENV }), /deterministic build output/);
});

test('CI release identity requires the exact version tag, full source SHA, and source epoch', () => {
  const base = {
    SYSTEM_PLUS_RELEASE_BUILD: '1',
    GITHUB_ACTIONS: 'true',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: 'v0.1.0',
    GITHUB_REF: 'refs/tags/v0.1.0',
    GITHUB_SHA: 'a'.repeat(40),
    SOURCE_DATE_EPOCH: '1700000000',
  };
  assert.deepEqual(releaseIdentityFromEnvironment(base, '0.1.0'), {
    sourceSha: 'a'.repeat(40),
    sourceEpoch: 1_700_000_000,
    production: true,
  });
  assert.throws(() => releaseIdentityFromEnvironment({ ...base, GITHUB_REF_NAME: 'v0.1.1', GITHUB_REF: 'refs/tags/v0.1.1' }, '0.1.0'), /tag and package version/);
  assert.throws(() => releaseIdentityFromEnvironment({ ...base, GITHUB_SHA: 'a'.repeat(12) }, '0.1.0'), /exact full Git SHA/);
  assert.throws(() => releaseIdentityFromEnvironment({ ...base, SOURCE_DATE_EPOCH: undefined }, '0.1.0'), /SOURCE_DATE_EPOCH is required/);
  assert.equal(releaseIdentityFromEnvironment({ GITHUB_SHA: 'b'.repeat(40) }, '0.1.0').sourceSha, 'development');
});

test('release build embeds and verifies the exact CI source identity', async (t) => {
  const root = await workspace(t);
  const dist = join(root, 'release-dist');
  const env = {
    SYSTEM_PLUS_RELEASE_BUILD: '1',
    GITHUB_ACTIONS: 'true',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: 'v0.1.0',
    GITHUB_REF: 'refs/tags/v0.1.0',
    GITHUB_SHA: 'a'.repeat(40),
    SOURCE_DATE_EPOCH: '1700000000',
  };
  await build({ root: ROOT, dist, env });
  const verified = await verifyBuild({ root: ROOT, dist, env });
  assert.equal(verified.release.sourceSha, 'a'.repeat(40));
  assert.equal(verified.release.sourceEpoch, 1_700_000_000);
  await assert.rejects(verifyBuild({ root: ROOT, dist, env: { ...env, GITHUB_SHA: 'b'.repeat(40) } }), {
    code: 'RELEASE_METADATA_INVALID',
  });
});

test('SPDX gate binds the described System Plus package version to the archive name', async (t) => {
  const root = await workspace(t);
  const archivePath = join(root, 'system-plus-0.1.0.tar.gz');
  const sbomPath = join(root, 'system-plus-0.1.0.spdx.json');
  const archiveBytes = Buffer.from('archive-bytes');
  await writeFile(archivePath, archiveBytes);
  const sbom = {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: 'system-plus-0.1.0.tar.gz',
    documentNamespace: 'https://example.invalid/spdx/system-plus-0.1.0',
    creationInfo: { creators: ['Tool: system-plus-test'] },
    packages: [{
      name: 'system-plus',
      versionInfo: '0.1.0',
      packageFileName: 'system-plus-0.1.0.tar.gz',
      SPDXID: 'SPDXRef-Package-system-plus',
      checksums: [{ algorithm: 'SHA256', checksumValue: sha256(archiveBytes) }],
    }],
    relationships: [{
      spdxElementId: 'SPDXRef-DOCUMENT',
      relatedSpdxElement: 'SPDXRef-Package-system-plus',
      relationshipType: 'DESCRIBES',
    }],
  };
  await writeFile(sbomPath, JSON.stringify(sbom));
  assert.deepEqual(await verifySpdxSbom({ sbomPath, archivePath }), {
    packageVersion: '0.1.0',
    archiveName: 'system-plus-0.1.0.tar.gz',
  });
  sbom.packages[0].versionInfo = '0.1.1';
  await writeFile(sbomPath, JSON.stringify(sbom));
  await assert.rejects(verifySpdxSbom({ sbomPath, archivePath }), /SPDX release SBOM is invalid/);
});

test('repository-native dependency SBOM is deterministic and bound to the exact archive digest', async (t) => {
  const root = await workspace(t);
  const first = join(root, 'first');
  const second = join(root, 'second');
  await mkdir(first);
  await mkdir(second);
  const packagePath = join(root, 'package.json');
  const lockPath = join(root, 'package-lock.json');
  const archiveName = 'system-plus-0.1.0.tar.gz';
  const sbomName = 'system-plus-0.1.0.spdx.json';
  const archivePath = join(root, archiveName);
  const packageJson = {
    name: 'system-plus',
    version: '0.1.0',
    license: 'Apache-2.0',
    repository: { type: 'git', url: 'https://github.com/liuxinrong00/system-plus.git' },
    dependencies: { alpha: '1.0.0' },
    devDependencies: { 'dev-only': '9.0.0' },
  };
  const lock = {
    name: 'system-plus',
    version: '0.1.0',
    lockfileVersion: 3,
    requires: true,
    packages: {
      '': {
        name: 'system-plus',
        version: '0.1.0',
        license: 'Apache-2.0',
        dependencies: { alpha: '1.0.0' },
        devDependencies: { 'dev-only': '9.0.0' },
      },
      'node_modules/alpha': { version: '1.0.0', license: 'MIT', dependencies: { beta: '2.0.0' } },
      'node_modules/beta': { version: '2.0.0', license: 'ISC' },
      'node_modules/dev-only': { version: '9.0.0', license: 'MIT', dev: true },
    },
  };
  const archiveBytes = Buffer.from('exact deterministic archive bytes');
  await writeFile(packagePath, `${JSON.stringify(packageJson)}\n`);
  await writeFile(lockPath, `${JSON.stringify(lock)}\n`);
  await writeFile(archivePath, archiveBytes);
  const options = { packagePath, lockPath, archivePath, sourceEpoch: 1_700_000_000 };
  const firstResult = await generateSpdxSbom({ ...options, outputPath: join(first, sbomName) });
  const secondResult = await generateSpdxSbom({ ...options, outputPath: join(second, sbomName) });
  assert.equal(firstResult.dependencyCount, 2);
  assert.equal(firstResult.sbomSha256, secondResult.sbomSha256);
  assert.deepEqual(await readFile(join(first, sbomName)), await readFile(join(second, sbomName)));

  const sbom = JSON.parse(await readFile(join(first, sbomName), 'utf8'));
  assert.equal(sbom.creationInfo.created, '2023-11-14T22:13:20.000Z');
  assert.deepEqual(sbom.packages.map((entry) => entry.name), ['system-plus', 'alpha', 'beta']);
  const rootPackage = sbom.packages[0];
  assert.deepEqual(rootPackage.checksums, [{ algorithm: 'SHA256', checksumValue: sha256(archiveBytes) }]);
  const alpha = sbom.packages.find((entry) => entry.name === 'alpha');
  const beta = sbom.packages.find((entry) => entry.name === 'beta');
  assert.ok(sbom.relationships.some((entry) => entry.spdxElementId === rootPackage.SPDXID
    && entry.relatedSpdxElement === alpha.SPDXID && entry.relationshipType === 'DEPENDS_ON'));
  assert.ok(sbom.relationships.some((entry) => entry.spdxElementId === alpha.SPDXID
    && entry.relatedSpdxElement === beta.SPDXID && entry.relationshipType === 'DEPENDS_ON'));
  await verifySpdxSbom({ sbomPath: join(first, sbomName), archivePath });
  await writeFile(archivePath, 'different archive bytes');
  await assert.rejects(verifySpdxSbom({ sbomPath: join(first, sbomName), archivePath }), /SPDX release SBOM is invalid/);
});

test('release workflow pins actions and transfers only digest-verified unprivileged build outputs', async () => {
  const jobs = parseReleaseWorkflow(await readFile(join(ROOT, '.github', 'workflows', 'release.yml'), 'utf8'));
  assert.deepEqual([...jobs.keys()], ['tests', 'build', 'release']);
  const testsJob = jobs.get('tests');
  const buildJob = jobs.get('build');
  const releaseJob = jobs.get('release');
  assert.deepEqual(testsJob.permissions, { contents: 'read' });
  assert.deepEqual(buildJob.permissions, { contents: 'read' });
  assert.deepEqual(releaseJob.permissions, {
    contents: 'write',
    'id-token': 'write',
    attestations: 'write',
  });
  assert.equal(releaseJob.needs, 'build');

  const allSteps = [...testsJob.steps, ...buildJob.steps, ...releaseJob.steps];
  for (const step of allSteps.filter((candidate) => candidate.uses)) {
    assert.match(step.uses, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@[0-9a-f]{40}$/,
      `${step.name} must use a full immutable action commit`);
  }
  const execution = allSteps.map((step) => `${step.uses ?? ''}\n${step.run ?? ''}`).join('\n');
  assert.doesNotMatch(execution, /anchore\/sbom-action|syft\/main\/install\.sh/i);
  assert.doesNotMatch(execution, /\b(?:curl|wget)\b[^\n]*install\.sh/i);

  const packageStep = namedStep(buildJob, 'Package and verify deterministic release');
  assert.match(packageStep.run, /npm run package-release/);
  assert.match(packageStep.run, /npm run verify-release/);

  const sbomStep = namedStep(buildJob, 'Generate and verify deterministic dependency SBOM');
  assert.match(sbomStep.run, /node scripts\/generate-sbom\.mjs/);
  assert.match(sbomStep.run, /node scripts\/verify-sbom\.mjs/);
  assert.ok(buildJob.steps.indexOf(packageStep) < buildJob.steps.indexOf(sbomStep));
  assert.ok(buildJob.steps.indexOf(sbomStep) < buildJob.steps.indexOf(namedStep(buildJob, 'Transfer verified release bytes')));
  assert.equal(releaseJob.steps.some((step) => /generate-sbom|npm sbom|syft/i.test(step.run ?? '')), false);
  assert.equal(releaseJob.steps.some((step) => /actions\/(?:checkout|setup-node)@/.test(step.uses ?? '')), false);

  assert.deepEqual(buildJob.outputs, {
    'archive-name': '${{ steps.artifact.outputs.archive-name }}',
    'checksum-name': '${{ steps.artifact.outputs.checksum-name }}',
    'sbom-name': '${{ steps.artifact.outputs.sbom-name }}',
    'archive-sha256': '${{ steps.artifact.outputs.archive-sha256 }}',
    'checksum-sha256': '${{ steps.artifact.outputs.checksum-sha256 }}',
    'sbom-sha256': '${{ steps.artifact.outputs.sbom-sha256 }}',
  });
  const identity = namedStep(buildJob, 'Record exact artifact identity').run;
  for (const output of ['archive', 'checksum', 'sbom']) {
    assert.match(identity, new RegExp(`${output}_digest=.*sha256sum`));
    assert.match(identity, new RegExp(`${output}-sha256`));
  }
  const upload = namedStep(buildJob, 'Transfer verified release bytes');
  assert.deepEqual(upload.with.path.split('\n'), [
    'release/${{ steps.artifact.outputs.archive-name }}',
    'release/${{ steps.artifact.outputs.checksum-name }}',
    'release/${{ steps.artifact.outputs.sbom-name }}',
  ]);
  const download = namedStep(releaseJob, 'Retrieve verified release bytes');
  assert.equal(download.with.name, upload.with.name);
  const handoff = namedStep(releaseJob, 'Verify exact artifact handoff').run;
  for (const output of ['archive', 'checksum', 'sbom']) {
    assert.match(handoff, new RegExp(`needs\\.build\\.outputs\\.${output}-sha256`));
  }
  assert.match(handoff, /sha256sum --check --strict/);

  const provenance = namedStep(releaseJob, 'Attest provenance for the exact verified release bytes');
  assert.deepEqual(provenance.with['subject-path'].split('\n'), [
    'release/${{ needs.build.outputs.archive-name }}',
    'release/${{ needs.build.outputs.checksum-name }}',
    'release/${{ needs.build.outputs.sbom-name }}',
  ]);
  const tagIdentity = namedStep(releaseJob, 'Verify tag still targets the exact source commit').run;
  assert.match(tagIdentity, /gh api "repos\/\$\{GITHUB_REPOSITORY\}\/commits\/\$\{GITHUB_REF_NAME\}"/);
  assert.match(tagIdentity, /test "\$tag_sha" = "\$GITHUB_SHA"/);
  const draft = namedStep(releaseJob, 'Assemble verified draft GitHub Release').run;
  for (const asset of ['archive-name', 'checksum-name', 'sbom-name']) assert.match(draft, new RegExp(asset));
  const publish = namedStep(releaseJob, 'Publish the complete draft').run;
  assert.match(publish, /gh release edit "\$GITHUB_REF_NAME" --draft=false$/);
  assert.doesNotMatch(publish, /--latest(?:=|\s|$)/);
});
