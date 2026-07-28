import { lstat, readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { archiveEntriesFromDirectory, createDeterministicArchive } from './archive.mjs';
import { archiveBaseName, sha256 } from './release-common.mjs';
import { verifyBuild } from './verify-build.mjs';

const ROOT = resolve(import.meta.dirname, '..');
const SHA256_LINE = /^([0-9a-f]{64})  ([A-Za-z0-9._+-]+)\n$/;

async function regularFile(path, label) {
  const info = await lstat(path);
  if (!info.isFile() || info.isSymbolicLink()) throw new Error(`${label} must be a regular file.`);
  return info;
}

export async function verifyRelease(options = {}) {
  const root = resolve(options.root ?? ROOT);
  const dist = resolve(options.dist ?? join(root, 'dist'));
  const output = resolve(options.output ?? join(root, 'release'));
  const verified = await verifyBuild({ root, dist, env: options.env ?? process.env, identity: options.identity });
  const base = archiveBaseName(verified.release.packageVersion);
  const archiveName = `${base}.tar.gz`;
  const checksumName = `${archiveName}.sha256`;
  const archivePath = join(output, archiveName);
  const checksumPath = join(output, checksumName);
  await regularFile(archivePath, 'Release archive');
  await regularFile(checksumPath, 'Release checksum');

  const archive = await readFile(archivePath);
  const checksumText = await readFile(checksumPath, 'utf8');
  const checksum = SHA256_LINE.exec(checksumText);
  if (!checksum || checksum[2] !== archiveName) throw new Error('Release checksum file is invalid.');
  const digest = sha256(archive);
  if (checksum[1] !== digest) throw new Error('Release archive checksum does not match.');

  const expected = createDeterministicArchive(await archiveEntriesFromDirectory(dist), {
    root: base,
    sourceEpoch: verified.release.sourceEpoch,
  });
  if (!archive.equals(expected)) throw new Error('Release archive bytes do not match the deterministic build output.');
  return Object.freeze({
    archivePath,
    checksumPath,
    archiveName,
    checksumName,
    sha256: digest,
    bytes: archive.length,
    release: verified.release,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = await verifyRelease();
  console.log(`Verified ${result.archiveName} (${result.sha256}).`);
}
