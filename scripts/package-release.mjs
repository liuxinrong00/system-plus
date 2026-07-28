import { randomUUID } from 'node:crypto';
import { mkdir, rename, rm, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { archiveEntriesFromDirectory, createDeterministicArchive } from './archive.mjs';
import { archiveBaseName, sha256 } from './release-common.mjs';
import { verifyBuild } from './verify-build.mjs';

const ROOT = resolve(import.meta.dirname, '..');

export async function packageRelease(options = {}) {
  const root = resolve(options.root ?? ROOT);
  const dist = resolve(options.dist ?? join(root, 'dist'));
  const output = resolve(options.output ?? join(root, 'release'));
  const verified = await verifyBuild({ root, dist, env: options.env ?? process.env, identity: options.identity });
  const base = archiveBaseName(verified.release.packageVersion);
  const archiveName = `${base}.tar.gz`;
  const checksumName = `${archiveName}.sha256`;
  const staging = `${output}.pending-${process.pid}-${randomUUID()}`;
  await rm(staging, { recursive: true, force: true });
  await mkdir(staging, { recursive: true });
  try {
    const archive = createDeterministicArchive(await archiveEntriesFromDirectory(dist), {
      root: base,
      sourceEpoch: verified.release.sourceEpoch,
    });
    const digest = sha256(archive);
    await writeFile(join(staging, archiveName), archive, { mode: 0o444 });
    await writeFile(join(staging, checksumName), `${digest}  ${archiveName}\n`, { mode: 0o444 });
    await rm(output, { recursive: true, force: true });
    await rename(staging, output);
    return Object.freeze({
      output,
      archivePath: join(output, archiveName),
      checksumPath: join(output, checksumName),
      archiveName,
      checksumName,
      sha256: digest,
      bytes: archive.length,
      release: verified.release,
    });
  } catch (error) {
    await rm(staging, { recursive: true, force: true });
    throw error;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = await packageRelease();
  console.log(`Packaged ${result.archiveName} (${result.sha256}).`);
}
