import { lstat, readFile, writeFile } from 'node:fs/promises';
import { basename, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  archiveBaseName,
  comparePortablePaths,
  readJson,
  sha256,
} from './release-common.mjs';

const ROOT = resolve(import.meta.dirname, '..');
const LOCKFILE_VERSION = 3;
const SEMVER = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const LOCK_PACKAGE_PATH = /^(?:node_modules\/(?:@[^/]+\/)?[^/]+)(?:\/node_modules\/(?:@[^/]+\/)?[^/]+)*$/;
const NPM_PACKAGE_NAME = /^(?:@[A-Za-z0-9._~-]+\/)?[A-Za-z0-9._~-]+$/;
const MAX_SOURCE_EPOCH = 253_402_300_799;

function invalid(message = 'Dependency SBOM input is invalid.') {
  return new Error(message);
}

function record(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

function sourceEpoch(value) {
  const parsed = typeof value === 'number' ? value : Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > MAX_SOURCE_EPOCH) throw invalid('SOURCE_DATE_EPOCH is invalid.');
  return parsed;
}

function validatedPackageName(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 214
      || !NPM_PACKAGE_NAME.test(value) || value.split('/').some((segment) => segment === '.' || segment === '..')) {
    throw invalid();
  }
  return value;
}

function packageNameFromLockPath(path) {
  if (!LOCK_PACKAGE_PATH.test(path)
      || path.split('/').some((segment) => segment === '.' || segment === '..' || segment.includes('\\'))) throw invalid();
  const tail = path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length);
  const segments = tail.split('/');
  return validatedPackageName(tail.startsWith('@') ? segments.slice(0, 2).join('/') : segments[0]);
}

function packageId(path) {
  return `SPDXRef-Package-${sha256(Buffer.from(path, 'utf8'))}`;
}

function packageUrl(name, version) {
  const encodedName = name.split('/').map((segment) => encodeURIComponent(segment)).join('/');
  return `pkg:npm/${encodedName}@${encodeURIComponent(version)}`;
}

function dependencyNames(entry, key) {
  if (entry[key] === undefined) return [];
  const dependencies = record(entry[key]);
  if (!dependencies) throw invalid();
  return Object.keys(dependencies).map(validatedPackageName).sort(comparePortablePaths);
}

function dependencyCandidates(parentPath, name) {
  const candidates = [];
  if (parentPath !== '') candidates.push(`${parentPath}/node_modules/${name}`);
  let ancestor = parentPath;
  while (ancestor.includes('/node_modules/')) {
    ancestor = ancestor.slice(0, ancestor.lastIndexOf('/node_modules/'));
    candidates.push(`${ancestor}/node_modules/${name}`);
  }
  candidates.push(`node_modules/${name}`);
  return [...new Set(candidates)];
}

function resolveDependency(packages, parentPath, name) {
  return dependencyCandidates(parentPath, name).find((candidate) => packages.has(candidate));
}

function repositoryCoordinates(repository) {
  const url = typeof repository === 'string' ? repository : record(repository)?.url;
  const match = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?$/.exec(url ?? '');
  if (!match || match[1] === '.' || match[1] === '..' || match[2] === '.' || match[2] === '..') throw invalid();
  return { owner: match[1], repository: match[2] };
}

function dependencyPackage(entry, path) {
  const pathName = packageNameFromLockPath(path);
  const name = validatedPackageName(typeof entry.name === 'string' && entry.name !== '' ? entry.name : pathName);
  if (typeof entry.version !== 'string' || entry.version.length === 0 || entry.version.length > 256 || /[\u0000-\u001f\u007f]/.test(entry.version)) throw invalid();
  return {
    name,
    SPDXID: packageId(path),
    versionInfo: entry.version,
    downloadLocation: 'NOASSERTION',
    filesAnalyzed: false,
    licenseConcluded: 'NOASSERTION',
    licenseDeclared: typeof entry.license === 'string' && entry.license !== '' ? entry.license : 'NOASSERTION',
    copyrightText: 'NOASSERTION',
    externalRefs: [{
      referenceCategory: 'PACKAGE-MANAGER',
      referenceType: 'purl',
      referenceLocator: packageUrl(name, entry.version),
    }],
  };
}

function dependencyGraph(lockPackages, root) {
  const packages = new Map();
  for (const path of Object.keys(lockPackages).filter((path) => path !== '').sort(comparePortablePaths)) {
    const entry = record(lockPackages[path]);
    if (!entry) throw invalid();
    packages.set(path, { entry, package: dependencyPackage(entry, path) });
  }

  const reachable = new Set();
  const relationships = [];
  const queue = [{ path: '', entry: root, id: 'SPDXRef-Package-system-plus' }];
  for (let index = 0; index < queue.length; index += 1) {
    const parent = queue[index];
    const required = dependencyNames(parent.entry, 'dependencies');
    const optional = new Set(dependencyNames(parent.entry, 'optionalDependencies'));
    for (const name of [...new Set([...required, ...optional])].sort(comparePortablePaths)) {
      const path = resolveDependency(packages, parent.path, name);
      if (!path) {
        if (optional.has(name)) continue;
        throw invalid();
      }
      const child = packages.get(path);
      relationships.push({
        spdxElementId: parent.id,
        relatedSpdxElement: child.package.SPDXID,
        relationshipType: 'DEPENDS_ON',
      });
      if (!reachable.has(path)) {
        reachable.add(path);
        queue.push({ path, entry: child.entry, id: child.package.SPDXID });
      }
    }
  }

  relationships.sort((left, right) => comparePortablePaths(
    `${left.spdxElementId}\0${left.relatedSpdxElement}`,
    `${right.spdxElementId}\0${right.relatedSpdxElement}`,
  ));
  return {
    packages: [...reachable].sort(comparePortablePaths).map((path) => packages.get(path).package),
    relationships,
  };
}

export async function generateSpdxSbom(options = {}) {
  const packagePath = resolve(options.packagePath ?? join(ROOT, 'package.json'));
  const lockPath = resolve(options.lockPath ?? join(ROOT, 'package-lock.json'));
  const archivePath = resolve(options.archivePath ?? '');
  const outputPath = resolve(options.outputPath ?? '');
  if (!options.archivePath || !options.outputPath) throw invalid();

  const [packageJson, lock, archiveInfo] = await Promise.all([
    readJson(packagePath, 'Package metadata'),
    readJson(lockPath, 'Package lock'),
    lstat(archivePath),
  ]);
  const packageRecord = record(packageJson);
  const lockRecord = record(lock);
  const lockPackages = record(lockRecord?.packages);
  const lockRoot = record(lockPackages?.['']);
  if (!packageRecord || !lockRecord || !lockPackages || !lockRoot
      || lockRecord.lockfileVersion !== LOCKFILE_VERSION
      || lockRecord.name !== packageRecord.name || lockRecord.version !== packageRecord.version
      || packageRecord.name !== 'system-plus' || lockRoot.name !== packageRecord.name
      || packageRecord.license !== 'Apache-2.0' || lockRoot.license !== packageRecord.license
      || typeof packageRecord.version !== 'string' || !SEMVER.test(packageRecord.version)
      || lockRoot.version !== packageRecord.version
      || !archiveInfo.isFile() || archiveInfo.isSymbolicLink()) {
    throw invalid();
  }

  const archiveName = `${archiveBaseName(packageRecord.version)}.tar.gz`;
  const sbomName = `${archiveBaseName(packageRecord.version)}.spdx.json`;
  if (basename(archivePath) !== archiveName || basename(outputPath) !== sbomName) throw invalid();
  const epoch = sourceEpoch(options.sourceEpoch ?? process.env.SOURCE_DATE_EPOCH);
  const archiveDigest = sha256(await readFile(archivePath));
  const repository = repositoryCoordinates(packageRecord.repository);
  const graph = dependencyGraph(lockPackages, lockRoot);
  const rootId = 'SPDXRef-Package-system-plus';
  const sbom = {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: archiveName,
    documentNamespace: `https://github.com/${repository.owner}/${repository.repository}/releases/download/v${encodeURIComponent(packageRecord.version)}/${encodeURIComponent(sbomName)}?archive-sha256=${archiveDigest}`,
    creationInfo: {
      created: new Date(epoch * 1000).toISOString(),
      creators: ['Tool: system-plus/generate-sbom-v1'],
    },
    documentDescribes: [rootId],
    packages: [{
      name: packageRecord.name,
      SPDXID: rootId,
      versionInfo: packageRecord.version,
      packageFileName: archiveName,
      downloadLocation: 'NOASSERTION',
      filesAnalyzed: false,
      checksums: [{ algorithm: 'SHA256', checksumValue: archiveDigest }],
      licenseConcluded: 'NOASSERTION',
      licenseDeclared: packageRecord.license,
      copyrightText: 'NOASSERTION',
      externalRefs: [{
        referenceCategory: 'PACKAGE-MANAGER',
        referenceType: 'purl',
        referenceLocator: packageUrl(packageRecord.name, packageRecord.version),
      }],
    }, ...graph.packages],
    relationships: [{
      spdxElementId: 'SPDXRef-DOCUMENT',
      relatedSpdxElement: rootId,
      relationshipType: 'DESCRIBES',
    }, ...graph.relationships],
  };
  const bytes = `${JSON.stringify(sbom, null, 2)}\n`;
  await writeFile(outputPath, bytes, { encoding: 'utf8', mode: 0o444, flag: 'wx' });
  return Object.freeze({
    archiveName,
    sbomName,
    archiveSha256: archiveDigest,
    sbomSha256: sha256(Buffer.from(bytes)),
    dependencyCount: graph.packages.length,
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv.length !== 4) throw new Error('Usage: node scripts/generate-sbom.mjs <archive.tar.gz> <sbom.spdx.json>');
  const result = await generateSpdxSbom({ archivePath: process.argv[2], outputPath: process.argv[3] });
  console.log(`Generated deterministic SPDX 2.3 SBOM for ${result.archiveName} (${result.sbomSha256}).`);
}
