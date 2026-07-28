import { lstat, readFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { pathToFileURL } from 'node:url';
import { sha256 } from './release-common.mjs';

const ARCHIVE_NAME = /^system-plus-((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\.tar\.gz$/;
const SHA256 = /^[0-9a-fA-F]{64}$/;

function invalid() {
  return new Error('SPDX release SBOM is invalid.');
}

async function readRegularJson(path) {
  const info = await lstat(path);
  if (!info.isFile() || info.isSymbolicLink() || info.size < 2 || info.size > 16 * 1024 * 1024) throw invalid();
  try {
    return JSON.parse(await readFile(path, 'utf8'));
  } catch {
    throw invalid();
  }
}

export async function verifySpdxSbom(options) {
  if (!options?.sbomPath || !options?.archivePath) throw invalid();
  const archiveInfo = await lstat(options.archivePath);
  const archiveName = basename(options.archivePath);
  const archiveMatch = ARCHIVE_NAME.exec(archiveName);
  if (!archiveInfo.isFile() || archiveInfo.isSymbolicLink() || !archiveMatch) throw invalid();
  const version = archiveMatch[1];
  const archiveDigest = sha256(await readFile(options.archivePath));
  const sbom = await readRegularJson(options.sbomPath);
  if (sbom === null || typeof sbom !== 'object' || Array.isArray(sbom)
      || sbom.spdxVersion !== 'SPDX-2.3' || sbom.dataLicense !== 'CC0-1.0'
      || sbom.SPDXID !== 'SPDXRef-DOCUMENT' || sbom.name !== archiveName
      || typeof sbom.documentNamespace !== 'string' || !sbom.documentNamespace.startsWith('https://')
      || sbom.creationInfo === null || typeof sbom.creationInfo !== 'object'
      || !Array.isArray(sbom.creationInfo.creators) || sbom.creationInfo.creators.length === 0
      || !Array.isArray(sbom.packages) || !Array.isArray(sbom.relationships)) {
    throw invalid();
  }
  const systemPackage = sbom.packages.find((entry) => entry !== null && typeof entry === 'object'
    && entry.name === 'system-plus' && entry.versionInfo === version && typeof entry.SPDXID === 'string');
  const archiveChecksum = systemPackage?.checksums?.find((checksum) => checksum !== null && typeof checksum === 'object'
    && checksum.algorithm === 'SHA256' && typeof checksum.checksumValue === 'string');
  if (!systemPackage || systemPackage.packageFileName !== archiveName
      || archiveChecksum?.checksumValue.toLowerCase() !== archiveDigest) throw invalid();
  const describesPackage = sbom.relationships.some((entry) => entry !== null && typeof entry === 'object'
    && entry.spdxElementId === 'SPDXRef-DOCUMENT'
    && entry.relatedSpdxElement === systemPackage.SPDXID
    && entry.relationshipType === 'DESCRIBES');
  if (!describesPackage) throw invalid();

  const checksumOwners = [...sbom.packages, ...(Array.isArray(sbom.files) ? sbom.files : [])];
  for (const owner of checksumOwners) {
    if (owner === null || typeof owner !== 'object' || owner.checksums === undefined) continue;
    if (!Array.isArray(owner.checksums)) throw invalid();
    for (const checksum of owner.checksums) {
      if (checksum === null || typeof checksum !== 'object' || typeof checksum.algorithm !== 'string'
          || typeof checksum.checksumValue !== 'string'
          || (checksum.algorithm === 'SHA256' && !SHA256.test(checksum.checksumValue))) {
        throw invalid();
      }
    }
  }
  return Object.freeze({ packageVersion: version, archiveName: basename(options.archivePath) });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv.length !== 4) throw new Error('Usage: node scripts/verify-sbom.mjs <sbom.spdx.json> <archive.tar.gz>');
  const result = await verifySpdxSbom({ sbomPath: process.argv[2], archivePath: process.argv[3] });
  console.log(`Verified SPDX 2.3 SBOM for ${result.archiveName}.`);
}
