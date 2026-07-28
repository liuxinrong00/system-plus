import { gzipSync } from 'node:zlib';
import { readFile } from 'node:fs/promises';
import { assertSafeRelativePath, collectRegularFiles, comparePortablePaths } from './release-common.mjs';

const TAR_BLOCK = 512;
const NORMALIZED_FILE_MODE = 0o644;
const IMMUTABLE_METADATA_MODE = 0o444;

function writeBytes(header, offset, length, value) {
  const bytes = Buffer.from(value, 'utf8');
  if (bytes.length > length) throw new Error('Release archive path is too long.');
  bytes.copy(header, offset);
}

function writeOctal(header, offset, length, value) {
  const encoded = value.toString(8).padStart(length - 1, '0');
  if (encoded.length !== length - 1) throw new Error('Release archive metadata is out of range.');
  writeBytes(header, offset, length, `${encoded}\0`);
}

function splitTarPath(path) {
  const encoded = Buffer.byteLength(path);
  if (encoded <= 100) return { name: path, prefix: '' };
  for (let index = path.lastIndexOf('/'); index > 0; index = path.lastIndexOf('/', index - 1)) {
    const prefix = path.slice(0, index);
    const name = path.slice(index + 1);
    if (Buffer.byteLength(prefix) <= 155 && Buffer.byteLength(name) <= 100) return { name, prefix };
  }
  throw new Error('Release archive path is too long.');
}

function tarHeader(path, size, sourceEpoch, mode = NORMALIZED_FILE_MODE) {
  const { name, prefix } = splitTarPath(path);
  const header = Buffer.alloc(TAR_BLOCK);
  writeBytes(header, 0, 100, name);
  writeOctal(header, 100, 8, mode);
  writeOctal(header, 108, 8, 0);
  writeOctal(header, 116, 8, 0);
  writeOctal(header, 124, 12, size);
  writeOctal(header, 136, 12, sourceEpoch);
  header.fill(0x20, 148, 156);
  header[156] = 0x30;
  writeBytes(header, 257, 6, 'ustar\0');
  writeBytes(header, 263, 2, '00');
  writeOctal(header, 329, 8, 0);
  writeOctal(header, 337, 8, 0);
  writeBytes(header, 345, 155, prefix);
  let checksum = 0;
  for (const byte of header) checksum += byte;
  const encodedChecksum = checksum.toString(8).padStart(6, '0');
  if (encodedChecksum.length !== 6) throw new Error('Release archive checksum is out of range.');
  writeBytes(header, 148, 8, `${encodedChecksum}\0 `);
  return header;
}

export function createDeterministicArchive(entries, options) {
  if (!Array.isArray(entries) || entries.length === 0) throw new Error('Release archive has no files.');
  const sourceEpoch = options?.sourceEpoch;
  const root = assertSafeRelativePath(options?.root);
  if (!Number.isSafeInteger(sourceEpoch) || sourceEpoch < 0 || sourceEpoch > 0o77777777777) {
    throw new Error('Release archive source epoch is invalid.');
  }
  const sorted = [...entries].sort((left, right) => comparePortablePaths(left.path, right.path));
  const seen = new Set();
  const blocks = [];
  for (const entry of sorted) {
    const path = assertSafeRelativePath(entry.path);
    if (seen.has(path) || !Buffer.isBuffer(entry.bytes)) throw new Error('Release archive entries are invalid.');
    seen.add(path);
    const archivePath = `${root}/${path}`;
    const mode = path === 'release.json' || path === 'manifest.json'
      ? IMMUTABLE_METADATA_MODE
      : NORMALIZED_FILE_MODE;
    blocks.push(tarHeader(archivePath, entry.bytes.length, sourceEpoch, mode), entry.bytes);
    const padding = (TAR_BLOCK - (entry.bytes.length % TAR_BLOCK)) % TAR_BLOCK;
    if (padding > 0) blocks.push(Buffer.alloc(padding));
  }
  blocks.push(Buffer.alloc(TAR_BLOCK * 2));
  const gzip = Buffer.from(gzipSync(Buffer.concat(blocks), { level: 9 }));
  if (gzip.length < 10 || gzip[0] !== 0x1f || gzip[1] !== 0x8b || gzip[3] !== 0) {
    throw new Error('The runtime emitted a non-canonical gzip header.');
  }
  gzip.writeUInt32LE(0, 4);
  gzip[9] = 0xff;
  return gzip;
}

export async function archiveEntriesFromDirectory(root) {
  const entries = [];
  for (const file of await collectRegularFiles(root)) {
    entries.push(Object.freeze({ path: file.path, bytes: await readFile(file.absolute) }));
  }
  return entries;
}
