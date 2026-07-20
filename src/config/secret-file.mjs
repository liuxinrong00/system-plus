import { constants as fsConstants } from 'node:fs';
import { lstat, mkdir, open } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { SafeError } from '../shared/core.mjs';

const PRIVATE_FILE_MODE = 0o600;
const PRIVATE_DIRECTORY_MODE = 0o700;

function invalidSecret(options, cause) {
  const error = new SafeError(options.errorCode, options.errorMessage, 503);
  error.cause = cause;
  return error;
}

function validateOptions(options) {
  if (!options || !Number.isSafeInteger(options.minBytes) || !Number.isSafeInteger(options.maxBytes)
      || options.minBytes < 1 || options.maxBytes < options.minBytes
      || typeof options.errorCode !== 'string' || typeof options.errorMessage !== 'string') {
    throw new TypeError('Secret file options are invalid');
  }
  return options;
}

async function assertPrivateDirectory(path, options) {
  const info = await lstat(path);
  if (!info.isDirectory() || info.isSymbolicLink()) throw invalidSecret(options);
  if (process.platform !== 'win32' && (info.mode & 0o077) !== 0) throw invalidSecret(options);
}

export async function readSecretFile(path, inputOptions) {
  const options = validateOptions(inputOptions);
  const target = resolve(path);
  let handle;
  let owned;
  let returned = false;
  try {
    const linkInfo = await lstat(target);
    if (!linkInfo.isFile() || linkInfo.isSymbolicLink()) throw invalidSecret(options);
    handle = await open(target, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
    const info = await handle.stat();
    if (!info.isFile() || info.size < options.minBytes || info.size > options.maxBytes) {
      throw invalidSecret(options);
    }
    if (process.platform !== 'win32' && (info.mode & 0o077) !== 0) throw invalidSecret(options);

    owned = Buffer.allocUnsafe(options.maxBytes + 1);
    let offset = 0;
    while (offset < owned.byteLength) {
      const { bytesRead } = await handle.read(owned, offset, owned.byteLength - offset, null);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset < options.minBytes || offset > options.maxBytes) throw invalidSecret(options);
    returned = true;
    return owned.subarray(0, offset);
  } catch (error) {
    if (error instanceof SafeError) throw error;
    throw invalidSecret(options, error);
  } finally {
    await handle?.close().catch(() => {});
    if (!returned) owned?.fill(0);
  }
}

export async function loadOrCreateSecretFile(path, inputOptions) {
  const options = validateOptions(inputOptions);
  if (options.minBytes !== options.maxBytes) throw new TypeError('Generated secret length must be exact');
  try {
    return await readSecretFile(path, options);
  } catch (error) {
    if (error.cause?.code !== 'ENOENT') throw error;
  }

  const target = resolve(path);
  const directory = dirname(target);
  await mkdir(directory, { recursive:true, mode:PRIVATE_DIRECTORY_MODE });
  await assertPrivateDirectory(directory, options);
  const value = randomBytes(options.minBytes);
  let handle;
  try {
    handle = await open(
      target,
      fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY,
      PRIVATE_FILE_MODE,
    );
    await handle.writeFile(value);
    await handle.sync();
    return Buffer.from(value);
  } catch (error) {
    if (error?.code === 'EEXIST') return readSecretFile(target, options);
    throw invalidSecret(options, error);
  } finally {
    await handle?.close().catch(() => {});
    value.fill(0);
  }
}
