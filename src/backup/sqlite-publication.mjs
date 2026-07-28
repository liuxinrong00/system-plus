import { randomUUID } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { chmod, link, lstat, mkdir, open, rename, rm } from 'node:fs/promises';
import { dirname, parse, resolve } from 'node:path';
import { SafeError } from '../shared/core.mjs';

const PRIVATE_FILE_MODE = 0o600;
const COPY_BUFFER_BYTES = 64 * 1024;
const publishedCopies = new WeakMap();

function invalidSource() {
  return new SafeError('BACKUP_SOURCE_INVALID', 'Backup source is invalid.', 422);
}

function publicationFailure(cause) {
  const error = new SafeError('RESTORE_PUBLICATION_FAILED', 'The verified database could not be published.', 422);
  error.cause = cause;
  return error;
}

function cleanupFailure(cause) {
  const error = new SafeError('RESTORE_CLEANUP_UNCONFIRMED', 'Restore cleanup could not be confirmed; no replacement was removed.', 500);
  error.cause = cause;
  return error;
}

function sameIdentity(current, expected) {
  const stableIdentity = expected.dev !== 0n || expected.ino !== 0n;
  const fallbackIdentity = expected.birthtimeNs !== 0n;
  return current.isFile()
    && !current.isSymbolicLink()
    && current.dev === expected.dev
    && current.ino === expected.ino
    && (stableIdentity || (fallbackIdentity && current.birthtimeNs === expected.birthtimeNs));
}

async function syncParent(path) {
  if (process.platform === 'win32') return;
  const handle = await open(dirname(path), fsConstants.O_RDONLY);
  try { await handle.sync(); }
  finally { await handle.close(); }
}

async function removeOwnedFile(path, identity) {
  let current;
  try { current = await lstat(path, { bigint: true }); }
  catch (error) {
    if (error?.code === 'ENOENT') { await syncParent(path); return true; }
    throw error;
  }
  if (!sameIdentity(current, identity)) return false;

  const quarantine = resolve(dirname(path), `.${parse(path).base}.remove-${randomUUID()}`);
  try { await rename(path, quarantine); }
  catch (error) {
    if (error?.code === 'ENOENT') { await syncParent(path); return true; }
    throw error;
  }
  const moved = await lstat(quarantine, { bigint: true });
  if (!sameIdentity(moved, identity)) {
    try {
      await link(quarantine, path);
      await rm(quarantine);
      await syncParent(path);
    } catch (restoreError) {
      throw cleanupFailure(restoreError);
    }
    return false;
  }
  await rm(quarantine);
  await syncParent(path);
  return true;
}

async function copyExclusive(source, destination) {
  const before = await lstat(source, { bigint: true });
  if (!before.isFile() || before.isSymbolicLink() || before.size < 1n) throw invalidSource();
  const sourceHandle = await open(source, fsConstants.O_RDONLY);
  let destinationHandle;
  let identity;
  try {
    const opened = await sourceHandle.stat({ bigint: true });
    if (!sameIdentity(opened, before)) throw invalidSource();
    destinationHandle = await open(
      destination,
      fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY,
      PRIVATE_FILE_MODE,
    );
    identity = await destinationHandle.stat({ bigint: true });
    const buffer = Buffer.allocUnsafe(COPY_BUFFER_BYTES);
    let readOffset = 0;
    let writeOffset = 0;
    while (true) {
      const { bytesRead } = await sourceHandle.read(buffer, 0, buffer.length, readOffset);
      if (bytesRead === 0) break;
      readOffset += bytesRead;
      let written = 0;
      while (written < bytesRead) {
        const result = await destinationHandle.write(
          buffer,
          written,
          bytesRead - written,
          writeOffset,
        );
        if (result.bytesWritten < 1) throw publicationFailure();
        written += result.bytesWritten;
        writeOffset += result.bytesWritten;
      }
    }
    await destinationHandle.chmod(PRIVATE_FILE_MODE);
    await destinationHandle.sync();
    await destinationHandle.close();
    destinationHandle = null;
    await syncParent(destination);
    return identity;
  } catch (error) {
    await destinationHandle?.close().catch(() => {});
    if (identity !== undefined && !await removeOwnedFile(destination, identity)) {
      throw cleanupFailure(error);
    }
    throw error;
  } finally {
    await sourceHandle.close().catch(() => {});
  }
}

async function requireVerification(verify, path) {
  const result = await verify(path);
  if (result !== true && result?.valid !== true && result?.ok !== true) {
    throw publicationFailure();
  }
}

/**
 * Publishes a verified backup only at an absent destination. Verification runs
 * on both the private pending copy and the published name. Failure removes only
 * the inode created by this invocation and preserves any raced replacement.
 */
export async function publishVerifiedSqliteCopy({ source, destination, verify }) {
  if (typeof source !== 'string' || source.length < 1
      || typeof destination !== 'string' || destination.length < 1
      || typeof verify !== 'function') {
    throw new TypeError('Verified SQLite publication dependencies are required');
  }
  const publishedPath = resolve(destination);
  await mkdir(dirname(publishedPath), { recursive: true });
  const pendingPath = resolve(
    dirname(publishedPath),
    `.${parse(publishedPath).base}.pending-${randomUUID()}`,
  );
  let pendingIdentity;
  let published = false;
  try {
    pendingIdentity = await copyExclusive(resolve(source), pendingPath);
    await requireVerification(verify, pendingPath);
    await link(pendingPath, publishedPath);
    published = true;
    await chmod(publishedPath, PRIVATE_FILE_MODE);
    await syncParent(publishedPath);
    await requireVerification(verify, publishedPath);
    const current = await lstat(publishedPath, { bigint: true });
    if (!sameIdentity(current, pendingIdentity)) throw cleanupFailure();
    const publishedIdentity = pendingIdentity;
    if (!await removeOwnedFile(pendingPath, pendingIdentity)) throw cleanupFailure();
    pendingIdentity = undefined;
    const result = Object.freeze({ ok: true, path: publishedPath });
    publishedCopies.set(result, Object.freeze({ path: publishedPath, identity: publishedIdentity }));
    return result;
  } catch (error) {
    let cleanupError;
    if (published && pendingIdentity !== undefined) {
      try {
        if (!await removeOwnedFile(publishedPath, pendingIdentity)) cleanupError = cleanupFailure();
      } catch (failure) { cleanupError = failure; }
    }
    if (pendingIdentity !== undefined) {
      try {
        if (!await removeOwnedFile(pendingPath, pendingIdentity)) cleanupError ??= cleanupFailure();
      } catch (failure) { cleanupError ??= failure; }
    }
    if (cleanupError) throw cleanupFailure(new AggregateError([error, cleanupError]));
    throw error instanceof SafeError ? error : publicationFailure(error);
  }
}

/** Removes only the verified destination created by a successful publication. */
export async function removePublishedSqliteCopy(publication) {
  const created = publishedCopies.get(publication);
  if (created === undefined) throw new TypeError('Verified SQLite publication token is invalid');
  publishedCopies.delete(publication);
  try {
    if (!await removeOwnedFile(created.path, created.identity)) throw cleanupFailure();
  } catch (error) {
    throw error instanceof SafeError ? error : cleanupFailure(error);
  }
}
