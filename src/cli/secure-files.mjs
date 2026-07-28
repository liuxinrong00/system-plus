import {
  chmod,
  lstat,
  link,
  mkdir,
  open,
  readdir,
  rename,
  rm,
  rmdir,
} from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import { dirname, isAbsolute, parse, resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { CliError, CliUsageError } from "./errors.mjs";

const PRIVATE_FILE_MODE = 0o600;
const PRIVATE_DIRECTORY_MODE = 0o700;
const PUBLIC_FILE_MODE = 0o644;
const createdFiles = new WeakMap();

export function absoluteOperatorPath(value, description = "path") {
  if (typeof value !== "string" || value.length === 0 || value.length > 32_768 || !isAbsolute(value)) {
    throw new CliUsageError("PATH_REQUIRED", `The ${description} must be an absolute path.`);
  }
  const normalized = resolve(value);
  if (normalized === parse(normalized).root) {
    throw new CliUsageError("PATH_UNSAFE", `The ${description} cannot be a filesystem root.`);
  }
  return normalized;
}

export async function pathExists(path) {
  try {
    await lstat(path);
    return true;
  } catch (error) {
    if (error?.code === "ENOENT") {
      return false;
    }
    throw error;
  }
}

export async function assertPathAbsent(path, safeMessage = "The destination already exists.") {
  if (await pathExists(path)) {
    throw new CliError("DESTINATION_EXISTS", safeMessage);
  }
}

export async function createPrivateDirectory(path) {
  await mkdir(path, { recursive: true, mode: PRIVATE_DIRECTORY_MODE });
  await chmod(path, PRIVATE_DIRECTORY_MODE);
}

export async function ensurePrivateDirectory(path) {
  let info;
  try {
    info = await lstat(path);
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
    const created = await mkdir(path, { recursive:true, mode:PRIVATE_DIRECTORY_MODE });
    info = await lstat(path);
    if (created !== undefined) await chmod(path,PRIVATE_DIRECTORY_MODE);
  }
  if (!info.isDirectory() || info.isSymbolicLink()) {
    throw new CliError('DIRECTORY_UNSAFE','The enrollment directory must be a regular directory.');
  }
  if (process.platform !== 'win32' && (info.mode & 0o077) !== 0) {
    throw new CliError('DIRECTORY_PERMISSIONS','The enrollment directory must be owner-only.');
  }
}

function sameEntryIdentity(current, created) {
  const stableIdentity = created.dev !== 0n || created.ino !== 0n;
  const fallbackIdentity = created.birthtimeNs !== 0n;
  return current.dev === created.dev
    && current.ino === created.ino
    && (stableIdentity || (fallbackIdentity && current.birthtimeNs === created.birthtimeNs));
}

function sameFileIdentity(current, created) {
  return current.isFile()
    && !current.isSymbolicLink()
    && current.nlink === 1n
    && sameEntryIdentity(current, created);
}

function sameDirectoryIdentity(current, created) {
  return current.isDirectory()
    && !current.isSymbolicLink()
    && sameEntryIdentity(current, created);
}

function unsafeDirectory(path, message) {
  return new CliError("DESTINATION_PARENT_UNSAFE", message, 1, { path });
}

async function secureParentChain(path) {
  const parent = dirname(resolve(path));
  const root = parse(parent).root;
  const entries = [];
  let current = parent;
  let index = 0;
  const effectiveUser = process.platform === "win32" || typeof process.geteuid !== "function"
    ? null
    : BigInt(process.geteuid());

  while (true) {
    let info;
    try {
      info = await lstat(current, { bigint: true });
    } catch (cause) {
      throw unsafeDirectory(current, "The destination parent chain is unavailable.", { cause });
    }
    if (!info.isDirectory() || info.isSymbolicLink()) {
      throw unsafeDirectory(current, "The destination parent chain must contain only regular directories.");
    }
    if (effectiveUser !== null) {
      const untrustedWritable = (info.mode & 0o022n) !== 0n;
      const sticky = (info.mode & 0o1000n) !== 0n;
      if (index === 0) {
        if (info.uid !== effectiveUser || untrustedWritable) {
          throw unsafeDirectory(current, "The destination parent must be owned by the operator and not shared-writable.");
        }
      } else if (!((info.uid === effectiveUser && !untrustedWritable)
          || (info.uid === 0n && (!untrustedWritable || sticky)))) {
        throw unsafeDirectory(current, "The destination parent chain contains an untrusted directory.");
      }
    }
    entries.push(Object.freeze({ path: current, identity: info }));
    if (current === root) break;
    current = dirname(current);
    index += 1;
  }
  return Object.freeze(entries);
}

async function confirmParentChain(entries) {
  for (const entry of entries) {
    const current = await lstat(entry.path, { bigint: true });
    if (!sameDirectoryIdentity(current, entry.identity)) {
      throw new CliError("FILE_IDENTITY_UNCONFIRMED", "The destination parent chain changed during file creation.");
    }
  }
}

async function confirmCreated(created) {
  await confirmParentChain(created.parentChain);
  const current = await lstat(created.path, { bigint: true });
  if (!sameFileIdentity(current, created.identity)) {
    throw new CliError("FILE_IDENTITY_UNCONFIRMED", "The created file identity could not be confirmed.");
  }
  return true;
}

async function syncParentDirectory(path) {
  if (process.platform === "win32") {
    return;
  }
  const directory = await open(dirname(path), fsConstants.O_RDONLY);
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}

async function removeMatchingCreatedFile(path, identity, parentChain) {
  await confirmParentChain(parentChain);
  let current;
  try {
    current = await lstat(path, { bigint: true });
  } catch (error) {
    if (error?.code === "ENOENT") {
      await syncParentDirectory(path);
      return;
    }
    throw error;
  }
  if (!sameFileIdentity(current, identity)) {
    throw new CliError(
      "FILE_CLEANUP_UNCONFIRMED",
      "File cleanup could not be confirmed; no replacement was removed.",
    );
  }

  const quarantine = resolve(
    dirname(path),
    `.${parse(path).base}.remove-${randomUUID()}`,
  );
  try {
    await rename(path, quarantine);
  } catch (error) {
    if (error?.code === "ENOENT") {
      await syncParentDirectory(path);
      return;
    }
    throw error;
  }
  const quarantined = await lstat(quarantine, { bigint: true });
  if (!sameFileIdentity(quarantined, identity)) {
    try {
      await link(quarantine, path);
      await rm(quarantine);
      await syncParentDirectory(path);
    } catch (restoreError) {
      throw new CliError(
        "FILE_CLEANUP_UNCONFIRMED",
        "File cleanup could not be confirmed; a replacement was preserved.",
        1,
        { cause: restoreError },
      );
    }
    throw new CliError(
      "FILE_CLEANUP_UNCONFIRMED",
      "File cleanup could not be confirmed; no replacement was removed.",
    );
  }
  await rm(quarantine);
  await syncParentDirectory(path);
}

function cleanupUnconfirmed(cause) {
  return new CliError(
    "FILE_CLEANUP_UNCONFIRMED",
    "File creation failed and cleanup could not be confirmed.",
    1,
    { cause },
  );
}

export async function removeCreatedFile(token) {
  const created = createdFiles.get(token);
  if (created === undefined) {
    throw new TypeError("A valid created-file token is required");
  }
  try {
    await removeMatchingCreatedFile(created.path, created.identity, created.parentChain);
  } catch (error) {
    if (error instanceof CliError) {
      throw error;
    }
    throw cleanupUnconfirmed(error);
  }
  createdFiles.delete(token);
}

export async function confirmCreatedFile(token) {
  const created = createdFiles.get(token);
  if (created === undefined) {
    throw new TypeError("A valid created-file token is required");
  }
  return confirmCreated(created);
}

async function writeExclusive(path, content, mode) {
  const normalized = resolve(path);
  const parentChain = await secureParentChain(normalized);
  const handle = await open(
    normalized,
    fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | (fsConstants.O_NOFOLLOW ?? 0),
    mode,
  );
  let identity;
  try {
    identity = await handle.stat({ bigint: true });
    if (!identity.isFile() || identity.isSymbolicLink() || identity.nlink !== 1n) {
      throw new CliError("FILE_IDENTITY_UNCONFIRMED", "The created file identity could not be confirmed.");
    }
    await confirmParentChain(parentChain);
    const created = await lstat(normalized, { bigint: true });
    if (!sameFileIdentity(created, identity)) {
      throw new CliError("FILE_IDENTITY_UNCONFIRMED", "The created file identity could not be confirmed.");
    }
    await handle.writeFile(content);
    await handle.chmod(mode);
    await handle.sync();
    await handle.close();
    await syncParentDirectory(normalized);
    await confirmCreated({ path: normalized, identity, parentChain });
  } catch (error) {
    await handle.close().catch(() => {});
    if (identity === undefined) {
      throw cleanupUnconfirmed(error);
    }
    try {
      await removeMatchingCreatedFile(normalized, identity, parentChain);
    } catch (cleanupError) {
      throw cleanupUnconfirmed(new AggregateError([error, cleanupError]));
    }
    throw error;
  }
  const token = Object.freeze({});
  createdFiles.set(token, { path: normalized, identity, parentChain });
  return token;
}

export async function writePrivateFile(path, content) {
  return writeExclusive(path, content, PRIVATE_FILE_MODE);
}

export async function writePublicFile(path, content) {
  return writeExclusive(path, content, PUBLIC_FILE_MODE);
}

export async function writePrivateJson(path, value) {
  return writePrivateFile(path, `${JSON.stringify(value, null, 2)}\n`);
}

export async function writePublicJson(path, value) {
  return writePublicFile(path, `${JSON.stringify(value, null, 2)}\n`);
}

async function inspectExistingRoot(root, force) {
  let stat;
  try {
    stat = await lstat(root);
  } catch (error) {
    if (error?.code === "ENOENT") {
      return { existed: false };
    }
    throw error;
  }

  if (!force) {
    throw new CliError("RUNTIME_EXISTS", "The runtime path already exists; initialization refused.");
  }
  if (!stat.isDirectory() || stat.isSymbolicLink()) {
    throw new CliError("RUNTIME_UNSAFE", "Force is allowed only for an existing empty directory.");
  }
  const entries = await readdir(root);
  if (entries.length !== 0) {
    throw new CliError("RUNTIME_NOT_EMPTY", "Force never overwrites a non-empty runtime directory.");
  }
  return { existed: true };
}

export async function prepareRuntimeStage(inputRoot, force = false) {
  const root = absoluteOperatorPath(inputRoot, "runtime root");
  const existing = await inspectExistingRoot(root, force);
  const parent = dirname(root);
  await mkdir(parent, { recursive: true });

  const stage = resolve(parent, `.${parse(root).base}.init-${randomUUID()}`);
  await mkdir(stage, { mode: PRIVATE_DIRECTORY_MODE });
  await chmod(stage, PRIVATE_DIRECTORY_MODE);

  let finished = false;
  return Object.freeze({
    root,
    stage,
    async commit() {
      if (finished) {
        throw new Error("Runtime stage is already finalized");
      }
      let removedEmptyRoot = false;
      try {
        if (existing.existed) {
          const stat = await lstat(root);
          if (!stat.isDirectory() || stat.isSymbolicLink() || (await readdir(root)).length !== 0) {
            throw new CliError("RUNTIME_CHANGED", "The runtime directory changed during initialization.");
          }
          await rmdir(root);
          removedEmptyRoot = true;
        }
        await rename(stage, root);
        finished = true;
      } catch (error) {
        if (removedEmptyRoot) {
          await mkdir(root, { mode: PRIVATE_DIRECTORY_MODE }).catch(() => {});
        }
        throw error;
      }
    },
    async cleanup() {
      if (finished) {
        return;
      }
      finished = true;
      await rm(stage, { recursive: true, force: true });
    },
  });
}

export async function isOwnerOnlyMode(path) {
  if (process.platform === "win32") {
    return null;
  }
  const stat = await lstat(path);
  return (stat.mode & 0o077) === 0;
}
