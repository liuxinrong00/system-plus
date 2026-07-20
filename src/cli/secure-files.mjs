import {
  chmod,
  lstat,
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

async function writeExclusive(path, content, mode) {
  const handle = await open(
    path,
    fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY,
    mode,
  );
  try {
    await handle.writeFile(content);
    await handle.sync();
  } finally {
    await handle.close();
  }
  await chmod(path, mode);
}

export async function writePrivateFile(path, content) {
  await writeExclusive(path, content, PRIVATE_FILE_MODE);
}

export async function writePublicFile(path, content) {
  await writeExclusive(path, content, PUBLIC_FILE_MODE);
}

export async function writePrivateJson(path, value) {
  await writePrivateFile(path, `${JSON.stringify(value, null, 2)}\n`);
}

export async function writePublicJson(path, value) {
  await writePublicFile(path, `${JSON.stringify(value, null, 2)}\n`);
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
