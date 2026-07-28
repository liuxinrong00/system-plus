import { generateKeyPairSync, randomBytes } from "node:crypto";
import { dirname, join, relative, resolve } from "node:path";
import { rename, rm } from "node:fs/promises";
import { CLI_USAGE, parseRoles } from "./arguments.mjs";
import { CliError, CliUsageError, commandFailure, normalizeCliFindings } from "./errors.mjs";
import {
  absoluteOperatorPath,
  assertPathAbsent,
  createPrivateDirectory,
  ensurePrivateDirectory,
  prepareRuntimeStage,
  writePrivateFile,
  writePrivateJson,
  writePublicFile,
  writePublicJson,
} from "./secure-files.mjs";
import { BACKUP_MANIFEST_RETENTION_CLASSES } from "../shared/backup-manifest.mjs";

const USERNAME_PATTERN = /^[a-z][a-z0-9._-]{2,63}$/;
const USER_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const MAINTENANCE_REASON_PATTERN = /^[A-Z][A-Z0-9_:-]{0,63}$/;
const OPERATIONAL_MODES = new Set(["ACTIVE", "FREEZING", "FROZEN"]);
const INVENTORY_ID_KEYS = Object.freeze([
  "leasedMutationJobIds",
  "liveOperationIds",
  "pendingMutationJobIds",
  "outcomeUnknownOperationIds",
  "manualInterventionOperationIds",
]);

export const DOCTOR_FINDING_CODES = Object.freeze([
  "DATABASE",
  "AUDIT_CHAIN",
  "CONFIG_SCHEMA",
  "SECRET_SOURCE",
  "TARGET_REACHABILITY",
  "TARGET_CAPABILITY",
  "TARGET_BINDING",
  "WRITE_LOCK",
  "MIGRATION",
  "BACKUP_FRESHNESS",
  "RECOVERY_DRILL",
  "RELEASE_METADATA",
  "SBOM_PROVENANCE",
]);

function requireFunction(root, path) {
  let value = root;
  for (const segment of path) {
    value = value?.[segment];
  }
  if (typeof value !== "function") {
    throw new CliError("PORT_UNAVAILABLE", "This command is unavailable in the current build.");
  }
  return value;
}

async function callPort(ports, path, input, code, safeMessage) {
  const operation = requireFunction(ports, path);
  try {
    return await operation(input);
  } catch (error) {
    if (error instanceof CliError) {
      throw error;
    }
    throw commandFailure(code, safeMessage, error);
  }
}

function requireRecord(value, code = "INVALID_PORT_RESULT") {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new CliError(code, "A runtime component returned an invalid result.");
  }
  return value;
}

function dataProperty(record, key) {
  try {
    const descriptor = Object.getOwnPropertyDescriptor(record, key);
    return descriptor !== undefined && Object.hasOwn(descriptor, "value")
      ? descriptor.value
      : undefined;
  } catch {
    return undefined;
  }
}

function configPath(value) {
  return absoluteOperatorPath(value, "configuration path");
}

function comparablePath(value) {
  const normalized = resolve(value);
  return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

function validateUsername(value) {
  if (!USERNAME_PATTERN.test(value)) {
    throw new CliUsageError(
      "USERNAME_INVALID",
      "A username must be 3-64 lowercase ASCII letters, digits, dot, underscore, or hyphen and start with a letter.",
    );
  }
  return value;
}

function validateDisplayName(value, fallback) {
  const displayName = value ?? fallback;
  if (
    typeof displayName !== "string"
    || displayName.length < 1
    || displayName.length > 100
    || /[\u0000-\u001f\u007f]/u.test(displayName)
  ) {
    throw new CliUsageError("DISPLAY_NAME_INVALID", "The display name is invalid.");
  }
  return displayName;
}

function validateUserId(value) {
  if (!USER_ID_PATTERN.test(value)) {
    throw new CliUsageError("USER_ID_INVALID", "The user ID is invalid.");
  }
  return value;
}

function validateReasonCode(value) {
  if (typeof value !== "string" || !MAINTENANCE_REASON_PATTERN.test(value)) {
    throw new CliUsageError("MAINTENANCE_REASON_INVALID", "The maintenance reason code is invalid.");
  }
  return value;
}

function validateEpoch(value) {
  if (typeof value !== "string" || !/^[1-9]\d{0,15}$/.test(value)) {
    throw new CliUsageError("WRITER_EPOCH_INVALID", "The expected writer epoch is invalid.");
  }
  const epoch = Number(value);
  if (!Number.isSafeInteger(epoch)) throw new CliUsageError("WRITER_EPOCH_INVALID", "The expected writer epoch is invalid.");
  return epoch;
}

function validateTargetFingerprint(value) {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) {
    throw new CliUsageError("TARGET_FINGERPRINT_INVALID", "The approved target fingerprint is invalid.");
  }
  return value;
}

function validateRetentionClass(value) {
  if (!BACKUP_MANIFEST_RETENTION_CLASSES.includes(value)) {
    throw new CliUsageError("BACKUP_RETENTION_INVALID", "The backup retention class is invalid.");
  }
  return value;
}

function maintenanceStatusProjection(value) {
  const record = requireRecord(value, "MAINTENANCE_RESULT_INVALID");
  const mode = dataProperty(record, "mode");
  const writerEpoch = dataProperty(record, "writerEpoch");
  const frozenAt = dataProperty(record, "frozenAt");
  const frozenTargetFingerprint = dataProperty(record, "frozenTargetFingerprint");
  const frozenEvidenceValid = mode === "FROZEN"
    ? Number.isSafeInteger(frozenAt) && frozenAt >= 0 && typeof frozenTargetFingerprint === "string" && /^[0-9a-f]{64}$/.test(frozenTargetFingerprint)
    : frozenAt === null && frozenTargetFingerprint === null;
  if (!OPERATIONAL_MODES.has(mode) || !Number.isSafeInteger(writerEpoch) || writerEpoch < 1 || !frozenEvidenceValid) {
    throw new CliError("MAINTENANCE_RESULT_INVALID", "The maintenance result is invalid.");
  }
  return Object.freeze({ mode, writerEpoch, frozenAt, frozenTargetFingerprint });
}

function maintenanceInventoryProjection(value) {
  const record = requireRecord(value, "MAINTENANCE_RESULT_INVALID");
  const status = maintenanceStatusProjection(record);
  const projection = { ...status };
  const currentTargetFingerprint = dataProperty(record, "currentTargetFingerprint");
  if (typeof currentTargetFingerprint !== "string" || !/^[0-9a-f]{64}$/.test(currentTargetFingerprint)) {
    throw new CliError("MAINTENANCE_RESULT_INVALID", "The maintenance inventory is invalid.");
  }
  projection.currentTargetFingerprint = currentTargetFingerprint;
  for (const key of INVENTORY_ID_KEYS) {
    const ids = dataProperty(record, key);
    if (!Array.isArray(ids) || ids.length > 10_000 || ids.some((id) => typeof id !== "string" || !USER_ID_PATTERN.test(id)) || new Set(ids).size !== ids.length) {
      throw new CliError("MAINTENANCE_RESULT_INVALID", "The maintenance inventory is invalid.");
    }
    projection[key] = Object.freeze([...ids]);
  }
  return Object.freeze(projection);
}

function runtimePaths(finalRoot, stageRoot) {
  const relativePaths = Object.freeze({
    dataDirectory: "data",
    configDirectory: "config",
    secretDirectory: "secrets",
    logDirectory: "logs",
    backupDirectory: "backups",
    databasePath: join("data", "system-plus.sqlite"),
    runtimeConfigPath: join("config", "system-plus.json"),
    targetConfigPath: join("config", "targets.json"),
    authRootKeyPath: join("secrets", "auth-root.key"),
    fingerprintKeyPath: join("secrets", "fingerprint.key"),
    loginRateLimitKeyPath: join("secrets", "login-rate-limit.key"),
    auditPrivateKeyPath: join("secrets", "audit-signing-private.pem"),
    auditPublicKeyPath: join("config", "audit-signing-public.pem"),
    enrollmentPath: join("secrets", "bootstrap-enrollment.json"),
  });

  const final = Object.fromEntries(
    Object.entries(relativePaths).map(([name, path]) => [name, join(finalRoot, path)]),
  );
  const stage = Object.fromEntries(
    Object.entries(relativePaths).map(([name, path]) => [name, join(stageRoot, path)]),
  );
  return { final: Object.freeze(final), stage: Object.freeze(stage) };
}

function validateInitialConfiguration(result) {
  const record = requireRecord(result);
  requireRecord(record.runtimeConfig);
  requireRecord(record.targetConfig);
  return record;
}

function validateIdentity(result) {
  const record = requireRecord(result);
  requireRecord(record.userRecord);
  requireRecord(record.enrollment);
  return record;
}

async function initializeRuntime(options, ports) {
  const prepared = await prepareRuntimeStage(options.root, options.force === true);
  const paths = runtimePaths(prepared.root, prepared.stage);
  const authRootKey = randomBytes(32);
  const fingerprintKey = randomBytes(32);
  const loginRateLimitKey = randomBytes(32);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });

  try {
    for (const directory of [
      paths.stage.dataDirectory,
      paths.stage.configDirectory,
      paths.stage.secretDirectory,
      paths.stage.logDirectory,
      paths.stage.backupDirectory,
    ]) {
      await createPrivateDirectory(directory);
    }

    await writePrivateFile(paths.stage.authRootKeyPath, authRootKey);
    await writePrivateFile(paths.stage.fingerprintKeyPath, fingerprintKey);
    await writePrivateFile(paths.stage.loginRateLimitKeyPath, loginRateLimitKey);
    await writePrivateFile(paths.stage.auditPrivateKeyPath, privateKeyPem);
    await writePublicFile(paths.stage.auditPublicKeyPath, publicKeyPem);

    const initialConfig = validateInitialConfiguration(await callPort(
      ports,
      ["config", "createInitial"],
      { paths: paths.final },
      "CONFIG_CREATE_FAILED",
      "Initial configuration could not be created.",
    ));
    await writePublicJson(paths.stage.targetConfigPath, initialConfig.targetConfig);
    await writePublicJson(paths.stage.runtimeConfigPath, initialConfig.runtimeConfig);

    await callPort(
      ports,
      ["database", "migrate"],
      { databasePath: paths.stage.databasePath },
      "MIGRATION_FAILED",
      "Runtime database initialization failed.",
    );

    const enrollments = [];
    for (let index = 0; index < 2; index += 1) {
      const identity = validateIdentity(await callPort(
        ports,
        ["identity", "createBootstrapUser"],
        { authRootKey, index },
        "IDENTITY_CREATE_FAILED",
        "Bootstrap identity creation failed.",
      ));
      await callPort(
        ports,
        ["users", "insert"],
        { databasePath: paths.stage.databasePath, userRecord: identity.userRecord },
        "USER_CREATE_FAILED",
        "Bootstrap user creation failed.",
      );
      enrollments.push(identity.enrollment);
    }

    await writePrivateJson(paths.stage.enrollmentPath, {
      version: 1,
      users: enrollments,
    });
    await prepared.commit();
    return Object.freeze({
      message: "Runtime initialized. Protect and remove the one-time enrollment file after use.",
      configPath: paths.final.runtimeConfigPath,
      enrollmentPath: paths.final.enrollmentPath,
    });
  } catch (error) {
    await prepared.cleanup().catch(() => {});
    if (error instanceof CliError) {
      throw error;
    }
    throw commandFailure("INIT_FAILED", "Runtime initialization failed without replacing existing data.", error);
  } finally {
    authRootKey.fill(0);
    fingerprintKey.fill(0);
    loginRateLimitKey.fill(0);
    if (Buffer.isBuffer(privateKeyPem)) {
      privateKeyPem.fill(0);
    }
  }
}

async function checkConfiguration(options, ports) {
  await callPort(
    ports,
    ["config", "check"],
    { configPath: configPath(options.config), requireLoopback: options["require-loopback"] === true },
    "CONFIG_INVALID",
    "Configuration validation failed.",
  );
  return { message: "Configuration is valid." };
}

async function migrate(options, ports) {
  const checked = requireRecord(await callPort(
    ports,
    ["config", "check"],
    { configPath: configPath(options.config), requireLoopback: false },
    "CONFIG_INVALID",
    "Configuration validation failed.",
  ));
  await callPort(
    ports,
    ["database", "migrate"],
    { config: checked },
    "MIGRATION_FAILED",
    "Database migration failed.",
  );
  return { message: "Database migrations are current." };
}

async function addUser(options, ports) {
  const checked = requireRecord(await callPort(
    ports,
    ["config", "check"],
    { configPath: configPath(options.config), requireLoopback: false },
    "CONFIG_INVALID",
    "Configuration validation failed.",
  ));
  const username = validateUsername(options.username);
  const displayName = validateDisplayName(options["display-name"], username);
  const roles = parseRoles(options.roles);
  const validatedRoles = await callPort(
    ports,
    ["roles", "validate"],
    { roles },
    "ROLES_INVALID",
    "One or more roles are invalid.",
  );
  if (!Array.isArray(validatedRoles)) {
    throw new CliError("INVALID_PORT_RESULT", "Role validation returned an invalid result.");
  }

  const enrollmentPath = absoluteOperatorPath(options["enrollment-file"], "enrollment file");
  await assertPathAbsent(enrollmentPath, "The enrollment file already exists; user creation refused.");
  await ensurePrivateDirectory(dirname(enrollmentPath));

  const identity = validateIdentity(await callPort(
    ports,
    ["identity", "createUser"],
    { config: checked, username, displayName, roles: validatedRoles },
    "IDENTITY_CREATE_FAILED",
    "User credential creation failed.",
  ));

  const pendingPath = `${enrollmentPath}.pending-${randomBytes(12).toString("hex")}`;
  try {
    await writePrivateJson(pendingPath, { version: 1, user: identity.enrollment });
    await callPort(
      ports,
      ["users", "insert"],
      { config: checked, userRecord: identity.userRecord },
      "USER_CREATE_FAILED",
      "User creation failed.",
    );
    await rename(pendingPath, enrollmentPath);
  } catch (error) {
    await rm(pendingPath, { force: true }).catch(() => {});
    throw error;
  }
  return { message: "User created. Protect and remove the one-time enrollment file after use." };
}

async function disableUser(options, ports) {
  const checked = requireRecord(await callPort(
    ports,
    ["config", "check"],
    { configPath: configPath(options.config), requireLoopback: false },
    "CONFIG_INVALID",
    "Configuration validation failed.",
  ));
  await callPort(
    ports,
    ["users", "disable"],
    { config: checked, userId: validateUserId(options["user-id"]) },
    "USER_DISABLE_FAILED",
    "User disablement failed.",
  );
  return { message: "User disabled and active sessions revoked." };
}

async function setUserRoles(options, ports) {
  const checked = requireRecord(await callPort(
    ports,
    ["config", "check"],
    { configPath: configPath(options.config), requireLoopback: false },
    "CONFIG_INVALID",
    "Configuration validation failed.",
  ));
  const validatedRoles = await callPort(
    ports,
    ["roles", "validate"],
    { roles: parseRoles(options.roles) },
    "ROLES_INVALID",
    "One or more roles are invalid.",
  );
  if (!Array.isArray(validatedRoles)) {
    throw new CliError("INVALID_PORT_RESULT", "Role validation returned an invalid result.");
  }
  await callPort(
    ports,
    ["users", "setRoles"],
    { config: checked, userId: validateUserId(options["user-id"]), roles: validatedRoles },
    "USER_ROLES_FAILED",
    "User role update failed.",
  );
  return { message: "User roles updated and active sessions revoked." };
}

async function createBackup(options, ports) {
  const destination = absoluteOperatorPath(options.to, "backup destination");
  await assertPathAbsent(destination, "The backup destination already exists.");
  const checked = requireRecord(await callPort(
    ports,
    ["config", "check"],
    { configPath: configPath(options.config), requireLoopback: false },
    "CONFIG_INVALID",
    "Configuration validation failed.",
  ));
  await callPort(
    ports,
    ["backup", "create"],
    { config: checked, destination, actorId:validateUserId(options["actor-id"]), retentionClass:validateRetentionClass(options["retention-class"]) },
    "BACKUP_CREATE_FAILED",
    "Backup creation failed.",
  );
  return { message: "Signed backup created." };
}

async function verifyBackup(options, ports) {
  const checked = requireRecord(await callPort(
    ports,
    ["config", "check"],
    { configPath: configPath(options.config), requireLoopback: false },
    "CONFIG_INVALID",
    "Configuration validation failed.",
  ));
  const verification = await callPort(
    ports,
    ["backup", "verify"],
    { config: checked, backupPath: absoluteOperatorPath(options.backup, "backup path") },
    "BACKUP_VERIFY_FAILED",
    "Backup verification failed.",
  );
  if (verification !== true && verification?.ok !== true) {
    throw new CliError("BACKUP_INVALID", "Backup verification failed.");
  }
  return { message: "Backup signature, manifest, database, and audit chain are valid." };
}

async function restoreBackup(options, ports) {
  const checked = requireRecord(await callPort(
    ports,
    ["config", "check"],
    { configPath: configPath(options.config), requireLoopback: false },
    "CONFIG_INVALID",
    "Configuration validation failed.",
  ));
  if (typeof checked.databasePath !== "string" || !checked.databasePath) {
    throw new CliError("CONFIG_INVALID", "Configuration validation did not identify the live database.");
  }
  const liveDatabasePath = absoluteOperatorPath(checked.databasePath, "live database path");
  const destination = absoluteOperatorPath(options.to, "restore destination");
  if (comparablePath(liveDatabasePath) === comparablePath(destination)) {
    throw new CliError("RESTORE_LIVE_REFUSED", "Restore never overwrites the configured live database.");
  }
  await assertPathAbsent(destination, "Restore requires a new destination path.");

  const backupPath = absoluteOperatorPath(options.backup, "backup path");
  const verification = await callPort(
    ports,
    ["backup", "verify"],
    { config: checked, backupPath },
    "BACKUP_VERIFY_FAILED",
    "Backup verification failed; restore was not attempted.",
  );
  if (verification !== true && verification?.ok !== true) {
    throw new CliError("BACKUP_INVALID", "Backup verification failed; restore was not attempted.");
  }
  await callPort(
    ports,
    ["backup", "restore"],
    { config: checked, backupPath, destination },
    "RESTORE_FAILED",
    "Restore failed without replacing the live database.",
  );
  return { message: "Backup restored to a new database path." };
}

async function auditCommand(kind, options, ports) {
  const checked = requireRecord(await callPort(
    ports,
    ["config", "check"],
    { configPath: configPath(options.config), requireLoopback: false },
    "CONFIG_INVALID",
    "Configuration validation failed.",
  ));
  const input = { config: checked };
  const checkpointArtifactRequested = kind === "checkpoint" && options.to !== undefined;
  if (options.to !== undefined) {
    input.destination = absoluteOperatorPath(options.to, "audit output path");
    if (kind !== "checkpoint") {
      await assertPathAbsent(input.destination, "The audit output path already exists.");
    }
  }
  const result = await callPort(
    ports,
    ["audit", kind],
    input,
    `AUDIT_${kind.toUpperCase()}_FAILED`,
    `Audit ${kind} failed.`,
  );
  if (kind === "checkpoint") {
    const checkpoint = requireRecord(result);
    const completed = checkpoint.ok === true
      && checkpoint.databaseInserted === true
      && checkpoint.artifactCreated === checkpointArtifactRequested;
    if (!completed) {
      if (checkpointArtifactRequested
          && checkpoint.databaseInserted === false
          && checkpoint.artifactCreated === true) {
        if (checkpoint.artifactRemoved === true) {
          throw new CliError(
            "AUDIT_CHECKPOINT_DATABASE_FAILED",
            "Audit checkpoint database insertion failed; the newly created artifact was removed.",
          );
        }
        throw new CliError(
          "AUDIT_CHECKPOINT_CLEANUP_UNCONFIRMED",
          "Audit checkpoint database insertion failed; artifact cleanup could not be confirmed.",
        );
      }
      throw new CliError("AUDIT_CHECKPOINT_FAILED", "Audit checkpoint did not complete.");
    }
    return {
      message: checkpointArtifactRequested
        ? "Signed audit checkpoint artifact created and matching database checkpoint stored."
        : "Signed audit checkpoint stored in the database only.",
    };
  }
  if (kind === "verify" && result !== true && result?.ok !== true) {
    throw new CliError("AUDIT_INVALID", "Audit chain verification failed.");
  }
  const message = {
    verify: "Audit chain and signed checkpoints are valid.",
    export: "Audit export created and verified.",
  }[kind];
  return { message };
}

async function checkedMaintenanceConfig(options, ports) {
  return requireRecord(await callPort(
    ports,
    ["config", "check"],
    { configPath: configPath(options.config), requireLoopback: false },
    "CONFIG_INVALID",
    "Configuration validation failed.",
  ));
}

async function maintenanceCommand(kind, options, ports) {
  const config = await checkedMaintenanceConfig(options, ports);
  if (kind === "status") {
    const status = maintenanceStatusProjection(await callPort(ports,["maintenance","status"],{config},"MAINTENANCE_STATUS_FAILED","Maintenance status could not be read."));
    return { message: JSON.stringify(status) };
  }
  if (kind === "inventory") {
    const inventory = maintenanceInventoryProjection(await callPort(ports,["maintenance","inventory"],{config},"MAINTENANCE_INVENTORY_FAILED","Maintenance inventory could not be read."));
    return { message: JSON.stringify(inventory) };
  }
  const actorId=validateUserId(options["actor-id"]),reasonCode=validateReasonCode(options.reason);
  if (kind === "freeze") {
    const status=maintenanceStatusProjection(await callPort(ports,["maintenance","freeze"],{config,actorId,reasonCode},"MAINTENANCE_FREEZE_FAILED","Writer freeze did not complete."));
    if(status.mode!=="FROZEN")throw new CliError("MAINTENANCE_FREEZE_INCOMPLETE","Writer freeze did not complete.");
    return {message:JSON.stringify(status)};
  }
  const expectedEpoch=validateEpoch(options["expected-epoch"]);
  const expectedTargetFingerprint=validateTargetFingerprint(options["target-fingerprint"]);
  const status=maintenanceStatusProjection(await callPort(ports,["maintenance","activate"],{config,actorId,reasonCode,expectedEpoch,expectedTargetFingerprint},"MAINTENANCE_ACTIVATE_FAILED","Writer activation did not complete."));
  return {message:JSON.stringify(status)};
}

async function doctor(options, ports) {
  const result = requireRecord(await callPort(
    ports,
    ["doctor", "run"],
    {
      configPath: configPath(options.config),
      requireLoopback: options["require-loopback"] === true,
    },
    "DOCTOR_FAILED",
    "Runtime diagnostics failed.",
  ));
  const findings = normalizeCliFindings(dataProperty(result, "findings"), DOCTOR_FINDING_CODES);
  const ok = dataProperty(result, "ok") === true
    && findings.every((finding) => finding.status !== "error");
  if (!ok) {
    throw new CliError(
      "DOCTOR_UNHEALTHY",
      "Doctor found one or more unsafe runtime conditions.",
      1,
      { findings },
    );
  }
  return { message: "Doctor checks passed.", findings };
}

export async function executeCliCommand(parsed, ports) {
  switch (parsed.command) {
    case "help":
      return { message: CLI_USAGE, multiline: true };
    case "init-runtime":
      return initializeRuntime(parsed.options, ports);
    case "config-check":
      return checkConfiguration(parsed.options, ports);
    case "migrate":
      return migrate(parsed.options, ports);
    case "user-add":
      return addUser(parsed.options, ports);
    case "user-disable":
      return disableUser(parsed.options, ports);
    case "user-roles":
      return setUserRoles(parsed.options, ports);
    case "backup-create":
      return createBackup(parsed.options, ports);
    case "backup-verify":
      return verifyBackup(parsed.options, ports);
    case "restore":
      return restoreBackup(parsed.options, ports);
    case "audit-verify":
      return auditCommand("verify", parsed.options, ports);
    case "audit-export":
      return auditCommand("export", parsed.options, ports);
    case "audit-checkpoint":
      return auditCommand("checkpoint", parsed.options, ports);
    case "maintenance-status":
      return maintenanceCommand("status", parsed.options, ports);
    case "maintenance-inventory":
      return maintenanceCommand("inventory", parsed.options, ports);
    case "maintenance-freeze":
      return maintenanceCommand("freeze", parsed.options, ports);
    case "maintenance-activate":
      return maintenanceCommand("activate", parsed.options, ports);
    case "doctor":
      return doctor(parsed.options, ports);
    default:
      throw new CliUsageError("USAGE", "Unknown command.");
  }
}

export function isPathInside(parent, child) {
  const value = relative(resolve(parent), resolve(child));
  return value === "" || (!value.startsWith("..") && !value.startsWith("/"));
}
