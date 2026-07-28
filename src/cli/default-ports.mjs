import { createServer } from 'node:net';
import { createHash, randomBytes, randomUUID, generateKeyPairSync } from 'node:crypto';
import { constants as FS_CONSTANTS, createReadStream } from 'node:fs';
import { chmod, lstat, open, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { createRequire } from 'node:module';
import { Store, createBackup, verifyBackup } from '../db/store.mjs';
import { hashPassword } from '../security/password.mjs';
import { deriveTotpSecret, generateTotp } from '../security/totp.mjs';
import { canonicalJson, SafeError } from '../shared/core.mjs';
import { isLoopbackHost, loadRuntimeConfig, parseRuntimeConfigJson, RUNTIME_CONFIG_VERSION } from '../config/runtime.mjs';
import { readSecretFile } from '../config/secret-file.mjs';
import { createTargetRegistry } from '../newapi/runtime.mjs';
import { signAuditDocument, verifyAuditDocument } from '../security/audit-signing.mjs';
import { DEVELOPMENT_SOURCE_SHA, readReleaseMetadata } from '../shared/release-metadata.mjs';
import { DOCTOR_FINDING_CODES } from './commands.mjs';
import { confirmCreatedFile, removeCreatedFile, writePrivateJson } from './secure-files.mjs';
import { publishVerifiedSqliteCopy, removePublishedSqliteCopy } from '../backup/sqlite-publication.mjs';
import {
  createBackupManifest,
  hashBackupDatabaseIdentity,
  signBackupManifest,
  verifyBackupManifest,
} from '../shared/backup-manifest.mjs';

const PACKAGE_VERSION = createRequire(import.meta.url)('../../package.json').version;

const ROLES=new Set(['REQUESTER','APPROVER','OPERATOR','AUDITOR','ADMIN']);
const generatedPassword=()=>randomBytes(24).toString('base64url');
async function readExactCliConfig(path) {
  if (typeof path !== 'string' || path.length === 0 || path.length > 4_096
      || /[\u0000-\u001f\u007f]/.test(path)) {
    throw new SafeError('RUNTIME_CONFIG_PATH_INVALID', 'Runtime configuration path is invalid.', 503);
  }
  let text;
  try {
    text = await readFile(resolve(path), 'utf8');
  } catch (cause) {
    const error = new SafeError('RUNTIME_CONFIG_UNREADABLE', 'Runtime configuration could not be read.', 503);
    error.cause = cause;
    throw error;
  }
  return parseRuntimeConfigJson(text, { baseDirectory:process.cwd(), environment:process.env });
}

function loadRecoveryConfig(config) {
  if (config.executionMode !== 'restore-verify') {
    throw new SafeError('RECOVERY_MODE_REQUIRED', 'Recovery configuration requires restore verification mode.', 409);
  }
  return config;
}

async function loadConfig(path) {
  const exact = await readExactCliConfig(path);
  if (exact.executionMode === 'restore-verify') return loadRecoveryConfig(exact);

  const runtime = await loadRuntimeConfig(path);
  let targets;
  try {
    if (runtime.executionMode === 'restore-verify') {
      throw new SafeError('RUNTIME_CONFIG_CHANGED', 'Runtime configuration changed during validation.', 409);
    }
    targets = await createTargetRegistry(runtime);
    const { authRoot, fingerprintKey, loginRateLimitKey, ...config } = runtime;
    return Object.freeze(config);
  } finally {
    targets?.close();
    runtime.authRoot.fill(0);
    runtime.fingerprintKey.fill(0);
    runtime.loginRateLimitKey.fill(0);
  }
}
function makeIdentity(authRootKey,index,username=`operator${index+1}`,displayName=`Operator ${index+1}`,roles=['REQUESTER','APPROVER','OPERATOR','AUDITOR']){const id=randomUUID();const password=generatedPassword();return hashPassword(password).then((passwordRecord)=>{const secret=deriveTotpSecret(authRootKey,id);try{return {userRecord:{id,username,displayName,passwordRecord,roles},enrollment:{username,password,totpSecret:secret.toString('base64'),currentCode:generateTotp(secret)}};}finally{secret.fill(0);}});}
async function sha256File(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

async function readBackupManifest(path) {
  try {
    const info = await lstat(path);
    if (!info.isFile() || info.isSymbolicLink() || info.size < 2 || info.size > 1024 * 1024) {
      throw new Error('invalid manifest file');
    }
    return JSON.parse(await readFile(path, 'utf8'));
  } catch (cause) {
    const error=new SafeError('BACKUP_MANIFEST_INVALID','Backup manifest is invalid.',422);
    error.cause=cause;
    throw error;
  }
}

function checkpointDocument(sequence, hash) {
  return Object.freeze({version:1,sequence,hash});
}

async function verifySignedCheckpoints(config, db, chain = db.verifyAudit()) {
  if (!chain.valid) return false;
  const rows = db.db.prepare('SELECT seq,entry_hash,signature FROM audit_checkpoints ORDER BY seq').all();
  for (const row of rows) {
    const event = row.seq === 0 ? {entry_hash:'GENESIS'} : db.db.prepare('SELECT entry_hash FROM audit_events WHERE seq=?').get(row.seq);
    if (!event || event.entry_hash !== row.entry_hash) return false;
    if (!await verifyAuditDocument(config, 'checkpoint', checkpointDocument(row.seq,row.entry_hash), row.signature)) return false;
  }
  return true;
}

async function createSignedCheckpoint(config, db, destination) {
  const chain = db.verifyAudit();
  if (!chain.valid) throw new Error('Audit chain is invalid');
  const document = checkpointDocument(chain.sequence, chain.hash);
  const signature = await signAuditDocument(config, 'checkpoint', document);
  const previous = db.db.prepare(
    'SELECT entry_hash,signature,created_at FROM audit_checkpoints WHERE seq=?',
  ).get(chain.sequence);
  const createdAt = Date.now();
  const insert = () => db.transaction(() => {
    const inserted = db.db.prepare('INSERT OR REPLACE INTO audit_checkpoints(seq,entry_hash,signature,created_at) VALUES(?,?,?,?)').run(chain.sequence,chain.hash,signature,createdAt);
    const persisted = db.db.prepare('SELECT entry_hash,signature,created_at FROM audit_checkpoints WHERE seq=?').get(chain.sequence);
    if (inserted.changes !== 1 || persisted?.entry_hash !== chain.hash
        || persisted?.signature !== signature || persisted?.created_at !== createdAt) {
      throw new Error('Audit checkpoint insertion was not verified');
    }
  });
  const restorePrevious = () => db.transaction(() => {
    const current = db.db.prepare('SELECT entry_hash,signature,created_at FROM audit_checkpoints WHERE seq=?').get(chain.sequence);
    if (current?.entry_hash !== chain.hash || current?.signature !== signature || current?.created_at !== createdAt) {
      throw new Error('Audit checkpoint compensation could not identify the inserted row');
    }
    if (previous === undefined) {
      const removed = db.db.prepare(
        'DELETE FROM audit_checkpoints WHERE seq=? AND entry_hash=? AND signature=? AND created_at=?',
      ).run(chain.sequence,chain.hash,signature,createdAt);
      if (removed.changes !== 1) throw new Error('Audit checkpoint compensation failed');
      return;
    }
    const restored = db.db.prepare(
      'UPDATE audit_checkpoints SET entry_hash=?,signature=?,created_at=? WHERE seq=? AND entry_hash=? AND signature=? AND created_at=?',
    ).run(previous.entry_hash,previous.signature,previous.created_at,chain.sequence,chain.hash,signature,createdAt);
    if (restored.changes !== 1) throw new Error('Audit checkpoint compensation failed');
  });
  if (destination === undefined) {
    insert();
    return Object.freeze({ok:true,databaseInserted:true,artifactCreated:false});
  }

  const artifact = await writePrivateJson(destination, {document,signature});
  let databaseInserted = false;
  try {
    insert();
    databaseInserted = true;
    await confirmCreatedFile(artifact);
    return Object.freeze({ok:true,databaseInserted:true,artifactCreated:true});
  } catch {
    if (databaseInserted) {
      try {
        restorePrevious();
        databaseInserted = false;
      } catch {}
    }
    let artifactRemoved = false;
    try {
      await removeCreatedFile(artifact);
      artifactRemoved = true;
    } catch {}
    return Object.freeze({ok:false,databaseInserted,artifactCreated:true,artifactRemoved});
  }
}

async function currentReleaseSha(config) {
  try {
    const info=await lstat(RELEASE_METADATA_URL);
    if(!info.isFile()||info.isSymbolicLink())throw new Error('invalid release metadata');
  } catch(error) {
    if(error?.code==='ENOENT'&&config.production!==true)return DEVELOPMENT_SOURCE_SHA;
    throw error;
  }
  const release=await readReleaseMetadata(RELEASE_METADATA_URL,{
    production:config.production===true,
    expectedPackageVersion:PACKAGE_VERSION,
    expectedMigrationRange:Store.supportedSchemaRange(),
  });
  return release.sourceSha;
}

function assertFrozenEvidence(evidence) {
  if(evidence.operational.mode!=='FROZEN'||evidence.operational.writerEpoch<1)throw new SafeError('BACKUP_REQUIRES_FROZEN_WRITER','Backup requires a frozen writer.',409);
  return evidence;
}

async function databaseBackupEvidence(path) {
  const store=Store.openForInspection(path);
  try{return assertFrozenEvidence(store.backupEvidence());}
  finally{store.close();}
}

async function verifyBackupDocument(config, backupPath, document) {
  await verifyBackup(backupPath);
  const info=await lstat(backupPath);
  const evidence=await databaseBackupEvidence(backupPath);
  const expected=Object.freeze({
    database:Object.freeze({engine:'sqlite',identityHash:hashBackupDatabaseIdentity(evidence.databaseId),bookmark:null}),
    migrations:evidence.migrations,
    writerEpoch:evidence.operational.writerEpoch,
    audit:evidence.audit,
    artifact:Object.freeze({format:'sqlite',sha256:await sha256File(backupPath),bytes:info.size}),
    counts:evidence.counts,
    storage:evidence.storage,
    targetFingerprint:evidence.targetFingerprint,
  });
  for(const key of Object.keys(expected)){
    if(canonicalJson(document[key])!==canonicalJson(expected[key]))throw new SafeError('BACKUP_MANIFEST_INVALID','Backup manifest evidence does not match the database.',422);
  }
  if(!await verifyAuditDocument(config,'checkpoint',checkpointDocument(document.audit.checkpoint.sequence,document.audit.checkpoint.hash),document.audit.checkpoint.signature))throw new SafeError('BACKUP_MANIFEST_INVALID','Backup checkpoint signature is invalid.',422);
  return evidence;
}

async function createSignedBackup(config, destination, actorId, retentionClass) {
  const manifestPath = `${destination}.manifest.json`;
  let backup;
  let manifestToken;
  try {
    const source=new Store(config.databasePath,{migrate:false});
    try{
      const migration=source.verifyMigrationChecksums();
      if(migration.version!==Store.supportedSchemaRange().maximum)throw new SafeError('MIGRATION_VERSION_UNSUPPORTED','Backup requires the current schema version.',409);
      source.assertMaintenanceActor(actorId);
      const inventory=source.operationalInventory();
      if(inventory.mode!=='FROZEN'||inventory.leasedMutationJobIds.length!==0||inventory.liveOperationIds.length!==0)throw new SafeError('BACKUP_REQUIRES_FROZEN_WRITER','Backup requires a quiescent frozen writer.',409);
      const checkpoint=await createSignedCheckpoint(config,source,undefined);
      if(checkpoint.ok!==true)throw new SafeError('BACKUP_CHECKPOINT_REQUIRED','Backup checkpoint creation failed.',409);
    }finally{source.close();}

    backup=await createBackup(config.databasePath,destination);
    const evidence=await databaseBackupEvidence(destination);
    const document=createBackupManifest({
      database:{engine:'sqlite',identityHash:hashBackupDatabaseIdentity(evidence.databaseId),bookmark:null},
      migrations:evidence.migrations,
      releaseSha:await currentReleaseSha(config),
      writerEpoch:evidence.operational.writerEpoch,
      audit:evidence.audit,
      artifact:{format:'sqlite',sha256:backup.sha256,bytes:backup.bytes},
      counts:evidence.counts,
      storage:evidence.storage,
      targetFingerprint:evidence.targetFingerprint,
      retentionClass,
      actorId,
      capturedAt:new Date().toISOString(),
    });
    const envelope=await signBackupManifest(config,document);
    manifestToken=await writePrivateJson(manifestPath,envelope);
    const persisted=await readBackupManifest(manifestPath);
    const verified=await verifyBackupManifest(config,persisted);
    await verifyBackupDocument(config,destination,verified);
    return Object.freeze({ok:true,document:verified});
  } catch(error) {
    const cleanup=[];
    if(manifestToken)cleanup.push(removeCreatedFile(manifestToken));
    if(backup?.publication)cleanup.push(removePublishedSqliteCopy(backup.publication));
    const results=await Promise.allSettled(cleanup);
    const failures=results.filter((result)=>result.status==='rejected').map((result)=>result.reason);
    if(failures.length>0){const failure=new SafeError('BACKUP_CLEANUP_UNCONFIRMED','Backup cleanup could not be confirmed.',500);failure.cause=new AggregateError([error,...failures]);throw failure;}
    throw error;
  }
}

async function verifySignedBackup(config, backupPath) {
  const envelope=await readBackupManifest(`${backupPath}.manifest.json`);
  const document=await verifyBackupManifest(config,envelope);
  await verifyBackupDocument(config,backupPath,document);
  return Object.freeze({ok:true,document});
}

async function restoreVerifiedBackup(config, backupPath, destination) {
  const live=resolve(config.databasePath);
  const restored=resolve(destination);
  if((process.platform==='win32'?live.toLowerCase():live)===(process.platform==='win32'?restored.toLowerCase():restored))throw new SafeError('RESTORE_LIVE_REFUSED','Restore never overwrites the configured live database.',409);
  const envelope=await readBackupManifest(`${backupPath}.manifest.json`);
  const document=await verifyBackupManifest(config,envelope);
  await verifyBackupDocument(config,backupPath,document);
  return publishVerifiedSqliteCopy({source:backupPath,destination:restored,verify:async(path)=>{await verifyBackupDocument(config,path,document);return true;}});
}

function openCurrentStore(path) {
  const store=new Store(path,{migrate:false});
  try{
    if(store.verifyMigrationChecksums().version!==Store.supportedSchemaRange().maximum)throw new SafeError('MIGRATION_VERSION_UNSUPPORTED','Maintenance requires the current schema version.',409);
    return store;
  }catch(error){store.close();throw error;}
}

function openCurrentInspection(path) {
  const store=Store.openForInspection(path);
  try{
    if(store.verifyMigrationChecksums().version!==Store.supportedSchemaRange().maximum)throw new SafeError('MIGRATION_VERSION_UNSUPPORTED','Maintenance requires the current schema version.',409);
    return store;
  }catch(error){store.close();throw error;}
}

const BOOTSTRAP_MUTATION_POLICY = Object.freeze({executionMode:'active',writerEpoch:1});

function runtimeMutationPolicy(config) {
  if (config === null || typeof config !== 'object' || config.executionMode !== 'active'
      || !Number.isSafeInteger(config.writerEpoch) || config.writerEpoch < 1) {
    throw new SafeError('OPERATIONAL_MODE_BLOCKED','Mutations require an active runtime writer policy.',409);
  }
  return Object.freeze({executionMode:config.executionMode,writerEpoch:config.writerEpoch});
}

function openAuthorizedMutationStore(config) {
  const policy=runtimeMutationPolicy(config);
  const inspection=openCurrentInspection(config.databasePath);
  try{
    inspection.assertMutationAllowed({executionMode:policy.executionMode,writerEpoch:policy.writerEpoch,intentWriterEpoch:policy.writerEpoch});
  }finally{inspection.close();}
  return Object.freeze({store:openCurrentStore(config.databasePath),policy});
}

function migrateDatabase({databasePath,config}) {
  const path=databasePath??config?.databasePath;
  const policy=config===undefined ? BOOTSTRAP_MUTATION_POLICY : runtimeMutationPolicy(config);
  if(config!==undefined){
    const inspection=Store.openForInspection(path);
    try{
      const version=inspection.schemaVersion();
      if(version>=4)inspection.assertMutationAllowed({executionMode:policy.executionMode,writerEpoch:policy.writerEpoch,intentWriterEpoch:policy.writerEpoch});
      else if(policy.writerEpoch!==1)throw new SafeError('STALE_WRITER_EPOCH','Pending operational schema requires the initial writer epoch.',409);
    }finally{inspection.close();}
  }
  const db=new Store(path,{migrate:true});
  try{
    db.assertMutationAllowed({executionMode:policy.executionMode,writerEpoch:policy.writerEpoch,intentWriterEpoch:policy.writerEpoch});
  }finally{db.close();}
}

async function activateObservedWriter({config,actorId,reasonCode,expectedEpoch,expectedTargetFingerprint}) {
  const store=openCurrentStore(config.databasePath);
  let registry;
  try{
    const state=store.operationalState();
    if(state.mode!=='FROZEN'||state.writerEpoch!==expectedEpoch||state.frozenTargetFingerprint!==expectedTargetFingerprint)throw new SafeError('OPERATIONAL_STATE_CHANGED','Operational control does not match activation evidence.',409);
    registry=await createTargetRegistry(config,{mutationGuard:()=>{throw new SafeError('OPERATIONAL_MODE_BLOCKED','Mutations are disabled during target observation.',409);}});
    const observedAt=Date.now();
    for(const target of registry.values()){
      await target.adapter.status();
      const snapshot=target.adapter.getCapabilitySnapshot();
      if(snapshot.writesEnabled!==true||snapshot.writesLockedReason!==null)throw new SafeError('TARGET_REOBSERVATION_FAILED','The observed target is not write-ready.',409);
      store.recordTargetObservation({instanceId:target.id,targetKey:target.targetKey,capabilityHash:target.capabilityHash,observedAt});
    }
    return store.activateWriter({actorId,reasonCode,expectedEpoch,expectedTargetFingerprint,now:Math.max(observedAt,state.frozenAt)});
  }finally{registry?.close();store.close();}
}

const RUNTIME_SECRET_FILES = Object.freeze([
  'auth-root.key',
  'fingerprint.key',
  'login-rate-limit.key',
]);
const MAX_DIAGNOSTIC_CONFIG_BYTES = 1024 * 1024;
const PORT_PROBE_TIMEOUT_MS = 1_000;
const TARGET_REQUEST_TIMEOUT_MS = 750;
const TARGET_PROBE_DEADLINE_MS = 1_000;
const RELEASE_METADATA_URL = new URL('../../release.json', import.meta.url);
const DIAGNOSTIC_UTF8 = new TextDecoder('utf-8', { fatal: true });

function diagnosticStatuses() {
  const statuses = Object.fromEntries(DOCTOR_FINDING_CODES.map((code) => [code, 'error']));
  statuses.BACKUP_FRESHNESS = 'warn';
  statuses.RECOVERY_DRILL = 'warn';
  statuses.SBOM_PROVENANCE = 'warn';
  return statuses;
}

function sameOpenFile(left, right) {
  return left.dev === right.dev
    && left.ino === right.ino
    && left.birthtimeNs === right.birthtimeNs;
}

function stableOpenFile(left, right) {
  return sameOpenFile(left, right)
    && left.mode === right.mode
    && left.nlink === right.nlink
    && left.size === right.size
    && left.mtimeNs === right.mtimeNs
    && left.ctimeNs === right.ctimeNs;
}

function boundedRegularFile(info, maximumBytes) {
  return info.isFile()
    && !info.isSymbolicLink()
    && info.size >= 2n
    && info.size <= BigInt(maximumBytes);
}

async function readBoundedDiagnosticText(path, maximumBytes) {
  let handle;
  try {
    const beforePath = await lstat(path, { bigint: true });
    if (!boundedRegularFile(beforePath, maximumBytes)) throw new Error('Invalid diagnostic file');
    handle = await open(path, FS_CONSTANTS.O_RDONLY | (FS_CONSTANTS.O_NOFOLLOW ?? 0));
    const before = await handle.stat({ bigint: true });
    if (!boundedRegularFile(before, maximumBytes) || !sameOpenFile(beforePath, before)) {
      throw new Error('Invalid diagnostic file');
    }
    const bytes = Buffer.alloc(Number(before.size));
    const result = await handle.read(bytes, 0, bytes.length, 0);
    const after = await handle.stat({ bigint: true });
    const afterPath = await lstat(path, { bigint: true });
    if (result.bytesRead !== bytes.length
        || !stableOpenFile(before, after)
        || !boundedRegularFile(afterPath, maximumBytes)
        || !stableOpenFile(after, afterPath)) {
      throw new Error('Unstable diagnostic file');
    }
    return DIAGNOSTIC_UTF8.decode(bytes);
  } finally {
    await handle?.close().catch(() => {});
  }
}

async function readDiagnosticConfig(configPath) {
  return parseRuntimeConfigJson(
    await readBoundedDiagnosticText(configPath, MAX_DIAGNOSTIC_CONFIG_BYTES),
    { baseDirectory: process.cwd(), environment: process.env },
  );
}

async function runtimeSecretsValid(config) {
  for (const name of RUNTIME_SECRET_FILES) {
    const value = await readSecretFile(resolve(config.secretDirectory, name), {
      minBytes: 32,
      maxBytes: 32,
      errorCode: 'RUNTIME_SECRET_INVALID',
      errorMessage: 'Runtime secret is invalid.',
    });
    value.fill(0);
  }
  return true;
}

function ownedByRuntime(info) {
  const uid = process.geteuid?.();
  return uid === undefined || info.uid === uid;
}

async function privateDirectoryValid(path) {
  const info = await lstat(path);
  return info.isDirectory() && !info.isSymbolicLink() && ownedByRuntime(info)
    && (process.platform === 'win32' || ((info.mode & 0o077) === 0 && (info.mode & 0o500) === 0o500));
}

async function privateFileValid(path) {
  const info = await lstat(path);
  return info.isFile() && !info.isSymbolicLink() && ownedByRuntime(info)
    && (process.platform === 'win32' || ((info.mode & 0o077) === 0 && (info.mode & 0o400) === 0o400));
}

async function publicFileValid(path) {
  const info = await lstat(path);
  return info.isFile() && !info.isSymbolicLink()
    && (process.platform === 'win32' || (info.mode & 0o022) === 0);
}

async function optionalPrivateFileValid(path) {
  try {
    return await privateFileValid(path);
  } catch (error) {
    if (error?.code === 'ENOENT') return true;
    throw error;
  }
}

async function auditSigningKeysValid(config) {
  const document = Object.freeze({ version: 1, challenge: 'system-plus-doctor' });
  const signature = await signAuditDocument(config, 'doctor-key-pair', document);
  return verifyAuditDocument(config, 'doctor-key-pair', document, signature);
}

async function secretSourceStatus(configPath, config) {
  if (!await runtimeSecretsValid(config)) return 'error';
  for (const path of [config.dataDirectory, config.secretDirectory]) {
    if (!await privateDirectoryValid(path)) return 'error';
  }
  for (const path of [
    config.databasePath,
    config.auditPrivateKeyPath,
    ...RUNTIME_SECRET_FILES.map((name) => resolve(config.secretDirectory, name)),
  ]) {
    if (!await privateFileValid(path)) return 'error';
  }
  const publicFiles = [configPath, config.auditPublicKeyPath];
  if (config.targetConfigPath !== undefined) publicFiles.push(config.targetConfigPath);
  for (const path of publicFiles) if (!await publicFileValid(path)) return 'error';
  for (const suffix of ['-wal', '-shm']) {
    if (!await optionalPrivateFileValid(`${config.databasePath}${suffix}`)) return 'error';
  }
  if (!await auditSigningKeysValid(config)) return 'error';
  return process.platform === 'win32' ? 'warn' : 'ok';
}

async function portBindAvailable(host, port) {
  return new Promise((resolveProbe) => {
    const controller = new AbortController();
    const server = createServer((socket) => socket.destroy());
    let settled = false;
    const finish = (available) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      server.removeAllListeners();
      resolveProbe(available);
    };
    const timeout = setTimeout(() => {
      controller.abort();
      finish(false);
    }, PORT_PROBE_TIMEOUT_MS);
    timeout.unref();
    server.once('error', () => finish(false));
    server.listen({ host, port, exclusive: true, signal: controller.signal }, () => {
      server.close((error) => finish(error === undefined));
    });
  });
}

function operationalModeStatus(config, database) {
  if (typeof database.operationalState !== 'function') return 'error';
  const state = database.operationalState();
  const expectedMode = config.executionMode === 'active' ? 'ACTIVE' : 'FROZEN';
  if (state === null || typeof state !== 'object'
      || state.writerEpoch !== config.writerEpoch
      || state.mode !== expectedMode) {
    return 'error';
  }
  return 'ok';
}

function probeDatabaseWriteLock(databasePath) {
  let database;
  let transaction = false;
  try {
    database = Store.openForWriteLockProbe(databasePath);
    database.db.exec('BEGIN IMMEDIATE');
    transaction = true;
    database.db.exec('ROLLBACK');
    transaction = false;
    return true;
  } catch {
    return false;
  } finally {
    if (transaction) {
      try { database.db.exec('ROLLBACK'); } catch {}
    }
    try { database?.close(); } catch {}
  }
}

function capabilitySnapshot(value) {
  try {
    if (value === null || typeof value !== 'object' || Array.isArray(value)
        || !Number.isSafeInteger(value.schemaVersion) || value.schemaVersion < 1
        || typeof value.capabilityHash !== 'string' || !/^[0-9a-f]{64}$/.test(value.capabilityHash)
        || !Array.isArray(value.capabilities) || value.capabilities.length > 64
        || value.capabilities.some((name) => typeof name !== 'string' || name.length < 1 || name.length > 64)
        || typeof value.writesEnabled !== 'boolean'
        || (value.writesLockedReason !== null
          && (typeof value.writesLockedReason !== 'string' || value.writesLockedReason.length > 256))) {
      return null;
    }
    return Object.freeze({
      writesEnabled: value.writesEnabled,
      writesLockedReason: value.writesLockedReason,
    });
  } catch {
    return null;
  }
}

function combineStatuses(...values) {
  if (values.includes('error')) return 'error';
  return values.includes('warn') ? 'warn' : 'ok';
}

async function boundedTargetProbes(entries) {
  let timeout;
  const probes = Promise.all(entries.map(async (entry) => {
    try {
      await entry.adapter.status();
    } catch {
      return Object.freeze({ reachable:false, snapshot:null });
    }
    let snapshot = null;
    try {
      snapshot = capabilitySnapshot(entry.adapter.getCapabilitySnapshot());
    } catch {}
    return Object.freeze({ reachable:true, snapshot });
  }));
  const deadline = new Promise((resolveDeadline) => {
    timeout = setTimeout(() => resolveDeadline(null), TARGET_PROBE_DEADLINE_MS);
    timeout.unref();
  });
  return Promise.race([probes, deadline]).finally(() => clearTimeout(timeout));
}

async function targetStatuses(config) {
  let registry;
  try {
    registry = await createTargetRegistry(config, { requestTimeoutCapMs: TARGET_REQUEST_TIMEOUT_MS });
  } catch (error) {
    return Object.freeze({
      reachability: 'error',
      capability: 'error',
      binding: 'error',
      writeLock: 'error',
      modeUnsafeSecret: false,
      secretInvalid: error?.code === 'TARGET_SECRET_INVALID',
    });
  }
  try {
    const entries = registry.values();
    if (entries.length === 0) {
      return Object.freeze({
        reachability: 'warn',
        capability: 'warn',
        binding: 'warn',
        writeLock: 'warn',
        modeUnsafeSecret: false,
        secretInvalid: false,
      });
    }
    if (config.executionMode === 'restore-verify') {
      const snapshots = entries.map((entry) => capabilitySnapshot(entry.adapter.getCapabilitySnapshot()));
      const valid = snapshots.every((snapshot) => snapshot !== null);
      const locked = valid && snapshots.every((snapshot) => !snapshot.writesEnabled || snapshot.writesLockedReason !== null);
      return Object.freeze({
        reachability: 'warn',
        capability: valid ? 'ok' : 'error',
        binding: 'ok',
        writeLock: locked ? 'ok' : 'error',
        modeUnsafeSecret: true,
        secretInvalid: false,
      });
    }

    const probes = await boundedTargetProbes(entries);
    if (probes === null) {
      return Object.freeze({
        reachability: 'error', capability: 'error', binding: 'ok', writeLock: 'error',
        modeUnsafeSecret: false, secretInvalid: false,
      });
    }
    const snapshotsValid = probes.every((probe) => probe.snapshot !== null);
    const capabilityDrift = probes.some((probe) => probe.snapshot !== null
      && probe.snapshot.writesLockedReason !== null
      && probe.snapshot.writesLockedReason !== 'PROFILE_READ_ONLY');
    const writesAvailable = snapshotsValid && probes.every((probe) => probe.snapshot.writesEnabled
      && probe.snapshot.writesLockedReason === null);
    return Object.freeze({
      reachability: probes.every((probe) => probe.reachable) ? 'ok' : 'error',
      capability: snapshotsValid && !capabilityDrift ? 'ok' : 'error',
      binding: 'ok',
      writeLock: writesAvailable ? 'ok' : 'error',
      modeUnsafeSecret: false,
      secretInvalid: false,
    });
  } finally {
    registry.close();
  }
}

async function releaseMetadataStatus(config, schemaVersion, expectedSourceSha) {
  if (config === null || schemaVersion === null) return 'error';
  const anchoredSourceSha = expectedSourceSha
    ?? (config.production ? undefined : DEVELOPMENT_SOURCE_SHA);
  let metadata;
  try {
    metadata = await readReleaseMetadata(RELEASE_METADATA_URL, {
      production: config.production,
      expectedPackageVersion: PACKAGE_VERSION,
      expectedSourceSha: anchoredSourceSha,
      expectedMigrationRange: Store.supportedSchemaRange(),
    });
  } catch {
    if (!config.production) {
      try {
        await lstat(RELEASE_METADATA_URL);
      } catch (error) {
        if (error?.code === 'ENOENT') return 'warn';
      }
    }
    return 'error';
  }
  if (schemaVersion === null
      || metadata.migrations.current !== schemaVersion
      || (config.production && anchoredSourceSha === undefined)) {
    return 'error';
  }
  return process.platform === 'win32' ? 'warn' : 'ok';
}

async function runDoctor({ configPath, requireLoopback }, releaseExpectation = {}) {
  const statuses = diagnosticStatuses();
  let config = null;
  try {
    config = await readDiagnosticConfig(configPath);
    const loopback = isLoopbackHost(config.host);
    statuses.CONFIG_SCHEMA = loopback ? 'ok' : (requireLoopback ? 'error' : 'warn');
  } catch {}

  let schemaVersion = null;
  let operationalStatus = 'error';
  let databaseWriteStatus = 'error';
  if (config !== null) {
    try {
      statuses.SECRET_SOURCE = await secretSourceStatus(configPath, config);
    } catch {
      statuses.SECRET_SOURCE = 'error';
    }

    let database;
    try {
      database = Store.openForInspection(config.databasePath);
      statuses.DATABASE = database.ready() ? 'ok' : 'error';
      try {
        const migration = database.verifyMigrationChecksums();
        schemaVersion = migration.version;
        statuses.MIGRATION = migration.version === Store.supportedSchemaRange().maximum ? 'ok' : 'error';
      } catch {
        statuses.MIGRATION = 'error';
      }
      try {
        operationalStatus = operationalModeStatus(config, database);
      } catch {
        operationalStatus = 'error';
      }
      try {
        const chain = database.verifyAudit();
        statuses.AUDIT_CHAIN = chain.valid && await verifySignedCheckpoints(config, database, chain) ? 'ok' : 'error';
      } catch {
        statuses.AUDIT_CHAIN = 'error';
      }
    } catch {
      statuses.DATABASE = 'error';
    } finally {
      try { database?.close(); } catch {}
    }
    databaseWriteStatus = probeDatabaseWriteLock(config.databasePath) ? 'ok' : 'error';

    let portStatus = 'error';
    try {
      portStatus = await portBindAvailable(config.host, config.port) ? 'ok' : 'error';
    } catch {}
    let targets;
    try {
      targets = await targetStatuses(config);
    } catch {
      targets = Object.freeze({
        reachability: 'error', capability: 'error', binding: 'error', writeLock: 'error',
        modeUnsafeSecret: false, secretInvalid: false,
      });
    }
    statuses.TARGET_REACHABILITY = targets.reachability;
    statuses.TARGET_CAPABILITY = targets.capability;
    statuses.TARGET_BINDING = combineStatuses(targets.binding, portStatus);
    statuses.WRITE_LOCK = combineStatuses(databaseWriteStatus, operationalStatus, targets.writeLock);
    if (targets.modeUnsafeSecret || targets.secretInvalid) statuses.SECRET_SOURCE = 'error';
  }

  statuses.RELEASE_METADATA = await releaseMetadataStatus(
    config,
    schemaVersion,
    releaseExpectation.expectedSourceSha,
  );
  const findings = DOCTOR_FINDING_CODES.map((code) => Object.freeze({ code, status: statuses[code] }));
  return Object.freeze({
    ok: findings.every((finding) => finding.status !== 'error'),
    findings: Object.freeze(findings),
  });
}
export async function createDefaultCliPorts(options = {}) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)
      || Object.keys(options).some((key) => key !== 'expectedReleaseSourceSha')
      || (options.expectedReleaseSourceSha !== undefined
        && (typeof options.expectedReleaseSourceSha !== 'string'
          || !/^[0-9a-f]{40}$/.test(options.expectedReleaseSourceSha)))) {
    throw new TypeError('CLI port options are invalid');
  }
  const releaseExpectation = Object.freeze({ expectedSourceSha: options.expectedReleaseSourceSha });
  return {
    config:{
      createInitial:async({paths})=>({
        runtimeConfig:{
          version:RUNTIME_CONFIG_VERSION,executionMode:'active',writerEpoch:1,
          host:'127.0.0.1',port:3100,databasePath:paths.databasePath,
          secretDirectory:paths.secretDirectory,dataDirectory:dirname(paths.databasePath),
          targetConfigPath:paths.targetConfigPath,
          auditPrivateKeyPath:paths.auditPrivateKeyPath,auditPublicKeyPath:paths.auditPublicKeyPath,
          origin:'http://127.0.0.1:3100',production:false,tlsTermination:'none',
          trustProxyHeaders:false,sessionCookieSecure:false,
        },
        targetConfig:{version:1,targets:[]},
      }),
      check:async({configPath,requireLoopback})=>{
        const config=await loadConfig(configPath);
        if(requireLoopback&&!isLoopbackHost(config.host))throw new Error('Loopback is required');
        return config;
      },
    },
    database:{migrate:async(input)=>migrateDatabase(input)},
    roles:{validate:async({roles})=>{if(!Array.isArray(roles)||roles.length===0||roles.some(r=>!ROLES.has(r)))throw new Error('Invalid roles');return [...new Set(roles)].sort();}},
    identity:{
      createBootstrapUser:async({authRootKey,index})=>makeIdentity(authRootKey,index),
      createUser:async({config,username,displayName,roles})=>{
        const root=await readSecretFile(resolve(config.secretDirectory,'auth-root.key'),{
          minBytes:32,maxBytes:32,errorCode:'RUNTIME_SECRET_INVALID',
          errorMessage:'Runtime authentication root is invalid.',
        });
        try{return await makeIdentity(root,0,username,displayName,roles);}finally{root.fill(0);}
      },
    },
    users:{
      insert:async({databasePath,config,userRecord})=>{
        if(databasePath!==undefined){
          const db=openCurrentStore(databasePath);
          try{return db.createBootstrapUser(userRecord,BOOTSTRAP_MUTATION_POLICY);}
          finally{db.close();}
        }
        const {store,policy}=openAuthorizedMutationStore(config);
        try{return store.createUser(userRecord,policy);}finally{store.close();}
      },
      disable:async({config,userId})=>{const {store,policy}=openAuthorizedMutationStore(config);try{return store.disableUser(userId,policy);}finally{store.close();}},
      setRoles:async({config,userId,roles})=>{const {store,policy}=openAuthorizedMutationStore(config);try{return store.setUserRoles(userId,roles,policy);}finally{store.close();}},
    },
    backup:{
      create:async({config,destination,actorId,retentionClass})=>{
        if(config.executionMode==='restore-verify')throw new SafeError('OPERATIONAL_MODE_BLOCKED','Backup creation is disabled during restore verification.',409);
        return createSignedBackup(config,destination,actorId,retentionClass);
      },
      verify:async({config,backupPath})=>verifySignedBackup(config,backupPath),
      restore:async({config,backupPath,destination})=>restoreVerifiedBackup(config,backupPath,destination),
    },
    audit:{
      verify:async({config})=>{
        const db=Store.openForInspection(config.databasePath);
        try{const chain=db.verifyAudit();return {ok:chain.valid&&await verifySignedCheckpoints(config,db,chain)};}finally{db.close();}
      },
      export:async({config,destination})=>{
        const db=Store.openForInspection(config.databasePath);
        try{
          const verification=db.verifyAudit();
          if(!verification.valid||!await verifySignedCheckpoints(config,db,verification))throw new Error('Audit verification failed');
          const checkpoints=db.db.prepare('SELECT seq,entry_hash,signature,created_at FROM audit_checkpoints ORDER BY seq').all();
          const document=Object.freeze({version:1,audit:db.listAudit(Math.max(verification.sequence,1)),verification,checkpoints});
          const signature=await signAuditDocument(config,'audit-export',document);
          await writeFile(destination,`${JSON.stringify({document,signature})}\n`,{flag:'wx',mode:0o600});
          await chmod(destination,0o600);
          return {ok:true};
        }finally{db.close();}
      },
      checkpoint:async({config,destination})=>{
        if(config.executionMode==='restore-verify')throw new SafeError('OPERATIONAL_MODE_BLOCKED','Checkpoint creation is disabled during restore verification.',409);
        const db=openCurrentStore(config.databasePath);
        try{return await createSignedCheckpoint(config,db,destination);}finally{db.close();}
      },
    },
    maintenance:{
      status:async({config})=>{const db=openCurrentInspection(config.databasePath);try{return db.operationalState();}finally{db.close();}},
      inventory:async({config})=>{const db=openCurrentInspection(config.databasePath);try{return db.operationalInventory();}finally{db.close();}},
      freeze:async({config,actorId,reasonCode})=>{const db=openCurrentStore(config.databasePath);try{return db.freezeWriter({actorId,reasonCode});}finally{db.close();}},
      activate:activateObservedWriter,
    },
    doctor:{run:(input)=>runDoctor(input,releaseExpectation)},
  };
}
