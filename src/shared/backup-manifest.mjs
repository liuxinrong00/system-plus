import { canonicalJson, SafeError, sha256 } from './core.mjs';
import { signAuditDocument, verifyAuditDocument } from '../security/audit-signing.mjs';

export const BACKUP_MANIFEST_VERSION = 1;
export const BACKUP_MANIFEST_PURPOSES = Object.freeze({
  BACKUP: 'backup',
  EXPORT: 'export',
});
export const BACKUP_MANIFEST_SIGNING_PURPOSES = Object.freeze({
  BACKUP: 'backup-manifest',
  EXPORT: 'd1-export-manifest',
});
export const BACKUP_MANIFEST_RETENTION_CLASSES = Object.freeze([
  'operational',
  'quarterly',
  'legal-hold',
]);
export const BACKUP_MANIFEST_DATABASE_ENGINES = Object.freeze({
  SQLITE: 'sqlite',
  D1: 'd1',
});
export const BACKUP_MANIFEST_ARTIFACT_FORMATS = Object.freeze({
  SQLITE: 'sqlite',
  D1_SQL: 'd1-sql',
});

const DATABASE_IDENTITY_DOMAIN = 'system-plus/database-identity/v1';
const DOCUMENT_KEYS = Object.freeze([
  'version',
  'purpose',
  'database',
  'migrations',
  'releaseSha',
  'writerEpoch',
  'audit',
  'artifact',
  'counts',
  'storage',
  'targetFingerprint',
  'retentionClass',
  'actorId',
  'capturedAt',
]);
const DOCUMENT_INPUT_KEYS = Object.freeze(DOCUMENT_KEYS.filter(
  (key) => key !== 'version' && key !== 'purpose',
));
const DATABASE_KEYS = Object.freeze(['engine', 'identityHash', 'bookmark']);
const MIGRATIONS_KEYS = Object.freeze(['minimum', 'maximum', 'current', 'ledger']);
const MIGRATION_KEYS = Object.freeze(['version', 'checksum']);
const AUDIT_KEYS = Object.freeze(['tip', 'checkpoint']);
const AUDIT_TIP_KEYS = Object.freeze(['sequence', 'hash']);
const AUDIT_CHECKPOINT_KEYS = Object.freeze(['sequence', 'hash', 'signature']);
const ARTIFACT_KEYS = Object.freeze(['format', 'sha256', 'bytes']);
const COUNTS_KEYS = Object.freeze(['business', 'pending']);
const BUSINESS_COUNT_KEYS = Object.freeze([
  'users',
  'instances',
  'pools',
  'members',
  'operations',
  'alerts',
]);
const PENDING_KEYS = Object.freeze(['operations', 'jobs']);
const PENDING_OPERATION_KEYS = Object.freeze([
  'planned',
  'awaitingApproval',
  'approved',
  'awaitingSecret',
  'ready',
  'dispatching',
  'verifying',
  'outcomeUnknown',
  'reconciling',
  'manualIntervention',
]);
const PENDING_JOB_KEYS = Object.freeze(['ready', 'leased', 'retryWait']);
const STORAGE_COUNT_KEYS = Object.freeze([
  'migrations', 'users', 'sessions', 'instances', 'pools', 'members',
  'operations', 'approvals', 'jobs', 'healthChecks', 'alerts', 'auditEvents',
  'auditCheckpoints', 'operationObservations', 'reauthTickets',
  'loginLimiterBuckets', 'loginLimiterReservations', 'operationalControl',
]);
const ENVELOPE_KEYS = Object.freeze(['document', 'signature']);

const SHA256 = /^[0-9a-f]{64}$/;
const RELEASE_SHA = /^(?:[0-9a-f]{40}|development)$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const MAX_D1_BOOKMARK_BYTES = 4_096;
const D1_BOOKMARK_CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
const SIGNATURE = /^[A-Za-z0-9_-]{85}[AQgw]$/;
const ISO_INSTANT = /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d\.\d{3}Z$/;
const MAX_LEDGER_LENGTH = 4_096;
const MAX_COUNT = 1_000_000_000_000;

function invalid() {
  return new SafeError('BACKUP_MANIFEST_INVALID', 'Backup/export manifest is invalid.', 422);
}

function exactRecord(value, keys) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
      || (Object.getPrototypeOf(value) !== Object.prototype
        && Object.getPrototypeOf(value) !== null)) {
    throw invalid();
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const ownKeys = Reflect.ownKeys(descriptors);
  if (ownKeys.length !== keys.length
      || ownKeys.some((key) => typeof key !== 'string' || !keys.includes(key))) {
    throw invalid();
  }
  for (const key of keys) {
    const descriptor = descriptors[key];
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true) {
      throw invalid();
    }
  }
  return value;
}

function exactArray(value, minimum, maximum) {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype
      || value.length < minimum || value.length > maximum) {
    throw invalid();
  }
  const descriptors = Object.getOwnPropertyDescriptors(value);
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = descriptors[index];
    if (!descriptor || !Object.hasOwn(descriptor, 'value') || descriptor.enumerable !== true) {
      throw invalid();
    }
  }
  const allowedKeys = new Set(['length', ...Array.from(
    { length: value.length },
    (_, index) => String(index),
  )]);
  if (Reflect.ownKeys(descriptors).some(
    (key) => typeof key !== 'string' || !allowedKeys.has(key),
  )) {
    throw invalid();
  }
  return value;
}

function integer(value, minimum = 0, maximum = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) throw invalid();
  return value;
}

function exactString(value, expression) {
  if (typeof value !== 'string' || !expression.test(value)) throw invalid();
  return value;
}

function d1Bookmark(value) {
  if (typeof value !== 'string' || value.length === 0
      || value.length > MAX_D1_BOOKMARK_BYTES
      || Buffer.byteLength(value, 'utf8') > MAX_D1_BOOKMARK_BYTES
      || D1_BOOKMARK_CONTROL.test(value)) {
    throw invalid();
  }
  return value;
}

function timestamp(value) {
  exactString(value, ISO_INSTANT);
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds) || new Date(milliseconds).toISOString() !== value) {
    throw invalid();
  }
  return value;
}

function auditHash(value, sequence) {
  if (sequence === 0) {
    if (value !== 'GENESIS') throw invalid();
    return value;
  }
  return exactString(value, SHA256);
}

function parseDatabase(value, purpose) {
  const input = exactRecord(value, DATABASE_KEYS);
  const engine = input.engine;
  const identityHash = exactString(input.identityHash, SHA256);
  if (purpose === BACKUP_MANIFEST_PURPOSES.BACKUP) {
    if (engine !== BACKUP_MANIFEST_DATABASE_ENGINES.SQLITE || input.bookmark !== null) {
      throw invalid();
    }
    return Object.freeze({ engine, identityHash, bookmark: null });
  }
  if (engine !== BACKUP_MANIFEST_DATABASE_ENGINES.D1) throw invalid();
  return Object.freeze({
    engine,
    identityHash,
    bookmark: d1Bookmark(input.bookmark),
  });
}

function parseMigrations(value) {
  const input = exactRecord(value, MIGRATIONS_KEYS);
  const minimum = integer(input.minimum, 1, MAX_LEDGER_LENGTH);
  const maximum = integer(input.maximum, minimum, MAX_LEDGER_LENGTH);
  const current = integer(input.current, minimum, maximum);
  const rawLedger = exactArray(input.ledger, 1, MAX_LEDGER_LENGTH);
  const ledger = rawLedger.map((rawMigration, index) => {
    const migration = exactRecord(rawMigration, MIGRATION_KEYS);
    const version = integer(migration.version, 1, MAX_LEDGER_LENGTH);
    if (version !== index + 1) throw invalid();
    return Object.freeze({
      version,
      checksum: exactString(migration.checksum, SHA256),
    });
  });
  if (ledger.at(-1).version !== current) throw invalid();
  return Object.freeze({ minimum, maximum, current, ledger: Object.freeze(ledger) });
}

function parseAudit(value) {
  const input = exactRecord(value, AUDIT_KEYS);
  const rawTip = exactRecord(input.tip, AUDIT_TIP_KEYS);
  const tipSequence = integer(rawTip.sequence);
  const tip = Object.freeze({
    sequence: tipSequence,
    hash: auditHash(rawTip.hash, tipSequence),
  });

  const rawCheckpoint = exactRecord(input.checkpoint, AUDIT_CHECKPOINT_KEYS);
  const checkpointSequence = integer(rawCheckpoint.sequence, 0, tipSequence);
  const checkpoint = Object.freeze({
    sequence: checkpointSequence,
    hash: auditHash(rawCheckpoint.hash, checkpointSequence),
    signature: exactString(rawCheckpoint.signature, SIGNATURE),
  });
  if (checkpoint.sequence === tip.sequence && checkpoint.hash !== tip.hash) throw invalid();
  return Object.freeze({ tip, checkpoint });
}

function parseArtifact(value, purpose) {
  const input = exactRecord(value, ARTIFACT_KEYS);
  const expectedFormat = purpose === BACKUP_MANIFEST_PURPOSES.BACKUP
    ? BACKUP_MANIFEST_ARTIFACT_FORMATS.SQLITE
    : BACKUP_MANIFEST_ARTIFACT_FORMATS.D1_SQL;
  if (input.format !== expectedFormat) throw invalid();
  return Object.freeze({
    format: input.format,
    sha256: exactString(input.sha256, SHA256),
    bytes: integer(input.bytes, 1),
  });
}

function parseCountRecord(value, keys) {
  const input = exactRecord(value, keys);
  return Object.freeze(Object.fromEntries(
    keys.map((key) => [key, integer(input[key], 0, MAX_COUNT)]),
  ));
}

function parseCounts(value) {
  const input = exactRecord(value, COUNTS_KEYS);
  const business = parseCountRecord(input.business, BUSINESS_COUNT_KEYS);
  const rawPending = exactRecord(input.pending, PENDING_KEYS);
  const operations = parseCountRecord(rawPending.operations, PENDING_OPERATION_KEYS);
  const jobs = parseCountRecord(rawPending.jobs, PENDING_JOB_KEYS);
  const pendingOperationCount = Object.values(operations).reduce(
    (total, count) => total + count,
    0,
  );
  if (!Number.isSafeInteger(pendingOperationCount)
      || pendingOperationCount > business.operations) {
    throw invalid();
  }
  return Object.freeze({
    business,
    pending: Object.freeze({ operations, jobs }),
  });
}

function parseStorage(value, counts, migrations, audit) {
  const storage = parseCountRecord(value, STORAGE_COUNT_KEYS);
  for (const key of BUSINESS_COUNT_KEYS) {
    if (storage[key] !== counts.business[key]) throw invalid();
  }
  const pendingJobs = Object.values(counts.pending.jobs).reduce((total,count)=>total+count,0);
  if (storage.migrations !== migrations.current || storage.operationalControl !== 1
      || storage.auditEvents !== audit.tip.sequence
      || storage.jobs < pendingJobs || storage.auditCheckpoints < 1) throw invalid();
  return storage;
}

function parsePurpose(value) {
  if (value !== BACKUP_MANIFEST_PURPOSES.BACKUP
      && value !== BACKUP_MANIFEST_PURPOSES.EXPORT) {
    throw invalid();
  }
  return value;
}

export function hashBackupDatabaseIdentity(databaseId) {
  const id = exactString(databaseId, UUID);
  return sha256({ domain: DATABASE_IDENTITY_DOMAIN, databaseId: id });
}

export function parseBackupManifest(value, options = {}) {
  const input = exactRecord(value, DOCUMENT_KEYS);
  if (input.version !== BACKUP_MANIFEST_VERSION) throw invalid();
  const purpose = parsePurpose(input.purpose);
  if (options.expectedPurpose !== undefined && purpose !== options.expectedPurpose) throw invalid();
  if (options.expectedPurpose !== undefined) parsePurpose(options.expectedPurpose);
  if (!BACKUP_MANIFEST_RETENTION_CLASSES.includes(input.retentionClass)) throw invalid();

  const migrations = parseMigrations(input.migrations);
  const counts = parseCounts(input.counts);
  const audit = parseAudit(input.audit);
  return Object.freeze({
    version: BACKUP_MANIFEST_VERSION,
    purpose,
    database: parseDatabase(input.database, purpose),
    migrations,
    releaseSha: exactString(input.releaseSha, RELEASE_SHA),
    writerEpoch: integer(input.writerEpoch, 1),
    audit,
    artifact: parseArtifact(input.artifact, purpose),
    counts,
    storage: parseStorage(input.storage, counts, migrations, audit),
    targetFingerprint: exactString(input.targetFingerprint, SHA256),
    retentionClass: input.retentionClass,
    actorId: exactString(input.actorId, UUID),
    capturedAt: timestamp(input.capturedAt),
  });
}

function createManifest(purpose, input) {
  const value = exactRecord(input, DOCUMENT_INPUT_KEYS);
  return parseBackupManifest({
    version: BACKUP_MANIFEST_VERSION,
    purpose,
    database: value.database,
    migrations: value.migrations,
    releaseSha: value.releaseSha,
    writerEpoch: value.writerEpoch,
    audit: value.audit,
    artifact: value.artifact,
    counts: value.counts,
    storage: value.storage,
    targetFingerprint: value.targetFingerprint,
    retentionClass: value.retentionClass,
    actorId: value.actorId,
    capturedAt: value.capturedAt,
  }, { expectedPurpose: purpose });
}

export function createBackupManifest(input) {
  return createManifest(BACKUP_MANIFEST_PURPOSES.BACKUP, input);
}

export function createExportManifest(input) {
  return createManifest(BACKUP_MANIFEST_PURPOSES.EXPORT, input);
}

export function canonicalBackupManifest(value) {
  return canonicalJson(parseBackupManifest(value));
}

function parseEnvelope(value, purpose) {
  const input = exactRecord(value, ENVELOPE_KEYS);
  return Object.freeze({
    document: parseBackupManifest(input.document, { expectedPurpose: purpose }),
    signature: exactString(input.signature, SIGNATURE),
  });
}
async function verifyCheckpoint(config, document) {
  const checkpoint = document.audit.checkpoint;
  return verifyAuditDocument(
    config,
    'checkpoint',
    Object.freeze({
      version: 1,
      sequence: checkpoint.sequence,
      hash: checkpoint.hash,
    }),
    checkpoint.signature,
  );
}

async function signManifest(config, purpose, document) {
  const parsed = parseBackupManifest(document, { expectedPurpose: purpose });
  if (!await verifyCheckpoint(config, parsed)) throw invalid();
  const signingPurpose = purpose === BACKUP_MANIFEST_PURPOSES.BACKUP
    ? BACKUP_MANIFEST_SIGNING_PURPOSES.BACKUP
    : BACKUP_MANIFEST_SIGNING_PURPOSES.EXPORT;
  const signature = await signAuditDocument(config, signingPurpose, parsed);
  return Object.freeze({ document: parsed, signature });
}

export async function signBackupManifest(config, document) {
  return signManifest(config, BACKUP_MANIFEST_PURPOSES.BACKUP, document);
}

export async function signExportManifest(config, document) {
  return signManifest(config, BACKUP_MANIFEST_PURPOSES.EXPORT, document);
}

async function verifyManifest(config, purpose, envelope) {
  const parsed = parseEnvelope(envelope, purpose);
  const signingPurpose = purpose === BACKUP_MANIFEST_PURPOSES.BACKUP
    ? BACKUP_MANIFEST_SIGNING_PURPOSES.BACKUP
    : BACKUP_MANIFEST_SIGNING_PURPOSES.EXPORT;
  if (!await verifyAuditDocument(
    config,
    signingPurpose,
    parsed.document,
    parsed.signature,
  )) {
    throw invalid();
  }
  if (!await verifyCheckpoint(config, parsed.document)) throw invalid();
  return parsed.document;
}

export async function verifyBackupManifest(config, envelope) {
  return verifyManifest(config, BACKUP_MANIFEST_PURPOSES.BACKUP, envelope);
}

export async function verifyExportManifest(config, envelope) {
  return verifyManifest(config, BACKUP_MANIFEST_PURPOSES.EXPORT, envelope);
}
