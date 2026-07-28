import { backup as backupDatabase, DatabaseSync } from 'node:sqlite';
import { chmod, copyFile, lstat, mkdir, mkdtemp, rm } from 'node:fs/promises';
import { constants as fsConstants, createReadStream, lstatSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash, randomUUID } from 'node:crypto';
import { canonicalJson, newId, nowMs, SafeError, sha256 } from '../shared/core.mjs';
import { MUTATION_JOB_KINDS, QUIESCENCE_JOB_KINDS } from '../worker/contracts.mjs';
import { assertOperationalMutation, OPERATIONAL_MODES, validateOperationalReasonCode, validateWriterEpoch } from '../domain/operational-control.mjs';
import { LOGIN_LIMIT_OUTCOME, LOGIN_LIMIT_VALIDATION, validateLoginLimitPolicy } from '../security/login-limiter.mjs';
import { publishVerifiedSqliteCopy, removePublishedSqliteCopy } from '../backup/sqlite-publication.mjs';

const SCHEMA = `
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS migrations(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL, checksum TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, display_name TEXT NOT NULL, password_record TEXT NOT NULL, roles_json TEXT NOT NULL, last_totp_counter INTEGER NOT NULL DEFAULT -1, disabled_at INTEGER, version INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), csrf_hash TEXT NOT NULL, mfa_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, absolute_expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, revoked_at INTEGER);
CREATE TABLE IF NOT EXISTS instances(id TEXT PRIMARY KEY, alias TEXT UNIQUE NOT NULL, target_key TEXT UNIQUE NOT NULL, capability_hash TEXT, writes_locked_reason TEXT, last_probe_at INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS pools(id TEXT PRIMARY KEY, instance_id TEXT NOT NULL REFERENCES instances(id), name TEXT NOT NULL, owner_id TEXT REFERENCES users(id), target_group TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'ACTIVE', policy_json TEXT NOT NULL, policy_version INTEGER NOT NULL DEFAULT 1, version INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, UNIQUE(instance_id,name));
CREATE TABLE IF NOT EXISTS members(id TEXT PRIMARY KEY, pool_id TEXT NOT NULL REFERENCES pools(id), predecessor_id TEXT REFERENCES members(id), external_channel_id TEXT, deterministic_name TEXT NOT NULL, provider TEXT NOT NULL, fingerprint TEXT, mask_suffix TEXT, weight INTEGER NOT NULL, allowed_models_json TEXT NOT NULL, lifecycle TEXT NOT NULL, desired_enabled INTEGER NOT NULL, observed_enabled INTEGER, config_digest TEXT, drain_until INTEGER, version INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, UNIQUE(pool_id,deterministic_name));
CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY, type TEXT NOT NULL, member_id TEXT REFERENCES members(id), pool_id TEXT REFERENCES pools(id), requester_id TEXT NOT NULL REFERENCES users(id), state TEXT NOT NULL, stage TEXT NOT NULL, plan_json TEXT NOT NULL, plan_hash TEXT NOT NULL, precondition_hash TEXT NOT NULL, capability_hash TEXT, expires_at INTEGER NOT NULL, idempotency_key TEXT NOT NULL, request_hash TEXT NOT NULL, external_channel_id TEXT, attempt INTEGER NOT NULL DEFAULT 0, outcome_class TEXT, version INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, UNIQUE(requester_id,idempotency_key));
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, operation_id TEXT NOT NULL REFERENCES operations(id), approver_id TEXT NOT NULL REFERENCES users(id), plan_hash TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT, decided_at INTEGER NOT NULL, UNIQUE(operation_id,approver_id));
CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, kind TEXT NOT NULL, operation_id TEXT REFERENCES operations(id), member_id TEXT REFERENCES members(id), instance_id TEXT REFERENCES instances(id), dedupe_key TEXT UNIQUE NOT NULL, state TEXT NOT NULL, run_at INTEGER NOT NULL, lease_owner TEXT, lease_generation INTEGER NOT NULL DEFAULT 0, leased_until INTEGER, attempts INTEGER NOT NULL DEFAULT 0, max_attempts INTEGER NOT NULL, last_error_class TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS health_checks(id TEXT PRIMARY KEY, member_id TEXT REFERENCES members(id), instance_id TEXT REFERENCES instances(id), kind TEXT NOT NULL, result TEXT NOT NULL, failure_class TEXT, latency_ms INTEGER, observed_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, member_id TEXT REFERENCES members(id), instance_id TEXT REFERENCES instances(id), rule_key TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL, summary_code TEXT NOT NULL, safe_context_json TEXT NOT NULL, first_seen_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, acknowledged_by TEXT REFERENCES users(id), acknowledged_at INTEGER, recovered_at INTEGER, UNIQUE(rule_key,member_id,instance_id,status));
CREATE TABLE IF NOT EXISTS audit_events(seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL, occurred_at INTEGER NOT NULL, actor_id TEXT, action TEXT NOT NULL, resource_type TEXT NOT NULL, resource_id TEXT NOT NULL, operation_id TEXT, outcome TEXT NOT NULL, request_id TEXT, details_json TEXT NOT NULL, previous_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_events_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are immutable'); END;
CREATE TRIGGER IF NOT EXISTS audit_events_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are immutable'); END;
CREATE TABLE IF NOT EXISTS audit_checkpoints(seq INTEGER PRIMARY KEY, entry_hash TEXT NOT NULL, signature TEXT NOT NULL, created_at INTEGER NOT NULL);
`;
const MIGRATION_2 = `
CREATE TABLE IF NOT EXISTS operation_observations(id TEXT PRIMARY KEY, operation_id TEXT NOT NULL REFERENCES operations(id), member_id TEXT REFERENCES members(id), instance_id TEXT NOT NULL REFERENCES instances(id), channel_id TEXT, source TEXT NOT NULL, safe_projection_json TEXT NOT NULL, capability_hash TEXT, observed_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS operation_observations_operation_time ON operation_observations(operation_id,observed_at DESC);
CREATE INDEX IF NOT EXISTS jobs_due ON jobs(state,run_at);
`;
const MIGRATION_3 = `
CREATE TABLE IF NOT EXISTS reauth_tickets(token_hash TEXT PRIMARY KEY,session_hash TEXT NOT NULL,operation_id TEXT NOT NULL,action TEXT NOT NULL,plan_hash TEXT NOT NULL,version INTEGER NOT NULL,expires_at INTEGER NOT NULL,used_at INTEGER);
ALTER TABLE reauth_tickets RENAME TO reauth_tickets_legacy_v2;
CREATE TABLE reauth_tickets(token_hash TEXT PRIMARY KEY,session_hash TEXT NOT NULL REFERENCES sessions(token_hash),operation_id TEXT NOT NULL REFERENCES operations(id),action TEXT NOT NULL,plan_hash TEXT NOT NULL,version INTEGER NOT NULL,expires_at INTEGER NOT NULL,used_at INTEGER);
INSERT INTO reauth_tickets(token_hash,session_hash,operation_id,action,plan_hash,version,expires_at,used_at) SELECT token_hash,session_hash,operation_id,action,plan_hash,version,expires_at,used_at FROM reauth_tickets_legacy_v2;
DROP TABLE reauth_tickets_legacy_v2;
CREATE INDEX reauth_tickets_session_live ON reauth_tickets(session_hash,used_at,expires_at);
CREATE INDEX reauth_tickets_operation_action_live ON reauth_tickets(operation_id,action,version,used_at,expires_at);
CREATE INDEX reauth_tickets_expiry ON reauth_tickets(expires_at);
`;
const MIGRATION_4 = `
CREATE TABLE operational_control(singleton INTEGER PRIMARY KEY CHECK(singleton=1),mode TEXT NOT NULL CHECK(mode IN ('ACTIVE','FREEZING','FROZEN')),writer_epoch INTEGER NOT NULL CHECK(writer_epoch>=1),database_id TEXT NOT NULL UNIQUE,actor_id TEXT REFERENCES users(id),reason_code TEXT,frozen_at INTEGER,frozen_target_fingerprint TEXT CHECK(frozen_target_fingerprint IS NULL OR (length(frozen_target_fingerprint)=64 AND frozen_target_fingerprint NOT GLOB '*[^0-9a-f]*')),version INTEGER NOT NULL DEFAULT 1,created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL);
ALTER TABLE operations ADD COLUMN writer_epoch INTEGER NOT NULL DEFAULT 1;
ALTER TABLE jobs ADD COLUMN writer_epoch INTEGER;
UPDATE jobs SET writer_epoch=1 WHERE kind IN ('OPERATION_EXECUTION','ROTATION_OLD_DISABLE');
CREATE TABLE login_limiter_buckets(dimension TEXT NOT NULL CHECK(dimension IN ('pair','network','global')),key_hash TEXT NOT NULL CHECK(length(key_hash)=64 AND key_hash NOT GLOB '*[^0-9a-f]*'),failures INTEGER NOT NULL DEFAULT 0 CHECK(failures>=0),window_ends_at INTEGER NOT NULL,in_flight INTEGER NOT NULL DEFAULT 0 CHECK(in_flight>=0),expires_at INTEGER NOT NULL,PRIMARY KEY(dimension,key_hash));
CREATE TABLE login_limiter_reservations(id TEXT PRIMARY KEY,pair_key TEXT NOT NULL CHECK(length(pair_key)=64 AND pair_key NOT GLOB '*[^0-9a-f]*'),network_key TEXT NOT NULL CHECK(length(network_key)=64 AND network_key NOT GLOB '*[^0-9a-f]*'),global_key TEXT NOT NULL CHECK(length(global_key)=64 AND global_key NOT GLOB '*[^0-9a-f]*'),expires_at INTEGER NOT NULL,created_at INTEGER NOT NULL);
CREATE INDEX login_limiter_buckets_expiry ON login_limiter_buckets(expires_at,in_flight);
CREATE INDEX login_limiter_reservations_expiry ON login_limiter_reservations(expires_at);
CREATE INDEX login_limiter_reservations_pair_expiry ON login_limiter_reservations(pair_key,expires_at);
CREATE INDEX login_limiter_reservations_network_expiry ON login_limiter_reservations(network_key,expires_at);
CREATE INDEX login_limiter_reservations_global_expiry ON login_limiter_reservations(global_key,expires_at);
CREATE INDEX jobs_mutation_quiescence ON jobs(kind,state,leased_until);
CREATE INDEX operations_mutation_quiescence ON operations(state,updated_at);
`;
const MIGRATION_4_CONTRACT = Object.freeze({
  sql: MIGRATION_4,
  initializer: "operational_control:ACTIVE:writer_epoch=1:database_id=random-uuid:v1",
});

function operationalMigration(database) {
  database.exec(MIGRATION_4);
  const time=nowMs();
  database.prepare("INSERT INTO operational_control(singleton,mode,writer_epoch,database_id,actor_id,reason_code,frozen_at,frozen_target_fingerprint,version,created_at,updated_at) VALUES(1,'ACTIVE',1,?,NULL,NULL,NULL,NULL,1,?,?)").run(randomUUID(),time,time);
}

function sqlMigration(version, sql) {
  return Object.freeze({
    version,
    checksum: sha256(sql),
    apply(database) { database.exec(sql); },
  });
}

function codeMigration(version, source, apply) {
  return Object.freeze({ version, checksum: sha256({ source, contract:'system-plus/code-migration/v1' }), apply });
}

export const MIGRATION_REGISTRY = Object.freeze([
  sqlMigration(1, SCHEMA),
  sqlMigration(2, MIGRATION_2),
  sqlMigration(3, MIGRATION_3),
  codeMigration(4, MIGRATION_4_CONTRACT, operationalMigration),
]);
export const SUPPORTED_SCHEMA_RANGE = Object.freeze({ minimum: 1, maximum: MIGRATION_REGISTRY.at(-1).version });

function rowObject(row) { return row === undefined ? null : Object.freeze({ ...row }); }
function parse(row, field) { return row[field] === null ? null : JSON.parse(row[field]); }
async function fileSha256(path) { const hash=createHash('sha256'); for await (const chunk of createReadStream(path)) hash.update(chunk); return hash.digest('hex'); }

const MUTATION_JOB_KIND_VALUES = Object.freeze([...MUTATION_JOB_KINDS]);
const MUTATION_JOB_PLACEHOLDERS = MUTATION_JOB_KIND_VALUES.map(()=>'?').join(',');
const QUIESCENCE_JOB_KIND_VALUES = Object.freeze([...QUIESCENCE_JOB_KINDS]);
const QUIESCENCE_JOB_PLACEHOLDERS = QUIESCENCE_JOB_KIND_VALUES.map(()=>'?').join(',');
const RECONCILIATION_JOB_KINDS = Object.freeze(new Set(QUIESCENCE_JOB_KIND_VALUES.filter((kind)=>!MUTATION_JOB_KINDS.has(kind))));
const INVENTORY_LIMIT = 10_000;
const HOUR_MS = 60 * 60_000;
const TARGET_FINGERPRINT_PATTERN = /^[0-9a-f]{64}$/;
const TARGET_FINGERPRINT_DOMAIN = 'system-plus/target-inventory/v1';
const BUSINESS_TABLES = Object.freeze({
  users:'users', instances:'instances', pools:'pools', members:'members',
  operations:'operations', alerts:'alerts',
});
const STORAGE_TABLES = Object.freeze({
  migrations:'migrations', users:'users', sessions:'sessions', instances:'instances',
  pools:'pools', members:'members', operations:'operations', approvals:'approvals',
  jobs:'jobs', healthChecks:'health_checks', alerts:'alerts', auditEvents:'audit_events',
  auditCheckpoints:'audit_checkpoints', operationObservations:'operation_observations',
  reauthTickets:'reauth_tickets', loginLimiterBuckets:'login_limiter_buckets',
  loginLimiterReservations:'login_limiter_reservations', operationalControl:'operational_control',
});
const PENDING_OPERATION_STATES = Object.freeze({
  planned:'PLANNED', awaitingApproval:'AWAITING_APPROVAL', approved:'APPROVED',
  awaitingSecret:'AWAITING_SECRET', ready:'READY', dispatching:'DISPATCHING',
  verifying:'VERIFYING', outcomeUnknown:'OUTCOME_UNKNOWN', reconciling:'RECONCILING',
  manualIntervention:'MANUAL_INTERVENTION',
});
const PENDING_JOB_STATES = Object.freeze({ ready:'READY', leased:'LEASED', retryWait:'RETRY_WAIT' });

function tableCounts(database, tables) {
  return Object.freeze(Object.fromEntries(Object.entries(tables).map(
    ([name, table]) => [name, database.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get().count],
  )));
}

function selectedStateCounts(database, table, states) {
  const counts = new Map(database.prepare(`SELECT state,COUNT(*) AS count FROM ${table} GROUP BY state`).all().map(
    (row) => [row.state, row.count],
  ));
  return Object.freeze(Object.fromEntries(Object.entries(states).map(
    ([name, state]) => [name, counts.get(state) ?? 0],
  )));
}

function operationalSnapshot(row) {
  if (!row) throw new SafeError('OPERATIONAL_CONTROL_INVALID','Operational control is unavailable.',503);
  return Object.freeze({
    mode: row.mode,
    writerEpoch: row.writer_epoch,
    databaseId: row.database_id,
    actorId: row.actor_id,
    reasonCode: row.reason_code,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    frozenAt: row.frozen_at,
    frozenTargetFingerprint: row.frozen_target_fingerprint,
  });
}

function inventoryIds(rows, name) {
  if (rows.length > INVENTORY_LIMIT) throw new SafeError('QUIESCENCE_INVENTORY_LIMIT','Mutation inventory exceeds its safe bound.',409);
  const ids=rows.map((row)=>row.id);
  if(ids.some((id)=>typeof id!=='string'))throw new SafeError('OPERATIONAL_CONTROL_INVALID',`${name} inventory is invalid.`,503);
  return Object.freeze(ids);
}

function checkedDeadline(now, duration) {
  const value=now+duration;
  if(!Number.isSafeInteger(value))throw new TypeError('Limiter deadline overflowed');
  return value;
}

function boundedRetryAfter(value) {
  return Math.min(Math.max(value,1),HOUR_MS);
}

function requireMutationPolicy(store, policy) {
  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)
      || Object.getPrototypeOf(policy) !== Object.prototype
      || Object.keys(policy).length !== 2
      || !Object.hasOwn(policy, 'executionMode')
      || !Object.hasOwn(policy, 'writerEpoch')) {
    throw new TypeError('An exact operational mutation policy is required');
  }
  return store.assertMutationAllowed({
    executionMode:policy.executionMode,
    writerEpoch:policy.writerEpoch,
    intentWriterEpoch:policy.writerEpoch,
  });
}

function insertUserRecord(store, user, time) {
  store.db.prepare('INSERT INTO users(id,username,display_name,password_record,roles_json,last_totp_counter,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)').run(user.id,user.username,user.displayName,canonicalJson(user.passwordRecord),canonicalJson(user.roles),-1,time,time);
  const created = store.userById(user.id);
  store.appendAudit({action:'USER_CREATED',resourceType:'user',resourceId:user.id,outcome:'SUCCEEDED',details:{roles:created.roles}});
  return created;
}

export class Store {
  constructor(path, options = {}) {
    const migrate = options.migrate !== false;
    const readOnly = options.readOnly === true;
    const writeLockProbe = options.writeLockProbe === true;
    if (readOnly && migrate) throw new TypeError('Read-only stores cannot apply migrations');
    if (writeLockProbe && (migrate || readOnly)) throw new TypeError('Write-lock probes must be non-migrating read/write stores');
    this.path = path === ':memory:' ? path : resolve(path);
    this.db = readOnly
      ? new DatabaseSync(this.path, { readOnly:true })
      : (writeLockProbe ? new DatabaseSync(this.path, { timeout:100 }) : new DatabaseSync(this.path));
    try {
      if (!writeLockProbe) {
        this.db.exec(readOnly
          ? 'PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;'
          : 'PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;');
      }
      if (migrate) this.migrate();
    } catch (error) {
      try { this.db.close(); } catch {}
      throw error;
    }
  }
  static openForInspection(path) { return new Store(path, { migrate:false, readOnly:true }); }
  static openForWriteLockProbe(path) {
    const target = resolve(path);
    const info = lstatSync(target);
    if (!info.isFile() || info.isSymbolicLink()) {
      throw new SafeError('DATABASE_INVALID', 'Database storage is invalid.', 503);
    }
    return new Store(target, { migrate:false, writeLockProbe:true });
  }
  schemaVersion() {
    const row = this.db.prepare('SELECT MAX(version) AS version FROM migrations').get();
    return row?.version ?? 0;
  }
  static supportedSchemaRange() { return SUPPORTED_SCHEMA_RANGE; }
  supportedSchemaRange() { return SUPPORTED_SCHEMA_RANGE; }
  verifyMigrationChecksums() {
    const rows = this.db.prepare('SELECT version,checksum FROM migrations ORDER BY version').all();
    let expectedVersion = 1;
    for (const row of rows) {
      if (!Number.isSafeInteger(row.version) || row.version !== expectedVersion) {
        throw new SafeError('MIGRATION_HISTORY_INVALID', 'Schema migration history is invalid.', 503);
      }
      const migration = MIGRATION_REGISTRY[row.version - 1];
      if (!migration) {
        throw new SafeError('MIGRATION_VERSION_UNSUPPORTED', 'Database schema version is newer than this runtime supports.', 503);
      }
      if (row.checksum !== migration.checksum) {
        throw new SafeError('MIGRATION_CHECKSUM_MISMATCH', 'Schema migration checksum mismatch.', 503);
      }
      expectedVersion += 1;
    }
    return Object.freeze({
      valid: true,
      version: rows.at(-1)?.version ?? 0,
      migrations: Object.freeze(rows.map((row) => Object.freeze({ version: row.version, checksum: row.checksum }))),
    });
  }
  migrate() {
    this.db.exec('CREATE TABLE IF NOT EXISTS migrations(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL, checksum TEXT NOT NULL);');
    this.verifyMigrationChecksums();
    for (const migration of MIGRATION_REGISTRY) {
      try {
        this.transaction(() => {
          const recorded = this.db.prepare('SELECT checksum FROM migrations WHERE version=?').get(migration.version);
          if (recorded) {
            if (recorded.checksum !== migration.checksum) {
              throw new SafeError('MIGRATION_CHECKSUM_MISMATCH', 'Schema migration checksum mismatch.', 503);
            }
            return;
          }
          migration.apply(this.db);
          this.db.prepare('INSERT INTO migrations(version,applied_at,checksum) VALUES(?,?,?)').run(migration.version, nowMs(), migration.checksum);
        });
      } catch (cause) {
        if (cause instanceof SafeError) throw cause;
        const error = new SafeError('MIGRATION_FAILED', 'Database schema migration failed.', 503);
        error.cause = cause;
        throw error;
      }
    }
    return this.verifyMigrationChecksums();
  }
  transaction(fn) { this.db.exec('BEGIN IMMEDIATE'); try { const value = fn(); this.db.exec('COMMIT'); return value; } catch (error) { this.db.exec('ROLLBACK'); throw error; } }
  close() { this.db.close(); }
  ready() { return this.db.prepare('SELECT 1 AS ok').get().ok === 1; }
  targetFingerprint() {
    const targets=this.db.prepare('SELECT id,target_key,capability_hash,writes_locked_reason FROM instances ORDER BY id').all();
    return sha256({domain:TARGET_FINGERPRINT_DOMAIN,targets});
  }
  recordTargetObservation({ instanceId, targetKey, capabilityHash, observedAt=nowMs() }) {
    if(typeof instanceId!=='string'||typeof targetKey!=='string'||!TARGET_FINGERPRINT_PATTERN.test(targetKey)||typeof capabilityHash!=='string'||!TARGET_FINGERPRINT_PATTERN.test(capabilityHash)||!Number.isSafeInteger(observedAt)||observedAt<0)throw new TypeError('Target observation is invalid');
    return this.transaction(()=>{
      const state=this.operationalState();
      if(state.mode!==OPERATIONAL_MODES.FROZEN)throw new SafeError('OPERATIONAL_MODE_BLOCKED','Target cutover observation requires a frozen writer.',409);
      const changed=this.db.prepare('UPDATE instances SET last_probe_at=?,updated_at=? WHERE id=? AND target_key=? AND capability_hash=?').run(observedAt,observedAt,instanceId,targetKey,capabilityHash).changes;
      if(changed!==1)throw new SafeError('TARGET_REOBSERVATION_FAILED','The target could not be matched to frozen evidence.',409);
      return Object.freeze({instanceId,targetKey,capabilityHash,observedAt});
    });
  }
  backupEvidence() {
    const migration=this.verifyMigrationChecksums();
    const supported=this.supportedSchemaRange();
    if(migration.version!==supported.maximum)throw new SafeError('MIGRATION_VERSION_UNSUPPORTED','Backup evidence requires the current schema version.',409);
    const audit=this.verifyAudit();
    if(!audit.valid)throw new SafeError('AUDIT_INVALID','Backup audit evidence is invalid.',422);
    const checkpoint=this.db.prepare('SELECT seq,entry_hash,signature FROM audit_checkpoints WHERE seq<=? ORDER BY seq DESC LIMIT 1').get(audit.sequence);
    if(!checkpoint)throw new SafeError('BACKUP_CHECKPOINT_REQUIRED','A signed audit checkpoint is required before backup.',409);
    const state=this.operationalState();
    return Object.freeze({
      databaseId:state.databaseId,
      operational:state,
      migrations:Object.freeze({minimum:supported.minimum,maximum:supported.maximum,current:migration.version,ledger:migration.migrations}),
      audit:Object.freeze({tip:Object.freeze({sequence:audit.sequence,hash:audit.hash}),checkpoint:Object.freeze({sequence:checkpoint.seq,hash:checkpoint.entry_hash,signature:checkpoint.signature})}),
      counts:Object.freeze({business:tableCounts(this.db,BUSINESS_TABLES),pending:Object.freeze({operations:selectedStateCounts(this.db,'operations',PENDING_OPERATION_STATES),jobs:selectedStateCounts(this.db,'jobs',PENDING_JOB_STATES)})}),
      storage:tableCounts(this.db,STORAGE_TABLES),
      targetFingerprint:this.targetFingerprint(),
    });
  }
  operationalState() {
    return operationalSnapshot(this.db.prepare('SELECT * FROM operational_control WHERE singleton=1').get());
  }
  assertMutationAllowed({ executionMode, writerEpoch, intentWriterEpoch }) {
    return assertOperationalMutation({ executionMode, runtimeWriterEpoch:writerEpoch, persisted:this.operationalState(), intentWriterEpoch });
  }
  assertMaintenanceActor(actorId) {
    if(typeof actorId!=='string')throw new SafeError('MAINTENANCE_ACTOR_INVALID','The maintenance actor is invalid.',403);
    const row=this.db.prepare('SELECT roles_json FROM users WHERE id=? AND disabled_at IS NULL').get(actorId);
    if(!row)throw new SafeError('MAINTENANCE_ACTOR_INVALID','The maintenance actor is invalid.',403);
    const roles=JSON.parse(row.roles_json);
    if(!Array.isArray(roles)||!roles.some((role)=>role==='OPERATOR'||role==='ADMIN'))throw new SafeError('MAINTENANCE_ACTOR_INVALID','The maintenance actor is invalid.',403);
    return actorId;
  }
  operationalInventory() {
    const state=this.operationalState();
    const leasedMutationJobIds=inventoryIds(this.db.prepare(`SELECT id FROM jobs WHERE kind IN (${QUIESCENCE_JOB_PLACEHOLDERS}) AND state='LEASED' ORDER BY id`).all(...QUIESCENCE_JOB_KIND_VALUES),'leased mutation or reconciliation job');
    const liveOperationIds=inventoryIds(this.db.prepare("SELECT id FROM operations WHERE state IN ('DISPATCHING','VERIFYING','RECONCILING') ORDER BY id").all(),'live operation');
    const pendingMutationJobIds=inventoryIds(this.db.prepare(`SELECT id FROM jobs WHERE kind IN (${MUTATION_JOB_PLACEHOLDERS}) AND state IN ('READY','RETRY_WAIT') ORDER BY id`).all(...MUTATION_JOB_KIND_VALUES),'pending mutation job');
    const outcomeUnknownOperationIds=inventoryIds(this.db.prepare("SELECT id FROM operations WHERE state='OUTCOME_UNKNOWN' ORDER BY id").all(),'unknown operation');
    const manualInterventionOperationIds=inventoryIds(this.db.prepare("SELECT id FROM operations WHERE state='MANUAL_INTERVENTION' ORDER BY id").all(),'manual operation');
    return Object.freeze({mode:state.mode,writerEpoch:state.writerEpoch,frozenAt:state.frozenAt,frozenTargetFingerprint:state.frozenTargetFingerprint,currentTargetFingerprint:this.targetFingerprint(),leasedMutationJobIds,liveOperationIds,pendingMutationJobIds,outcomeUnknownOperationIds,manualInterventionOperationIds});
  }
  freezeWriter({ actorId, reasonCode, now=nowMs() }) {
    this.assertMaintenanceActor(actorId);
    validateOperationalReasonCode(reasonCode);
    if(!Number.isSafeInteger(now)||now<0)throw new TypeError('Maintenance time is invalid');
    const started=this.transaction(()=>{
      const state=this.operationalState();
      if(state.mode===OPERATIONAL_MODES.FROZEN)return state;
      if(state.mode===OPERATIONAL_MODES.ACTIVE){
        const changed=this.db.prepare("UPDATE operational_control SET mode='FREEZING',actor_id=?,reason_code=?,frozen_at=NULL,frozen_target_fingerprint=NULL,version=version+1,updated_at=? WHERE singleton=1 AND mode='ACTIVE' AND writer_epoch=? AND version=?").run(actorId,reasonCode,now,state.writerEpoch,state.version).changes;
        if(changed!==1)throw new SafeError('OPERATIONAL_STATE_CHANGED','Operational control changed.',409);
        this.appendAudit({actorId,occurredAt:now,action:'WRITER_FREEZE_STARTED',resourceType:'operational-control',resourceId:'global',outcome:'SUCCEEDED',details:{writerEpoch:state.writerEpoch,reasonCode}});
      }else if(state.mode!==OPERATIONAL_MODES.FREEZING)throw new SafeError('OPERATIONAL_STATE_INVALID','Operational control state is invalid.',409);
      return this.operationalState();
    });
    if(started.mode===OPERATIONAL_MODES.FROZEN)return started;
    return this.transaction(()=>{
      const state=this.operationalState();
      if(state.mode===OPERATIONAL_MODES.FROZEN)return state;
      if(state.mode!==OPERATIONAL_MODES.FREEZING)throw new SafeError('OPERATIONAL_STATE_CHANGED','Operational control changed.',409);
      const inventory=this.operationalInventory();
      if(inventory.leasedMutationJobIds.length>0||inventory.liveOperationIds.length>0)throw new SafeError('MUTATION_WORK_ACTIVE','Writer freeze is waiting for live mutation work.',409);
      const targetFingerprint=this.targetFingerprint();
      const changed=this.db.prepare("UPDATE operational_control SET mode='FROZEN',actor_id=?,reason_code=?,frozen_at=?,frozen_target_fingerprint=?,version=version+1,updated_at=? WHERE singleton=1 AND mode='FREEZING' AND writer_epoch=? AND version=?").run(actorId,reasonCode,now,targetFingerprint,now,state.writerEpoch,state.version).changes;
      if(changed!==1)throw new SafeError('OPERATIONAL_STATE_CHANGED','Operational control changed.',409);
      this.appendAudit({actorId,occurredAt:now,action:'WRITER_FROZEN',resourceType:'operational-control',resourceId:'global',outcome:'SUCCEEDED',details:{writerEpoch:state.writerEpoch,reasonCode,targetFingerprint,pendingMutationJobs:inventory.pendingMutationJobIds.length,outcomeUnknownOperations:inventory.outcomeUnknownOperationIds.length,manualInterventionOperations:inventory.manualInterventionOperationIds.length}});
      return this.operationalState();
    });
  }
  activateWriter({ actorId, reasonCode, expectedEpoch, expectedTargetFingerprint, now=nowMs() }) {
    this.assertMaintenanceActor(actorId);
    validateOperationalReasonCode(reasonCode);
    validateWriterEpoch(expectedEpoch,'expected writer epoch');
    if(typeof expectedTargetFingerprint!=='string'||!TARGET_FINGERPRINT_PATTERN.test(expectedTargetFingerprint))throw new SafeError('TARGET_FINGERPRINT_INVALID','The approved target fingerprint is invalid.',422);
    if(!Number.isSafeInteger(now)||now<0)throw new TypeError('Maintenance time is invalid');
    return this.transaction(()=>{
      const state=this.operationalState();
      if(state.mode!==OPERATIONAL_MODES.FROZEN||state.writerEpoch!==expectedEpoch)throw new SafeError('OPERATIONAL_STATE_CHANGED','Operational control does not match the approved activation.',409);
      const currentTargetFingerprint=this.targetFingerprint();
      if(state.frozenTargetFingerprint!==expectedTargetFingerprint||currentTargetFingerprint!==expectedTargetFingerprint)throw new SafeError('TARGET_FINGERPRINT_CHANGED','The target inventory changed after freeze.',409);
      const staleObservations=this.db.prepare('SELECT COUNT(*) AS count FROM instances WHERE last_probe_at IS NULL OR last_probe_at<?').get(state.frozenAt).count;
      if(staleObservations!==0)throw new SafeError('TARGET_REOBSERVATION_REQUIRED','Every target must be reobserved after freeze.',409);
      const inventory=this.operationalInventory();
      if(inventory.leasedMutationJobIds.length>0||inventory.liveOperationIds.length>0)throw new SafeError('MUTATION_WORK_ACTIVE','Writer activation is blocked by live mutation work.',409);
      const nextEpoch=expectedEpoch+1;
      if(!Number.isSafeInteger(nextEpoch))throw new SafeError('WRITER_EPOCH_EXHAUSTED','Writer epoch cannot be advanced.',409);
      const changed=this.db.prepare("UPDATE operational_control SET mode='ACTIVE',writer_epoch=?,actor_id=?,reason_code=?,frozen_at=NULL,frozen_target_fingerprint=NULL,version=version+1,updated_at=? WHERE singleton=1 AND mode='FROZEN' AND writer_epoch=? AND version=?").run(nextEpoch,actorId,reasonCode,now,expectedEpoch,state.version).changes;
      if(changed!==1)throw new SafeError('OPERATIONAL_STATE_CHANGED','Operational control changed.',409);
      this.appendAudit({actorId,occurredAt:now,action:'WRITER_ACTIVATED',resourceType:'operational-control',resourceId:'global',outcome:'SUCCEEDED',details:{previousWriterEpoch:expectedEpoch,writerEpoch:nextEpoch,reasonCode,targetFingerprint:expectedTargetFingerprint}});
      return this.operationalState();
    });
  }
  appendAudit(input) {
    const previous = this.db.prepare('SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1').get();
    const previousHash = previous?.entry_hash ?? 'GENESIS';
    const event = { eventId: input.eventId ?? newId(), occurredAt: input.occurredAt ?? nowMs(), actorId: input.actorId ?? null, action: input.action, resourceType: input.resourceType, resourceId: input.resourceId, operationId: input.operationId ?? null, outcome: input.outcome, requestId: input.requestId ?? null, details: input.details ?? {} };
    const entryHash = sha256({ previousHash, ...event });
    this.db.prepare('INSERT INTO audit_events(event_id,occurred_at,actor_id,action,resource_type,resource_id,operation_id,outcome,request_id,details_json,previous_hash,entry_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(event.eventId,event.occurredAt,event.actorId,event.action,event.resourceType,event.resourceId,event.operationId,event.outcome,event.requestId,canonicalJson(event.details),previousHash,entryHash);
    return Object.freeze({ ...event, previousHash, entryHash });
  }
  verifyAudit() { let previous = 'GENESIS'; let count = 0; for (const row of this.db.prepare('SELECT * FROM audit_events ORDER BY seq').iterate()) { const expected = sha256({ previousHash: previous, eventId: row.event_id, occurredAt: row.occurred_at, actorId: row.actor_id, action: row.action, resourceType: row.resource_type, resourceId: row.resource_id, operationId: row.operation_id, outcome: row.outcome, requestId: row.request_id, details: JSON.parse(row.details_json) }); if (expected !== row.entry_hash) return Object.freeze({ valid: false, sequence: row.seq }); previous = row.entry_hash; count += 1; } return Object.freeze({ valid: true, sequence: count, hash: previous }); }
  createUser(user, mutationPolicy) {
    const time=nowMs();
    return this.transaction(() => {
      requireMutationPolicy(this, mutationPolicy);
      return insertUserRecord(this,user,time);
    });
  }
  createBootstrapUser(user, mutationPolicy) {
    const time=nowMs();
    return this.transaction(() => {
      requireMutationPolicy(this, mutationPolicy);
      const users=this.db.prepare('SELECT COUNT(*) AS count FROM users').get().count;
      if(users>=2)throw new SafeError('SETUP_COMPLETE','Bootstrap user creation is no longer available.',409);
      return insertUserRecord(this,user,time);
    });
  }
  userByUsername(username) { const r=this.db.prepare('SELECT * FROM users WHERE username=?').get(username); return r ? Object.freeze({ id:r.id, username:r.username, displayName:r.display_name,passwordRecord:parse(r,'password_record'),roles:parse(r,'roles_json'),lastTotpCounter:r.last_totp_counter,disabledAt:r.disabled_at,version:r.version }) : null; }
  userById(id) { const r=this.db.prepare('SELECT * FROM users WHERE id=?').get(id); return r ? Object.freeze({ id:r.id, username:r.username, displayName:r.display_name,passwordRecord:parse(r,'password_record'),roles:parse(r,'roles_json'),lastTotpCounter:r.last_totp_counter,disabledAt:r.disabled_at,version:r.version }) : null; }
  advanceTotp(id, counter, mutationPolicy) {
    return this.transaction(() => {
      requireMutationPolicy(this, mutationPolicy);
      return this.db.prepare('UPDATE users SET last_totp_counter=?,version=version+1,updated_at=? WHERE id=? AND last_totp_counter<? AND disabled_at IS NULL').run(counter,nowMs(),id,counter).changes === 1;
    });
  }
  insertSession(s, mutationPolicy) {
    return this.transaction(() => {
      requireMutationPolicy(this, mutationPolicy);
      this.db.prepare('INSERT INTO sessions(token_hash,user_id,csrf_hash,mfa_at,expires_at,absolute_expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?,?)').run(s.tokenHash,s.userId,s.csrfHash,s.mfaAt,s.expiresAt,s.absoluteExpiresAt,nowMs(),nowMs());
      this.appendAudit({actorId:s.userId,action:'LOGIN',resourceType:'session',resourceId:s.tokenHash,outcome:'SUCCEEDED',details:{}});
    });
  }
  session(hash, at=nowMs()) { const r=this.db.prepare('SELECT s.*,u.username,u.display_name,u.roles_json,u.disabled_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>? AND s.absolute_expires_at>?').get(hash,at,at); return r ? Object.freeze({ tokenHash:r.token_hash,userId:r.user_id,csrfHash:r.csrf_hash,mfaAt:r.mfa_at,expiresAt:r.expires_at,absoluteExpiresAt:r.absolute_expires_at,user:Object.freeze({id:r.user_id,username:r.username,displayName:r.display_name,roles:JSON.parse(r.roles_json),disabledAt:r.disabled_at}) }) : null; }
  touchSession({ tokenHash, previousExpiresAt, now, idleMs }, mutationPolicy) {
    if(typeof tokenHash!=='string'||!Number.isSafeInteger(previousExpiresAt)||!Number.isSafeInteger(now)||now<0||!Number.isSafeInteger(idleMs)||idleMs<1)throw new TypeError('Session touch input is invalid');
    const proposed=checkedDeadline(now,idleMs);
    return this.transaction(() => {
      requireMutationPolicy(this, mutationPolicy);
      const row=this.db.prepare("UPDATE sessions SET expires_at=MIN(?,absolute_expires_at),last_seen_at=? WHERE token_hash=? AND expires_at=? AND revoked_at IS NULL AND expires_at>? AND absolute_expires_at>? AND EXISTS(SELECT 1 FROM users WHERE users.id=sessions.user_id AND users.disabled_at IS NULL) RETURNING expires_at,absolute_expires_at").get(proposed,now,tokenHash,previousExpiresAt,now,now);
      return row?Object.freeze({expiresAt:row.expires_at,absoluteExpiresAt:row.absolute_expires_at}):null;
    });
  }
  recoverSession({ tokenHash, previousCsrfHash, nextCsrfHash, previousExpiresAt, now, idleMs }, mutationPolicy) {
    if(typeof tokenHash!=='string'||typeof previousCsrfHash!=='string'||typeof nextCsrfHash!=='string'||!Number.isSafeInteger(previousExpiresAt)||!Number.isSafeInteger(now)||now<0||!Number.isSafeInteger(idleMs)||idleMs<1)throw new TypeError('Session recovery input is invalid');
    const proposed=checkedDeadline(now,idleMs);
    return this.transaction(() => {
      requireMutationPolicy(this, mutationPolicy);
      const row=this.db.prepare("UPDATE sessions SET csrf_hash=?,expires_at=MIN(?,absolute_expires_at),last_seen_at=? WHERE token_hash=? AND csrf_hash=? AND expires_at=? AND revoked_at IS NULL AND expires_at>? AND absolute_expires_at>? AND EXISTS(SELECT 1 FROM users WHERE users.id=sessions.user_id AND users.disabled_at IS NULL) RETURNING expires_at,absolute_expires_at").get(nextCsrfHash,proposed,now,tokenHash,previousCsrfHash,previousExpiresAt,now,now);
      return row?Object.freeze({expiresAt:row.expires_at,absoluteExpiresAt:row.absolute_expires_at}):null;
    });
  }
  revokeSession({ tokenHash, previousCsrfHash, previousExpiresAt, now }, mutationPolicy) {
    if(typeof tokenHash!=='string'||typeof previousCsrfHash!=='string'||!Number.isSafeInteger(previousExpiresAt)||!Number.isSafeInteger(now)||now<0)throw new TypeError('Session revocation input is invalid');
    return this.transaction(() => {
      requireMutationPolicy(this, mutationPolicy);
      const row=this.db.prepare("UPDATE sessions SET revoked_at=? WHERE token_hash=? AND csrf_hash=? AND expires_at=? AND revoked_at IS NULL AND expires_at>? AND absolute_expires_at>? AND EXISTS(SELECT 1 FROM users WHERE users.id=sessions.user_id AND users.disabled_at IS NULL) RETURNING revoked_at").get(now,tokenHash,previousCsrfHash,previousExpiresAt,now,now);
      return row?Object.freeze({revokedAt:row.revoked_at}):null;
    });
  }
  insertReauthTicket(ticket) {
    this.db.prepare('INSERT INTO reauth_tickets(token_hash,session_hash,operation_id,action,plan_hash,version,expires_at,used_at) VALUES(?,?,?,?,?,?,?,NULL)').run(ticket.tokenHash,ticket.sessionHash,ticket.operationId,ticket.action,ticket.planHash,ticket.version,ticket.expiresAt);
  }
  consumeReauthTicket(ticket) {
    return this.db.prepare('UPDATE reauth_tickets SET used_at=? WHERE token_hash=? AND session_hash=? AND operation_id=? AND action=? AND plan_hash=? AND version=? AND expires_at>? AND used_at IS NULL').run(ticket.usedAt,ticket.tokenHash,ticket.sessionHash,ticket.operationId,ticket.action,ticket.planHash,ticket.version,ticket.usedAt).changes === 1;
  }
  cleanupReauthTickets({ at = nowMs(), limit = 100 } = {}) {
    if (!Number.isSafeInteger(at) || !Number.isSafeInteger(limit) || limit < 1 || limit > 1_000) {
      throw new TypeError('Reauthentication ticket cleanup bounds are invalid');
    }
    return this.db.prepare('DELETE FROM reauth_tickets WHERE token_hash IN (SELECT token_hash FROM reauth_tickets WHERE expires_at<=? OR used_at IS NOT NULL ORDER BY COALESCE(used_at,expires_at),expires_at LIMIT ?)').run(at,limit).changes;
  }

  pruneLoginLimiter(now) {
    const expired=this.db.prepare('SELECT * FROM login_limiter_reservations WHERE expires_at<=? ORDER BY expires_at,id').all(now);
    for(const reservation of expired){
      for(const [dimension,key] of [['pair',reservation.pair_key],['network',reservation.network_key],['global',reservation.global_key]]){
        const changed=this.db.prepare('UPDATE login_limiter_buckets SET in_flight=in_flight-1 WHERE dimension=? AND key_hash=? AND in_flight>0').run(dimension,key).changes;
        if(changed!==1)throw new TypeError('Limiter reservation state is inconsistent');
      }
      this.db.prepare('DELETE FROM login_limiter_reservations WHERE id=?').run(reservation.id);
    }
    this.db.prepare('DELETE FROM login_limiter_buckets WHERE in_flight=0 AND expires_at<=?').run(now);
  }

  reserveLoginAttempt({reservationId,pairKey,networkKey,globalKey,now,policy:policyValue}, mutationPolicy) {
    const policy=validateLoginLimitPolicy(policyValue);
    LOGIN_LIMIT_VALIDATION.reservationId(reservationId);
    LOGIN_LIMIT_VALIDATION.hmacKey(pairKey,'Pair key');
    LOGIN_LIMIT_VALIDATION.hmacKey(networkKey,'Network key');
    LOGIN_LIMIT_VALIDATION.hmacKey(globalKey,'Global key');
    LOGIN_LIMIT_VALIDATION.time(now);
    const dimensions=[
      {name:'pair',key:pairKey,failureLimit:policy.pairFailureLimit,inFlightLimit:policy.pairInFlightLimit,reservationColumn:'pair_key'},
      {name:'network',key:networkKey,failureLimit:policy.networkFailureLimit,inFlightLimit:policy.networkInFlightLimit,reservationColumn:'network_key'},
      {name:'global',key:globalKey,failureLimit:policy.globalFailureLimit,inFlightLimit:policy.globalInFlightLimit,reservationColumn:'global_key'},
    ];
    return this.transaction(()=>{
      requireMutationPolicy(this, mutationPolicy);
      this.pruneLoginLimiter(now);
      if(this.db.prepare('SELECT 1 FROM login_limiter_reservations WHERE id=?').get(reservationId))throw new TypeError('Limiter reservation already exists');
      let retryAfterMs=0;
      for(const dimension of dimensions){
        let bucket=this.db.prepare('SELECT * FROM login_limiter_buckets WHERE dimension=? AND key_hash=?').get(dimension.name,dimension.key);
        if(!bucket)continue;
        if(bucket.window_ends_at<=now){
          this.db.prepare('UPDATE login_limiter_buckets SET failures=0,window_ends_at=? WHERE dimension=? AND key_hash=?').run(checkedDeadline(now,policy.windowMs),dimension.name,dimension.key);
          bucket={...bucket,failures:0,window_ends_at:checkedDeadline(now,policy.windowMs)};
        }
        if(bucket.failures>=dimension.failureLimit)retryAfterMs=Math.max(retryAfterMs,bucket.window_ends_at-now);
        if(bucket.in_flight>=dimension.inFlightLimit){
          const earliest=this.db.prepare(`SELECT MIN(expires_at) AS expires_at FROM login_limiter_reservations WHERE ${dimension.reservationColumn}=?`).get(dimension.key)?.expires_at;
          retryAfterMs=Math.max(retryAfterMs,(earliest??checkedDeadline(now,policy.reservationTtlMs))-now);
        }
      }
      if(retryAfterMs>0)return Object.freeze({reservationId:null,allowed:false,retryAfterMs:boundedRetryAfter(retryAfterMs)});
      const bucketCount=this.db.prepare('SELECT COUNT(*) AS count FROM login_limiter_buckets').get().count;
      const reservationCount=this.db.prepare('SELECT COUNT(*) AS count FROM login_limiter_reservations').get().count;
      const missing=dimensions.filter((dimension)=>!this.db.prepare('SELECT 1 FROM login_limiter_buckets WHERE dimension=? AND key_hash=?').get(dimension.name,dimension.key)).length;
      if(bucketCount+missing>policy.maximumBuckets||reservationCount>=policy.maximumReservations){
        const reservationDeadline=this.db.prepare('SELECT MIN(expires_at) AS expires_at FROM login_limiter_reservations').get()?.expires_at;
        const bucketDeadline=this.db.prepare('SELECT MIN(expires_at) AS expires_at FROM login_limiter_buckets WHERE in_flight=0').get()?.expires_at;
        const deadline=Math.min(reservationDeadline??Number.MAX_SAFE_INTEGER,bucketDeadline??Number.MAX_SAFE_INTEGER,checkedDeadline(now,policy.bucketTtlMs));
        return Object.freeze({reservationId:null,allowed:false,retryAfterMs:boundedRetryAfter(deadline-now)});
      }
      const windowEndsAt=checkedDeadline(now,policy.windowMs),expiresAt=checkedDeadline(now,policy.bucketTtlMs);
      for(const dimension of dimensions){
        this.db.prepare('INSERT OR IGNORE INTO login_limiter_buckets(dimension,key_hash,failures,window_ends_at,in_flight,expires_at) VALUES(?,?,0,?,0,?)').run(dimension.name,dimension.key,windowEndsAt,expiresAt);
        this.db.prepare('UPDATE login_limiter_buckets SET in_flight=in_flight+1,expires_at=MAX(expires_at,?) WHERE dimension=? AND key_hash=?').run(expiresAt,dimension.name,dimension.key);
      }
      this.db.prepare('INSERT INTO login_limiter_reservations(id,pair_key,network_key,global_key,expires_at,created_at) VALUES(?,?,?,?,?,?)').run(reservationId,pairKey,networkKey,globalKey,checkedDeadline(now,policy.reservationTtlMs),now);
      return Object.freeze({reservationId,allowed:true,retryAfterMs:0});
    });
  }

  finishLoginAttempt({reservationId,outcome,now,policy:policyValue}, mutationPolicy) {
    const policy=validateLoginLimitPolicy(policyValue);
    LOGIN_LIMIT_VALIDATION.reservationId(reservationId);
    LOGIN_LIMIT_VALIDATION.time(now);
    if(outcome!==LOGIN_LIMIT_OUTCOME.FAILURE&&outcome!==LOGIN_LIMIT_OUTCOME.SUCCESS)throw new TypeError('Limiter outcome is invalid');
    return this.transaction(()=>{
      requireMutationPolicy(this, mutationPolicy);
      this.pruneLoginLimiter(now);
      const reservation=this.db.prepare('SELECT * FROM login_limiter_reservations WHERE id=?').get(reservationId);
      if(!reservation)return false;
      const dimensions=[['pair',reservation.pair_key],['network',reservation.network_key],['global',reservation.global_key]];
      for(const [dimension,key] of dimensions){
        const changed=this.db.prepare('UPDATE login_limiter_buckets SET in_flight=in_flight-1 WHERE dimension=? AND key_hash=? AND in_flight>0').run(dimension,key).changes;
        if(changed!==1)throw new TypeError('Limiter reservation state is inconsistent');
      }
      this.db.prepare('DELETE FROM login_limiter_reservations WHERE id=?').run(reservationId);
      const windowEndsAt=checkedDeadline(now,policy.windowMs),expiresAt=checkedDeadline(now,policy.bucketTtlMs);
      if(outcome===LOGIN_LIMIT_OUTCOME.FAILURE){
        for(const [dimension,key] of dimensions)this.db.prepare('UPDATE login_limiter_buckets SET failures=CASE WHEN window_ends_at<=? THEN 1 ELSE failures+1 END,window_ends_at=CASE WHEN window_ends_at<=? THEN ? ELSE window_ends_at END,expires_at=MAX(expires_at,?) WHERE dimension=? AND key_hash=?').run(now,now,windowEndsAt,expiresAt,dimension,key);
      }else{
        this.db.prepare("UPDATE login_limiter_buckets SET failures=0,window_ends_at=?,expires_at=MAX(expires_at,?) WHERE dimension='pair' AND key_hash=?").run(windowEndsAt,expiresAt,reservation.pair_key);
        this.db.prepare("DELETE FROM login_limiter_buckets WHERE dimension='pair' AND key_hash=? AND in_flight=0").run(reservation.pair_key);
      }
      return true;
    });
  }

  disableUser(id, mutationPolicy, at=nowMs()) {
    return this.transaction(() => {
      requireMutationPolicy(this, mutationPolicy);
      const changed = this.db.prepare('UPDATE users SET disabled_at=?,version=version+1,updated_at=? WHERE id=? AND disabled_at IS NULL').run(at,at,id).changes;
      if (changed !== 1) throw new SafeError('USER_NOT_FOUND','User is missing or already disabled.',404);
      const revoked = this.db.prepare('UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL').run(at,id).changes;
      this.appendAudit({action:'USER_DISABLED',resourceType:'user',resourceId:id,outcome:'SUCCEEDED',details:{revokedSessions:revoked}});
      return Object.freeze({revokedSessions:revoked});
    });
  }
  setUserRoles(id, roles, mutationPolicy, at=nowMs()) {
    return this.transaction(() => {
      requireMutationPolicy(this, mutationPolicy);
      const changed = this.db.prepare('UPDATE users SET roles_json=?,version=version+1,updated_at=? WHERE id=? AND disabled_at IS NULL').run(canonicalJson(roles),at,id).changes;
      if (changed !== 1) throw new SafeError('USER_NOT_FOUND','Active user was not found.',404);
      const revoked = this.db.prepare('UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL').run(at,id).changes;
      this.appendAudit({action:'USER_ROLES_UPDATED',resourceType:'user',resourceId:id,outcome:'SUCCEEDED',details:{roles,revokedSessions:revoked}});
      return Object.freeze({revokedSessions:revoked});
    });
  }
  upsertInstance(instance) { const time=nowMs(); this.db.prepare('INSERT INTO instances(id,alias,target_key,capability_hash,writes_locked_reason,last_probe_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET alias=excluded.alias,target_key=excluded.target_key,capability_hash=excluded.capability_hash,writes_locked_reason=excluded.writes_locked_reason,updated_at=excluded.updated_at').run(instance.id,instance.alias,instance.targetKey,instance.capabilityHash,instance.writesLockedReason??null,null,time,time); return this.db.prepare('SELECT * FROM instances WHERE id=?').get(instance.id); }
  listInstances() { return this.db.prepare('SELECT id,alias,target_key,capability_hash,writes_locked_reason,last_probe_at,updated_at FROM instances ORDER BY alias').all().map(r=>Object.freeze({id:r.id,alias:r.alias,targetKey:r.target_key,capabilityHash:r.capability_hash,writesLockedReason:r.writes_locked_reason,lastObservedAt:r.last_probe_at,updatedAt:r.updated_at,source:'runtime-target-registry'})); }
  poolExecutionContext(id) { const r=this.db.prepare('SELECT p.*,i.target_key,i.capability_hash,i.writes_locked_reason FROM pools p JOIN instances i ON i.id=p.instance_id WHERE p.id=?').get(id); return rowObject(r); }
  memberExecutionContext(id) { const r=this.db.prepare('SELECT m.*,p.instance_id,p.target_group,p.policy_json,p.policy_version,i.target_key,i.capability_hash,i.writes_locked_reason FROM members m JOIN pools p ON p.id=m.pool_id JOIN instances i ON i.id=p.instance_id WHERE m.id=?').get(id); return rowObject(r); }
  operationExecutionContext(id) { const r=this.db.prepare('SELECT o.*,p.id AS target_pool_id,p.instance_id,p.target_group,p.policy_json,p.version AS pool_version,p.policy_version,i.target_key,i.capability_hash AS current_capability_hash,i.writes_locked_reason,m.external_channel_id AS member_channel_id,m.deterministic_name AS member_name,m.lifecycle AS member_lifecycle,m.predecessor_id,m.provider,m.weight,m.allowed_models_json,m.desired_enabled,m.observed_enabled,m.pool_id AS member_pool_id,m.version AS member_version FROM operations o LEFT JOIN members m ON m.id=o.member_id LEFT JOIN pools p ON p.id=COALESCE(o.pool_id,m.pool_id) LEFT JOIN instances i ON i.id=p.instance_id WHERE o.id=?').get(id); return rowObject(r); }
  enqueue(intent) {
    const fenced=QUIESCENCE_JOB_KINDS.has(intent.kind);
    const writerEpoch=fenced?validateWriterEpoch(intent.writerEpoch,'job writer epoch'):null;
    if(!fenced&&intent.writerEpoch!==undefined)throw new TypeError('Unfenced jobs cannot capture a writer epoch');
    const id=newId(),time=nowMs();
    const result=this.db.prepare("INSERT OR IGNORE INTO jobs(id,kind,operation_id,member_id,instance_id,dedupe_key,state,run_at,lease_generation,attempts,max_attempts,writer_epoch,created_at,updated_at) VALUES(?,?,?,?,?,?,'READY',?,0,0,?,?,?,?)").run(id,intent.kind,intent.operationId??null,intent.memberId??null,intent.instanceId??null,intent.dedupeKey,intent.runAt,intent.maxAttempts??5,writerEpoch,time,time);
    const job=this.db.prepare('SELECT * FROM jobs WHERE dedupe_key=?').get(intent.dedupeKey);
    if(fenced&&job.writer_epoch!==writerEpoch)throw new SafeError('STALE_WRITER_EPOCH','A deduplicated fenced intent belongs to a different writer epoch.',409);
    return Object.freeze({inserted:result.changes===1,job:rowObject(job)});
  }
  recoverReconciliation(intent, now=nowMs()) {
    if(!RECONCILIATION_JOB_KINDS.has(intent.kind))throw new TypeError('Only reconciliation jobs can be recovered across writer epochs');
    const writerEpoch=validateWriterEpoch(intent.writerEpoch,'reconciliation writer epoch');
    if(!Number.isSafeInteger(now)||now<0)throw new TypeError('Reconciliation recovery time is invalid');
    const id=newId();
    const inserted=this.db.prepare("INSERT OR IGNORE INTO jobs(id,kind,operation_id,member_id,instance_id,dedupe_key,state,run_at,lease_generation,attempts,max_attempts,writer_epoch,created_at,updated_at) VALUES(?,?,?,?,?,?,'READY',?,0,0,?,?,?,?)").run(id,intent.kind,intent.operationId??null,intent.memberId??null,intent.instanceId??null,intent.dedupeKey,intent.runAt,intent.maxAttempts??1,writerEpoch,now,now).changes===1;
    let job=this.db.prepare('SELECT * FROM jobs WHERE dedupe_key=?').get(intent.dedupeKey);
    if(!job||job.kind!==intent.kind||job.operation_id!==(intent.operationId??null)||job.member_id!==(intent.memberId??null)||job.instance_id!==(intent.instanceId??null))throw new SafeError('OPERATION_CONFLICT','The reconciliation intent conflicts with existing durable work.',409);
    let normalized=false;
    if(job.writer_epoch!==writerEpoch){
      normalized=this.db.prepare("UPDATE jobs SET state='READY',run_at=?,lease_owner=NULL,lease_generation=lease_generation+CASE WHEN state='LEASED' THEN 1 ELSE 0 END,leased_until=NULL,attempts=0,max_attempts=?,last_error_class=NULL,writer_epoch=?,updated_at=? WHERE id=? AND (writer_epoch IS NULL OR writer_epoch<>?)").run(intent.runAt,intent.maxAttempts??1,writerEpoch,now,job.id,writerEpoch).changes===1;
      job=this.db.prepare('SELECT * FROM jobs WHERE id=?').get(job.id);
    }
    return Object.freeze({inserted,normalized,job:rowObject(job)});
  }
  leaseNextJob({workerId,writerEpoch,now=nowMs(),leaseMs=30_000}) {
    if(typeof workerId!=='string'||workerId.length<1||workerId.length>256||!Number.isSafeInteger(now)||now<0||!Number.isSafeInteger(leaseMs)||leaseMs<1)throw new TypeError('Job lease input is invalid');
    const currentWriterEpoch=validateWriterEpoch(writerEpoch,'lease writer epoch'),leasedUntil=checkedDeadline(now,leaseMs);
    return this.transaction(()=>{
      const candidate=this.db.prepare(`SELECT * FROM jobs WHERE state IN ('READY','RETRY_WAIT') AND attempts<max_attempts AND run_at<=? AND (kind NOT IN (${QUIESCENCE_JOB_PLACEHOLDERS}) OR (writer_epoch=? AND EXISTS(SELECT 1 FROM operational_control WHERE singleton=1 AND mode='ACTIVE' AND writer_epoch=?))) ORDER BY run_at,created_at LIMIT 1`).get(now,...QUIESCENCE_JOB_KIND_VALUES,currentWriterEpoch,currentWriterEpoch);
      if(!candidate)return null;
      const changed=this.db.prepare(`UPDATE jobs SET state='LEASED',lease_owner=?,lease_generation=lease_generation+1,leased_until=?,attempts=attempts+1,updated_at=? WHERE id=? AND state=? AND lease_generation=? AND (kind NOT IN (${QUIESCENCE_JOB_PLACEHOLDERS}) OR (writer_epoch=? AND EXISTS(SELECT 1 FROM operational_control WHERE singleton=1 AND mode='ACTIVE' AND writer_epoch=?)))`).run(workerId,leasedUntil,now,candidate.id,candidate.state,candidate.lease_generation,...QUIESCENCE_JOB_KIND_VALUES,currentWriterEpoch,currentWriterEpoch).changes;
      if(changed!==1)return null;
      return rowObject(this.db.prepare('SELECT * FROM jobs WHERE id=?').get(candidate.id));
    });
  }
  completeJob({id,workerId,generation,state,errorClass=null,runAt=null,now=nowMs()}) { const changed=this.db.prepare('UPDATE jobs SET state=?,run_at=COALESCE(?,run_at),lease_owner=NULL,leased_until=NULL,last_error_class=?,updated_at=? WHERE id=? AND state=\'LEASED\' AND lease_owner=? AND lease_generation=?').run(state,runAt,errorClass,now,id,workerId,generation).changes; return changed===1; }
  expiredJobs(at=nowMs()) { return this.db.prepare("SELECT * FROM jobs WHERE state='LEASED' AND leased_until<=? ORDER BY leased_until").all(at).map(rowObject); }
  listJobs() { return this.db.prepare('SELECT * FROM jobs ORDER BY created_at DESC').all().map(r=>Object.freeze({id:r.id,kind:r.kind,operationId:r.operation_id,memberId:r.member_id,instanceId:r.instance_id,state:r.state,runAt:r.run_at,attempts:r.attempts,maxAttempts:r.max_attempts,lastErrorClass:r.last_error_class,leaseGeneration:r.lease_generation,writerEpoch:r.writer_epoch,updatedAt:r.updated_at,source:'sqlite-job-store'})); }
  recordObservation(input) { const id=input.id??newId(); this.db.prepare('INSERT INTO operation_observations(id,operation_id,member_id,instance_id,channel_id,source,safe_projection_json,capability_hash,observed_at) VALUES(?,?,?,?,?,?,?,?,?)').run(id,input.operationId,input.memberId??null,input.instanceId,input.channelId??null,input.source,canonicalJson(input.safeProjection),input.capabilityHash??null,input.observedAt??nowMs()); return id; }
  listObservations(operationId) { return this.db.prepare('SELECT * FROM operation_observations WHERE operation_id=? ORDER BY observed_at').all(operationId).map(r=>Object.freeze({id:r.id,operationId:r.operation_id,memberId:r.member_id,instanceId:r.instance_id,channelId:r.channel_id,source:r.source,safeProjection:JSON.parse(r.safe_projection_json),capabilityHash:r.capability_hash,observedAt:r.observed_at})); }
  listPools() { return this.db.prepare('SELECT p.*,i.alias AS instance_alias FROM pools p JOIN instances i ON i.id=p.instance_id ORDER BY p.name').all().map(r=>Object.freeze({id:r.id,name:r.name,ownerId:r.owner_id,targetGroup:r.target_group,status:r.status,policyVersion:r.policy_version,version:r.version,instanceAlias:r.instance_alias})); }
  listMembers() { return this.db.prepare('SELECT m.*,p.name AS pool_name,i.alias AS instance_alias FROM members m JOIN pools p ON p.id=m.pool_id JOIN instances i ON i.id=p.instance_id ORDER BY m.created_at DESC').all().map(r=>Object.freeze({id:r.id,poolId:r.pool_id,poolName:r.pool_name,instanceAlias:r.instance_alias,channelId:r.external_channel_id,provider:r.provider,weight:r.weight,allowedModels:JSON.parse(r.allowed_models_json),lifecycle:r.lifecycle,desiredEnabled:Boolean(r.desired_enabled),observedEnabled:r.observed_enabled===null?null:Boolean(r.observed_enabled),version:r.version,updatedAt:r.updated_at})); }
  listOperations() { return this.db.prepare('SELECT o.*,u.username FROM operations o JOIN users u ON u.id=o.requester_id ORDER BY o.created_at DESC').all().map(r=>Object.freeze({id:r.id,type:r.type,state:r.state,stage:r.stage,planHash:r.plan_hash,requester:r.username,expiresAt:r.expires_at,version:r.version,createdAt:r.created_at,updatedAt:r.updated_at,credentialRequired:JSON.parse(r.plan_json).credentialRequired===true})); }
  listAlerts() { return this.db.prepare("SELECT * FROM alerts ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'WARNING' THEN 1 ELSE 2 END,last_seen_at DESC").all().map(r=>Object.freeze({id:r.id,severity:r.severity,status:r.status,summaryCode:r.summary_code,memberId:r.member_id,instanceId:r.instance_id,firstSeenAt:r.first_seen_at,lastSeenAt:r.last_seen_at,acknowledgedAt:r.acknowledged_at})); }
  listAudit(limit=100) { return this.db.prepare('SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?').all(limit).map(r=>Object.freeze({seq:r.seq,eventId:r.event_id,occurredAt:r.occurred_at,actorId:r.actor_id,action:r.action,resourceType:r.resource_type,resourceId:r.resource_id,operationId:r.operation_id,outcome:r.outcome,details:JSON.parse(r.details_json),entryHash:r.entry_hash})); }
}

export async function createBackup(source, destination) {
  let sourceInfo;
  try { sourceInfo=await lstat(source); }
  catch (cause) { const error=new SafeError('BACKUP_SOURCE_INVALID','Backup source is invalid.',422);error.cause=cause;throw error; }
  if (!sourceInfo.isFile() || sourceInfo.isSymbolicLink()) throw new SafeError('BACKUP_SOURCE_INVALID','Backup source is invalid.',422);
  await mkdir(dirname(destination), {recursive:true});
  const pending = join(await mkdtemp(join(tmpdir(),'system-plus-backup-create-')),'backup.sqlite');
  const sourceDb = new DatabaseSync(resolve(source), {readOnly:true});
  let publication;
  try {
    await backupDatabase(sourceDb, pending);
    await chmod(pending, 0o600);
    const pendingInfo=await lstat(pending);
    const sha256Value=await fileSha256(pending);
    publication=await publishVerifiedSqliteCopy({source:pending,destination,verify:async(path)=>(await verifyBackup(path)).valid===true});
    const publishedInfo=await lstat(destination);
    const publishedHash=await fileSha256(destination);
    if(publishedInfo.size!==pendingInfo.size||publishedHash!==sha256Value)throw new SafeError('BACKUP_INVALID','Published backup verification failed.',422);
    return Object.freeze({path:resolve(destination),sha256:sha256Value,bytes:pendingInfo.size,publication});
  } catch(error) {
    if(publication){try{await removePublishedSqliteCopy(publication);}catch(cleanupCause){const cleanup=new SafeError('BACKUP_CLEANUP_UNCONFIRMED','Backup cleanup could not be confirmed.',500);cleanup.cause=new AggregateError([error,cleanupCause]);throw cleanup;}}
    throw error;
  } finally {
    sourceDb.close();
    await rm(dirname(pending), {recursive:true,force:true}).catch(() => {});
  }
}
export async function verifyBackup(path) {
  let info;
  try { info=await lstat(path); }
  catch(cause){const error=new SafeError('BACKUP_INVALID','Backup is invalid.',422);error.cause=cause;throw error;}
  if (!info.isFile() || info.isSymbolicLink() || info.size===0) throw new SafeError('BACKUP_INVALID','Backup is invalid.',422);
  const root=await mkdtemp(join(tmpdir(),'system-plus-backup-verify-'));
  const copy=join(root,'backup.sqlite');
  let store;
  try {
    await copyFile(path,copy,fsConstants.COPYFILE_EXCL);
    store=Store.openForInspection(copy);
    const integrity=store.db.prepare('PRAGMA integrity_check').get();
    if (Object.values(integrity)[0] !== 'ok') throw new SafeError('BACKUP_INVALID','Backup database integrity check failed.',422);
    const migrations=store.verifyMigrationChecksums();
    if(migrations.version!==SUPPORTED_SCHEMA_RANGE.maximum)throw new SafeError('MIGRATION_VERSION_UNSUPPORTED','Backup schema version is unsupported.',422);
    const audit=store.verifyAudit();
    if (!audit.valid) throw new SafeError('AUDIT_INVALID','Backup audit chain is invalid.',422);
    return Object.freeze({valid:true,audit,migrations,operational:store.operationalState()});
  } finally {
    store?.close();
    await rm(root,{recursive:true,force:true});
  }
}
