import { backup as backupDatabase, DatabaseSync } from 'node:sqlite';
import { chmod, copyFile, lstat, mkdir, mkdtemp, rm } from 'node:fs/promises';
import { constants as fsConstants, createReadStream } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash, randomUUID } from 'node:crypto';
import { canonicalJson, newId, nowMs, SafeError, sha256 } from '../shared/core.mjs';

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
const SCHEMA_HASH = sha256(SCHEMA);
const MIGRATION_2 = `
CREATE TABLE IF NOT EXISTS operation_observations(id TEXT PRIMARY KEY, operation_id TEXT NOT NULL REFERENCES operations(id), member_id TEXT REFERENCES members(id), instance_id TEXT NOT NULL REFERENCES instances(id), channel_id TEXT, source TEXT NOT NULL, safe_projection_json TEXT NOT NULL, capability_hash TEXT, observed_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS operation_observations_operation_time ON operation_observations(operation_id,observed_at DESC);
CREATE INDEX IF NOT EXISTS jobs_due ON jobs(state,run_at);
`;
const MIGRATION_2_HASH = sha256(MIGRATION_2);

function rowObject(row) { return row === undefined ? null : Object.freeze({ ...row }); }
function parse(row, field) { return row[field] === null ? null : JSON.parse(row[field]); }
async function fileSha256(path) { const hash=createHash('sha256'); for await (const chunk of createReadStream(path)) hash.update(chunk); return hash.digest('hex'); }

export class Store {
  constructor(path) {
    this.path = path === ':memory:' ? path : resolve(path);
    this.db = new DatabaseSync(this.path);
    this.db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;');
    this.migrate();
  }
  migrate() {
    this.db.exec('CREATE TABLE IF NOT EXISTS migrations(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL, checksum TEXT NOT NULL);');
    const first = this.db.prepare('SELECT checksum FROM migrations WHERE version=1').get();
    if (first && first.checksum !== SCHEMA_HASH) throw new SafeError('MIGRATION_CHECKSUM_MISMATCH', 'Schema migration checksum mismatch', 503);
    this.db.exec(SCHEMA);
    if (!first) this.db.prepare('INSERT INTO migrations(version,applied_at,checksum) VALUES(1,?,?)').run(nowMs(), SCHEMA_HASH);
    const second = this.db.prepare('SELECT checksum FROM migrations WHERE version=2').get();
    if (second && second.checksum !== MIGRATION_2_HASH) throw new SafeError('MIGRATION_CHECKSUM_MISMATCH', 'Schema migration checksum mismatch', 503);
    this.db.exec(MIGRATION_2);
    if (!second) this.db.prepare('INSERT INTO migrations(version,applied_at,checksum) VALUES(2,?,?)').run(nowMs(), MIGRATION_2_HASH);
  }
  transaction(fn) { this.db.exec('BEGIN IMMEDIATE'); try { const value = fn(); this.db.exec('COMMIT'); return value; } catch (error) { this.db.exec('ROLLBACK'); throw error; } }
  close() { this.db.close(); }
  ready() { return this.db.prepare('SELECT 1 AS ok').get().ok === 1; }
  appendAudit(input) {
    const previous = this.db.prepare('SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1').get();
    const previousHash = previous?.entry_hash ?? 'GENESIS';
    const event = { eventId: input.eventId ?? newId(), occurredAt: input.occurredAt ?? nowMs(), actorId: input.actorId ?? null, action: input.action, resourceType: input.resourceType, resourceId: input.resourceId, operationId: input.operationId ?? null, outcome: input.outcome, requestId: input.requestId ?? null, details: input.details ?? {} };
    const entryHash = sha256({ previousHash, ...event });
    this.db.prepare('INSERT INTO audit_events(event_id,occurred_at,actor_id,action,resource_type,resource_id,operation_id,outcome,request_id,details_json,previous_hash,entry_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(event.eventId,event.occurredAt,event.actorId,event.action,event.resourceType,event.resourceId,event.operationId,event.outcome,event.requestId,canonicalJson(event.details),previousHash,entryHash);
    return Object.freeze({ ...event, previousHash, entryHash });
  }
  verifyAudit() { let previous = 'GENESIS'; let count = 0; for (const row of this.db.prepare('SELECT * FROM audit_events ORDER BY seq').iterate()) { const expected = sha256({ previousHash: previous, eventId: row.event_id, occurredAt: row.occurred_at, actorId: row.actor_id, action: row.action, resourceType: row.resource_type, resourceId: row.resource_id, operationId: row.operation_id, outcome: row.outcome, requestId: row.request_id, details: JSON.parse(row.details_json) }); if (expected !== row.entry_hash) return Object.freeze({ valid: false, sequence: row.seq }); previous = row.entry_hash; count += 1; } return Object.freeze({ valid: true, sequence: count, hash: previous }); }
  createUser(user) {
    const time=nowMs();
    return this.transaction(() => {
      this.db.prepare('INSERT INTO users(id,username,display_name,password_record,roles_json,last_totp_counter,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)').run(user.id,user.username,user.displayName,canonicalJson(user.passwordRecord),canonicalJson(user.roles),-1,time,time);
      const created = this.userById(user.id);
      this.appendAudit({action:'USER_CREATED',resourceType:'user',resourceId:user.id,outcome:'SUCCEEDED',details:{roles:created.roles}});
      return created;
    });
  }
  userByUsername(username) { const r=this.db.prepare('SELECT * FROM users WHERE username=?').get(username); return r ? Object.freeze({ id:r.id, username:r.username, displayName:r.display_name,passwordRecord:parse(r,'password_record'),roles:parse(r,'roles_json'),lastTotpCounter:r.last_totp_counter,disabledAt:r.disabled_at,version:r.version }) : null; }
  userById(id) { const r=this.db.prepare('SELECT * FROM users WHERE id=?').get(id); return r ? Object.freeze({ id:r.id, username:r.username, displayName:r.display_name,passwordRecord:parse(r,'password_record'),roles:parse(r,'roles_json'),lastTotpCounter:r.last_totp_counter,disabledAt:r.disabled_at,version:r.version }) : null; }
  advanceTotp(id, counter) { return this.db.prepare('UPDATE users SET last_totp_counter=?,version=version+1,updated_at=? WHERE id=? AND last_totp_counter<? AND disabled_at IS NULL').run(counter,nowMs(),id,counter).changes === 1; }
  insertSession(s) { this.db.prepare('INSERT INTO sessions(token_hash,user_id,csrf_hash,mfa_at,expires_at,absolute_expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?,?)').run(s.tokenHash,s.userId,s.csrfHash,s.mfaAt,s.expiresAt,s.absoluteExpiresAt,nowMs(),nowMs()); }
  session(hash, at=nowMs()) { const r=this.db.prepare('SELECT s.*,u.username,u.display_name,u.roles_json,u.disabled_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>? AND s.absolute_expires_at>?').get(hash,at,at); return r ? Object.freeze({ tokenHash:r.token_hash,userId:r.user_id,csrfHash:r.csrf_hash,mfaAt:r.mfa_at,expiresAt:r.expires_at,absoluteExpiresAt:r.absolute_expires_at,user:Object.freeze({id:r.user_id,username:r.username,displayName:r.display_name,roles:JSON.parse(r.roles_json),disabledAt:r.disabled_at}) }) : null; }
  rotateSessionCsrf(tokenHash, previousHash, nextHash, at=nowMs()) { return this.db.prepare('UPDATE sessions SET csrf_hash=?,last_seen_at=? WHERE token_hash=? AND csrf_hash=? AND revoked_at IS NULL AND expires_at>? AND absolute_expires_at>?').run(nextHash,at,tokenHash,previousHash,at,at).changes === 1; }
  revokeSession(hash) { this.db.prepare('UPDATE sessions SET revoked_at=? WHERE token_hash=?').run(nowMs(),hash); }

  disableUser(id, at=nowMs()) {
    return this.transaction(() => {
      const changed = this.db.prepare('UPDATE users SET disabled_at=?,version=version+1,updated_at=? WHERE id=? AND disabled_at IS NULL').run(at,at,id).changes;
      if (changed !== 1) throw new SafeError('USER_NOT_FOUND','User is missing or already disabled.',404);
      const revoked = this.db.prepare('UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL').run(at,id).changes;
      this.appendAudit({action:'USER_DISABLED',resourceType:'user',resourceId:id,outcome:'SUCCEEDED',details:{revokedSessions:revoked}});
      return Object.freeze({revokedSessions:revoked});
    });
  }
  setUserRoles(id, roles, at=nowMs()) {
    return this.transaction(() => {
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
  enqueue(intent) { const id=newId(),time=nowMs(); const result=this.db.prepare('INSERT OR IGNORE INTO jobs(id,kind,operation_id,member_id,instance_id,dedupe_key,state,run_at,lease_generation,attempts,max_attempts,created_at,updated_at) VALUES(?,?,?,?,?,?,\'READY\',?,0,0,?,?,?)').run(id,intent.kind,intent.operationId??null,intent.memberId??null,intent.instanceId??null,intent.dedupeKey,intent.runAt,intent.maxAttempts??5,time,time); const job=this.db.prepare('SELECT * FROM jobs WHERE dedupe_key=?').get(intent.dedupeKey); return Object.freeze({inserted:result.changes===1,job:rowObject(job)}); }
  leaseNextJob({workerId,now=nowMs(),leaseMs=30_000}) { return this.transaction(()=>{ const candidate=this.db.prepare("SELECT * FROM jobs WHERE state IN ('READY','RETRY_WAIT') AND attempts<max_attempts AND run_at<=? ORDER BY run_at,created_at LIMIT 1").get(now); if(!candidate)return null; const changed=this.db.prepare("UPDATE jobs SET state='LEASED',lease_owner=?,lease_generation=lease_generation+1,leased_until=?,attempts=attempts+1,updated_at=? WHERE id=? AND state=? AND lease_generation=?").run(workerId,now+leaseMs,now,candidate.id,candidate.state,candidate.lease_generation).changes; if(changed!==1)return null; return rowObject(this.db.prepare('SELECT * FROM jobs WHERE id=?').get(candidate.id)); }); }
  completeJob({id,workerId,generation,state,errorClass=null,runAt=null,now=nowMs()}) { const changed=this.db.prepare('UPDATE jobs SET state=?,run_at=COALESCE(?,run_at),lease_owner=NULL,leased_until=NULL,last_error_class=?,updated_at=? WHERE id=? AND state=\'LEASED\' AND lease_owner=? AND lease_generation=?').run(state,runAt,errorClass,now,id,workerId,generation).changes; return changed===1; }
  expiredJobs(at=nowMs()) { return this.db.prepare("SELECT * FROM jobs WHERE state='LEASED' AND leased_until<=? ORDER BY leased_until").all(at).map(rowObject); }
  listJobs() { return this.db.prepare('SELECT * FROM jobs ORDER BY created_at DESC').all().map(r=>Object.freeze({id:r.id,kind:r.kind,operationId:r.operation_id,memberId:r.member_id,instanceId:r.instance_id,state:r.state,runAt:r.run_at,attempts:r.attempts,maxAttempts:r.max_attempts,lastErrorClass:r.last_error_class,leaseGeneration:r.lease_generation,updatedAt:r.updated_at,source:'sqlite-job-store'})); }
  recordObservation(input) { const id=input.id??newId(); this.db.prepare('INSERT INTO operation_observations(id,operation_id,member_id,instance_id,channel_id,source,safe_projection_json,capability_hash,observed_at) VALUES(?,?,?,?,?,?,?,?,?)').run(id,input.operationId,input.memberId??null,input.instanceId,input.channelId??null,input.source,canonicalJson(input.safeProjection),input.capabilityHash??null,input.observedAt??nowMs()); return id; }
  listObservations(operationId) { return this.db.prepare('SELECT * FROM operation_observations WHERE operation_id=? ORDER BY observed_at').all(operationId).map(r=>Object.freeze({id:r.id,operationId:r.operation_id,memberId:r.member_id,instanceId:r.instance_id,channelId:r.channel_id,source:r.source,safeProjection:JSON.parse(r.safe_projection_json),capabilityHash:r.capability_hash,observedAt:r.observed_at})); }
  listPools() { return this.db.prepare('SELECT p.*,i.alias AS instance_alias FROM pools p JOIN instances i ON i.id=p.instance_id ORDER BY p.name').all().map(r=>Object.freeze({id:r.id,name:r.name,ownerId:r.owner_id,targetGroup:r.target_group,status:r.status,policyVersion:r.policy_version,version:r.version,instanceAlias:r.instance_alias})); }
  listMembers() { return this.db.prepare('SELECT m.*,p.name AS pool_name,i.alias AS instance_alias FROM members m JOIN pools p ON p.id=m.pool_id JOIN instances i ON i.id=p.instance_id ORDER BY m.created_at DESC').all().map(r=>Object.freeze({id:r.id,poolId:r.pool_id,poolName:r.pool_name,instanceAlias:r.instance_alias,channelId:r.external_channel_id,provider:r.provider,weight:r.weight,allowedModels:JSON.parse(r.allowed_models_json),lifecycle:r.lifecycle,desiredEnabled:Boolean(r.desired_enabled),observedEnabled:r.observed_enabled===null?null:Boolean(r.observed_enabled),version:r.version,updatedAt:r.updated_at})); }
  listOperations() { return this.db.prepare('SELECT o.*,u.username FROM operations o JOIN users u ON u.id=o.requester_id ORDER BY o.created_at DESC').all().map(r=>Object.freeze({id:r.id,type:r.type,state:r.state,stage:r.stage,planHash:r.plan_hash,requester:r.username,expiresAt:r.expires_at,version:r.version,createdAt:r.created_at,updatedAt:r.updated_at,credentialRequired:JSON.parse(r.plan_json).credentialRequired===true})); }
  listAlerts() { return this.db.prepare("SELECT * FROM alerts ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'WARNING' THEN 1 ELSE 2 END,last_seen_at DESC").all().map(r=>Object.freeze({id:r.id,severity:r.severity,status:r.status,summaryCode:r.summary_code,memberId:r.member_id,instanceId:r.instance_id,firstSeenAt:r.first_seen_at,lastSeenAt:r.last_seen_at,acknowledgedAt:r.acknowledged_at})); }
  listAudit(limit=100) { return this.db.prepare('SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?').all(limit).map(r=>Object.freeze({seq:r.seq,eventId:r.event_id,occurredAt:r.occurred_at,actorId:r.actor_id,action:r.action,resourceType:r.resource_type,resourceId:r.resource_id,operationId:r.operation_id,outcome:r.outcome,details:JSON.parse(r.details_json),entryHash:r.entry_hash})); }
}

export async function createBackup(source, destination) {
  const sourceInfo = await lstat(source);
  if (!sourceInfo.isFile() || sourceInfo.isSymbolicLink()) throw new SafeError('BACKUP_SOURCE_INVALID','Backup source is invalid',422);
  await mkdir(dirname(destination), {recursive:true});
  const pending = `${destination}.pending-${randomUUID()}`;
  const sourceDb = new DatabaseSync(resolve(source), {readOnly:true});
  try {
    await backupDatabase(sourceDb, pending);
    await chmod(pending, 0o600);
    await copyFile(pending, destination, fsConstants.COPYFILE_EXCL);
    await chmod(destination, 0o600);
  } finally {
    sourceDb.close();
    await rm(pending, {force:true}).catch(() => {});
  }
  const info=await lstat(destination);
  return Object.freeze({path:destination,sha256:await fileSha256(destination),bytes:info.size});
}
export async function verifyBackup(path) {
  const info=await lstat(path);
  if (!info.isFile() || info.isSymbolicLink() || info.size===0) throw new SafeError('BACKUP_INVALID','Backup is invalid',422);
  const root=await mkdtemp(join(tmpdir(),'system-plus-backup-verify-'));
  const copy=join(root,'backup.sqlite');
  let store;
  try {
    await copyFile(path,copy,fsConstants.COPYFILE_EXCL);
    store=new Store(copy);
    const integrity=store.db.prepare('PRAGMA integrity_check').get();
    if (Object.values(integrity)[0] !== 'ok') throw new SafeError('BACKUP_INVALID','Backup database integrity check failed',422);
    const audit=store.verifyAudit();
    if (!audit.valid) throw new SafeError('AUDIT_INVALID','Backup audit chain is invalid',422);
    return Object.freeze({valid:true,audit});
  } finally {
    store?.close();
    await rm(root,{recursive:true,force:true});
  }
}
