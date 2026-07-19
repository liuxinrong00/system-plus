import { DatabaseSync } from 'node:sqlite';
import { copyFile, mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { createHash } from 'node:crypto';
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

function rowObject(row) { return row === undefined ? null : Object.freeze({ ...row }); }
function parse(row, field) { return row[field] === null ? null : JSON.parse(row[field]); }

export class Store {
  constructor(path) {
    this.path = path === ':memory:' ? path : resolve(path);
    this.db = new DatabaseSync(this.path);
    this.db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;');
    this.migrate();
  }
  migrate() {
    this.db.exec('CREATE TABLE IF NOT EXISTS migrations(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL, checksum TEXT NOT NULL);');
    const existing = this.db.prepare('SELECT checksum FROM migrations WHERE version=1').get();
    if (existing && existing.checksum !== SCHEMA_HASH) throw new SafeError('MIGRATION_CHECKSUM_MISMATCH', 'Schema migration checksum mismatch', 503);
    this.db.exec(SCHEMA);
    if (!existing) this.db.prepare('INSERT INTO migrations(version,applied_at,checksum) VALUES(1,?,?)').run(nowMs(), SCHEMA_HASH);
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
  createUser(user) { const time=nowMs(); this.db.prepare('INSERT INTO users(id,username,display_name,password_record,roles_json,last_totp_counter,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)').run(user.id,user.username,user.displayName,canonicalJson(user.passwordRecord),canonicalJson(user.roles),-1,time,time); return this.userById(user.id); }
  userByUsername(username) { const r=this.db.prepare('SELECT * FROM users WHERE username=?').get(username); return r ? Object.freeze({ id:r.id, username:r.username, displayName:r.display_name,passwordRecord:parse(r,'password_record'),roles:parse(r,'roles_json'),lastTotpCounter:r.last_totp_counter,disabledAt:r.disabled_at,version:r.version }) : null; }
  userById(id) { const r=this.db.prepare('SELECT * FROM users WHERE id=?').get(id); return r ? Object.freeze({ id:r.id, username:r.username, displayName:r.display_name,passwordRecord:parse(r,'password_record'),roles:parse(r,'roles_json'),lastTotpCounter:r.last_totp_counter,disabledAt:r.disabled_at,version:r.version }) : null; }
  advanceTotp(id, counter) { return this.db.prepare('UPDATE users SET last_totp_counter=?,version=version+1,updated_at=? WHERE id=? AND last_totp_counter<? AND disabled_at IS NULL').run(counter,nowMs(),id,counter).changes === 1; }
  insertSession(s) { this.db.prepare('INSERT INTO sessions(token_hash,user_id,csrf_hash,mfa_at,expires_at,absolute_expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?,?)').run(s.tokenHash,s.userId,s.csrfHash,s.mfaAt,s.expiresAt,s.absoluteExpiresAt,nowMs(),nowMs()); }
  session(hash, at=nowMs()) { const r=this.db.prepare('SELECT s.*,u.username,u.display_name,u.roles_json,u.disabled_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>? AND s.absolute_expires_at>?').get(hash,at,at); return r ? Object.freeze({ tokenHash:r.token_hash,userId:r.user_id,csrfHash:r.csrf_hash,mfaAt:r.mfa_at,expiresAt:r.expires_at,absoluteExpiresAt:r.absolute_expires_at,user:Object.freeze({id:r.user_id,username:r.username,displayName:r.display_name,roles:JSON.parse(r.roles_json),disabledAt:r.disabled_at}) }) : null; }
  rotateSessionCsrf(tokenHash, previousHash, nextHash, at=nowMs()) { return this.db.prepare('UPDATE sessions SET csrf_hash=?,last_seen_at=? WHERE token_hash=? AND csrf_hash=? AND revoked_at IS NULL AND expires_at>? AND absolute_expires_at>?').run(nextHash,at,tokenHash,previousHash,at,at).changes === 1; }
  revokeSession(hash) { this.db.prepare('UPDATE sessions SET revoked_at=? WHERE token_hash=?').run(nowMs(),hash); }
  listPools() { return this.db.prepare('SELECT p.*,i.alias AS instance_alias FROM pools p JOIN instances i ON i.id=p.instance_id ORDER BY p.name').all().map(r=>Object.freeze({id:r.id,name:r.name,ownerId:r.owner_id,targetGroup:r.target_group,status:r.status,policyVersion:r.policy_version,version:r.version,instanceAlias:r.instance_alias})); }
  listMembers() { return this.db.prepare('SELECT m.*,p.name AS pool_name,i.alias AS instance_alias FROM members m JOIN pools p ON p.id=m.pool_id JOIN instances i ON i.id=p.instance_id ORDER BY m.created_at DESC').all().map(r=>Object.freeze({id:r.id,poolId:r.pool_id,poolName:r.pool_name,instanceAlias:r.instance_alias,channelId:r.external_channel_id,provider:r.provider,weight:r.weight,allowedModels:JSON.parse(r.allowed_models_json),lifecycle:r.lifecycle,desiredEnabled:Boolean(r.desired_enabled),observedEnabled:r.observed_enabled===null?null:Boolean(r.observed_enabled),version:r.version,updatedAt:r.updated_at})); }
  listOperations() { return this.db.prepare('SELECT o.*,u.username FROM operations o JOIN users u ON u.id=o.requester_id ORDER BY o.created_at DESC').all().map(r=>Object.freeze({id:r.id,type:r.type,state:r.state,stage:r.stage,planHash:r.plan_hash,requester:r.username,expiresAt:r.expires_at,version:r.version,createdAt:r.created_at,updatedAt:r.updated_at,credentialRequired:JSON.parse(r.plan_json).credentialRequired===true})); }
  listAlerts() { return this.db.prepare("SELECT * FROM alerts ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'WARNING' THEN 1 ELSE 2 END,last_seen_at DESC").all().map(r=>Object.freeze({id:r.id,severity:r.severity,status:r.status,summaryCode:r.summary_code,memberId:r.member_id,instanceId:r.instance_id,firstSeenAt:r.first_seen_at,lastSeenAt:r.last_seen_at,acknowledgedAt:r.acknowledged_at})); }
  listAudit(limit=100) { return this.db.prepare('SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?').all(limit).map(r=>Object.freeze({seq:r.seq,eventId:r.event_id,occurredAt:r.occurred_at,actorId:r.actor_id,action:r.action,resourceType:r.resource_type,resourceId:r.resource_id,operationId:r.operation_id,outcome:r.outcome,details:JSON.parse(r.details_json),entryHash:r.entry_hash})); }
}

export async function createBackup(source, destination) { await mkdir(dirname(destination), {recursive:true}); await copyFile(source,destination); const bytes=await readFile(destination); return Object.freeze({path:destination,sha256:createHash('sha256').update(bytes).digest('hex'),bytes:bytes.length}); }
export async function verifyBackup(path) { const info=await stat(path); if (!info.isFile() || info.size===0) throw new SafeError('BACKUP_INVALID','Backup is invalid',422); const copy=`${path}.verify-${Date.now()}`; await copyFile(path,copy); try { const store=new Store(copy); const audit=store.verifyAudit(); store.close(); if (!audit.valid) throw new SafeError('AUDIT_INVALID','Backup audit chain is invalid',422); return Object.freeze({valid:true,audit}); } finally { await writeFile(`${copy}.checked`,'verified\n').catch(()=>{}); } }
