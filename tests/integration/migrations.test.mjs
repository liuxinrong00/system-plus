import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { constants as sqliteConstants, DatabaseSync } from 'node:sqlite';
import {
  MIGRATION_REGISTRY,
  SUPPORTED_SCHEMA_RANGE,
  Store,
} from '../../src/db/store.mjs';
import { SystemService } from '../../src/services/system.mjs';
import { deriveLoginLimitKeys, LOGIN_LIMIT_OUTCOME, SqliteLoginAttemptLimiter } from '../../src/security/login-limiter.mjs';

const IMMUTABLE_CHECKSUMS = Object.freeze({
  1: 'a907e4df33b7355edb5c5e63ed598b6e761dc7cae8fe21cda3996ab879e398e3',
  2: 'c1d9313e1113c55131bdc5edd2b907ae7bfea8e296975588a7f3ac26dc91a4cd',
  3: '3507ac8d4626b29052fc14f5e4703b1bdc29af94addf257ad686c05d8c1f4959',
  4: '41865124797ef17a41587aad6862afa2f1580e6757c3a97ef113e03f0464ffaf',
});
const LEGACY_REAUTH_SQL = 'CREATE TABLE reauth_tickets(token_hash TEXT PRIMARY KEY,session_hash TEXT NOT NULL,operation_id TEXT NOT NULL,action TEXT NOT NULL,plan_hash TEXT NOT NULL,version INTEGER NOT NULL,expires_at INTEGER NOT NULL,used_at INTEGER)';
const ACTIVE_MUTATION_POLICY = Object.freeze({executionMode:'active',writerEpoch:1});

function createV2(path) {
  const database = new DatabaseSync(path);
  database.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL;');
  for (const migration of MIGRATION_REGISTRY.slice(0, 2)) {
    database.exec('BEGIN IMMEDIATE');
    try {
      migration.apply(database);
      database.prepare('INSERT INTO migrations(version,applied_at,checksum) VALUES(?,?,?)').run(migration.version, 1_700_000_000_000 + migration.version, migration.checksum);
      database.exec('COMMIT');
    } catch (error) {
      database.exec('ROLLBACK');
      database.close();
      throw error;
    }
  }
  return database;
}

function insertReferences(database, now = 1_700_000_000_000) {
  database.prepare('INSERT INTO users(id,username,display_name,password_record,roles_json,last_totp_counter,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)')
    .run('user-a', 'user-a', 'User A', '{}', '["OPERATOR"]', -1, now, now);
  database.prepare('INSERT INTO sessions(token_hash,user_id,csrf_hash,mfa_at,expires_at,absolute_expires_at,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?,?)')
    .run('session-a', 'user-a', 'csrf-a', now, now + 60_000, now + 120_000, now, now);
  database.prepare('INSERT INTO operations(id,type,member_id,pool_id,requester_id,state,stage,plan_json,plan_hash,precondition_hash,capability_hash,expires_at,idempotency_key,request_hash,version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
    .run('operation-a', 'PROVISION_MEMBER', null, null, 'user-a', 'APPROVED', 'APPROVAL', '{}', 'plan-a', 'precondition-a', null, now + 60_000, 'idempotency-a', 'request-a', 7, now, now);
  return now;
}

function tableNames(database) {
  return database.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").all().map((row) => row.name);
}

function indexColumns(database, name) {
  return database.prepare(`PRAGMA index_info('${name}')`).all().map((row) => row.name);
}

const DDL_ACTIONS = new Set([
  sqliteConstants.SQLITE_ALTER_TABLE,
  sqliteConstants.SQLITE_CREATE_INDEX,
  sqliteConstants.SQLITE_CREATE_TABLE,
  sqliteConstants.SQLITE_CREATE_TEMP_INDEX,
  sqliteConstants.SQLITE_CREATE_TEMP_TABLE,
  sqliteConstants.SQLITE_CREATE_TEMP_TRIGGER,
  sqliteConstants.SQLITE_CREATE_TEMP_VIEW,
  sqliteConstants.SQLITE_CREATE_TRIGGER,
  sqliteConstants.SQLITE_CREATE_VIEW,
  sqliteConstants.SQLITE_DROP_INDEX,
  sqliteConstants.SQLITE_DROP_TABLE,
  sqliteConstants.SQLITE_DROP_TEMP_INDEX,
  sqliteConstants.SQLITE_DROP_TEMP_TABLE,
  sqliteConstants.SQLITE_DROP_TEMP_TRIGGER,
  sqliteConstants.SQLITE_DROP_TEMP_VIEW,
  sqliteConstants.SQLITE_DROP_TRIGGER,
  sqliteConstants.SQLITE_DROP_VIEW,
].filter(Number.isInteger));

test('migration registry preserves every landed checksum and exposes one supported range', () => {
  assert.deepEqual(MIGRATION_REGISTRY.map(({ version, checksum }) => ({ version, checksum })), [
    { version:1, checksum:IMMUTABLE_CHECKSUMS[1] },
    { version:2, checksum:IMMUTABLE_CHECKSUMS[2] },
    { version:3, checksum:IMMUTABLE_CHECKSUMS[3] },
    { version:4, checksum:IMMUTABLE_CHECKSUMS[4] },
  ]);
  assert.deepEqual(SUPPORTED_SCHEMA_RANGE, { minimum:1, maximum:4 });
  assert.ok(Object.isFrozen(MIGRATION_REGISTRY));
  assert.ok(MIGRATION_REGISTRY.every(Object.isFrozen));
});

test('fresh v2 database migrates through the canonical ticket and operational schemas', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-migration-fresh-'));
  t.after(() => rm(root, { recursive:true, force:true }));
  const path = join(root, 'fresh-v2.sqlite');
  const v2 = createV2(path);
  assert.equal(tableNames(v2).includes('reauth_tickets'), false);
  v2.close();
  const inspection = Store.openForInspection(path);
  try {
    assert.equal(inspection.schemaVersion(), 2);
    assert.equal(inspection.verifyMigrationChecksums().version, 2);
    assert.equal(tableNames(inspection.db).includes('reauth_tickets'), false);
  } finally {
    inspection.close();
  }

  const store = new Store(path);
  try {
    assert.equal(store.schemaVersion(), 4);
    assert.deepEqual(store.supportedSchemaRange(), SUPPORTED_SCHEMA_RANGE);
    assert.equal(store.verifyMigrationChecksums().valid, true);
    const foreignKeys = store.db.prepare("PRAGMA foreign_key_list('reauth_tickets')").all();
    assert.deepEqual(foreignKeys.map((row) => [row.from, row.table, row.to]).sort(), [
      ['operation_id', 'operations', 'id'],
      ['session_hash', 'sessions', 'token_hash'],
    ]);
    const indexes = new Set(store.db.prepare("PRAGMA index_list('reauth_tickets')").all().map((row) => row.name));
    assert.ok(indexes.has('reauth_tickets_session_live'));
    assert.ok(indexes.has('reauth_tickets_operation_action_live'));
    assert.ok(indexes.has('reauth_tickets_expiry'));
    assert.deepEqual(indexColumns(store.db, 'reauth_tickets_session_live'), ['session_hash', 'used_at', 'expires_at']);
    assert.deepEqual(indexColumns(store.db, 'reauth_tickets_operation_action_live'), ['operation_id', 'action', 'version', 'used_at', 'expires_at']);
    assert.deepEqual(indexColumns(store.db, 'reauth_tickets_expiry'), ['expires_at']);
    assert.equal(store.operationalState().mode, 'ACTIVE');
    assert.equal(store.operationalState().writerEpoch, 1);
    assert.match(store.operationalState().databaseId, /^[0-9a-f-]{36}$/);
    const limiterIndexes = new Set(store.db.prepare("PRAGMA index_list('login_limiter_reservations')").all().map((row) => row.name));
    assert.ok(limiterIndexes.has('login_limiter_reservations_expiry'));
    assert.ok(limiterIndexes.has('login_limiter_reservations_pair_expiry'));
    assert.ok(limiterIndexes.has('login_limiter_reservations_network_expiry'));
    assert.ok(limiterIndexes.has('login_limiter_reservations_global_expiry'));
  } finally {
    store.close();
  }
});

test('legacy v2 ticket rows survive migration and idempotent reopen', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-migration-legacy-'));
  t.after(() => rm(root, { recursive:true, force:true }));
  const path = join(root, 'legacy-v2.sqlite');
  const v2 = createV2(path);
  const now = insertReferences(v2);
  v2.exec(LEGACY_REAUTH_SQL);
  const insert = v2.prepare('INSERT INTO reauth_tickets(token_hash,session_hash,operation_id,action,plan_hash,version,expires_at,used_at) VALUES(?,?,?,?,?,?,?,?)');
  insert.run('ticket-live', 'session-a', 'operation-a', 'APPLY', 'plan-a', 7, now + 30_000, null);
  insert.run('ticket-used', 'session-a', 'operation-a', 'APPROVE', 'plan-a', 7, now + 20_000, now - 1_000);
  insert.run('ticket-expired', 'session-a', 'operation-a', 'APPLY', 'plan-a', 6, now - 1, null);
  const expected = v2.prepare('SELECT * FROM reauth_tickets ORDER BY token_hash').all();
  v2.close();

  let store = new Store(path);
  assert.deepEqual(store.db.prepare('SELECT * FROM reauth_tickets ORDER BY token_hash').all(), expected);
  store.close();
  store = new Store(path);
  try {
    assert.deepEqual(store.db.prepare('SELECT * FROM reauth_tickets ORDER BY token_hash').all(), expected);
    assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM migrations WHERE version=3').get().count, 1);
    assert.equal(store.db.prepare('PRAGMA foreign_key_check').all().length, 0);
  } finally {
    store.close();
  }
});

test('invalid legacy references roll migration 3 back without changing evidence', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-migration-rollback-'));
  t.after(() => rm(root, { recursive:true, force:true }));
  const path = join(root, 'invalid-v2.sqlite');
  const v2 = createV2(path);
  v2.exec(LEGACY_REAUTH_SQL);
  v2.prepare('INSERT INTO reauth_tickets VALUES(?,?,?,?,?,?,?,NULL)')
    .run('invalid-ticket', 'missing-session', 'missing-operation', 'APPLY', 'plan', 1, 1_800_000_000_000);
  v2.close();

  assert.throws(() => new Store(path), { code:'MIGRATION_FAILED' });
  const inspected = new DatabaseSync(path, { readOnly:true });
  try {
    assert.equal(inspected.prepare('SELECT MAX(version) AS version FROM migrations').get().version, 2);
    assert.deepEqual(inspected.prepare('SELECT * FROM reauth_tickets').all().map((row) => ({...row})), [{ 
      token_hash:'invalid-ticket',
      session_hash:'missing-session',
      operation_id:'missing-operation',
      action:'APPLY',
      plan_hash:'plan',
      version:1,
      expires_at:1_800_000_000_000,
      used_at:null,
    }]);
    assert.ok(tableNames(inspected).includes('reauth_tickets'));
    assert.equal(tableNames(inspected).includes('reauth_tickets_legacy_v2'), false);
  } finally {
    inspected.close();
  }
  assert.throws(() => new Store(path), { code:'MIGRATION_FAILED' });
});

test('migration 4 backfills mutation epochs and installs constrained limiter storage', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-migration-operational-'));
  t.after(() => rm(root, { recursive:true, force:true }));
  const path = join(root, 'version-3.sqlite');
  const v3 = createV2(path);
  const migration3 = MIGRATION_REGISTRY[2];
  v3.exec('BEGIN IMMEDIATE');
  migration3.apply(v3);
  v3.prepare('INSERT INTO migrations(version,applied_at,checksum) VALUES(?,?,?)').run(3, 1_700_000_000_003, migration3.checksum);
  v3.exec('COMMIT');
  const now=1_700_000_000_000;
  v3.prepare("INSERT INTO jobs(id,kind,dedupe_key,state,run_at,lease_generation,attempts,max_attempts,created_at,updated_at) VALUES('mutation-job','OPERATION_EXECUTION','mutation-job','READY',?,0,0,1,?,?)").run(now,now,now);
  v3.prepare("INSERT INTO jobs(id,kind,dedupe_key,state,run_at,lease_generation,attempts,max_attempts,created_at,updated_at) VALUES('read-job','LIVENESS','read-job','READY',?,0,0,1,?,?)").run(now,now,now);
  v3.close();

  const store=new Store(path);
  try{
    assert.equal(store.schemaVersion(),4);
    assert.equal(store.db.prepare("SELECT writer_epoch FROM jobs WHERE id='mutation-job'").get().writer_epoch,1);
    assert.equal(store.db.prepare("SELECT writer_epoch FROM jobs WHERE id='read-job'").get().writer_epoch,null);
    assert.throws(()=>store.db.prepare("INSERT INTO login_limiter_buckets(dimension,key_hash,failures,window_ends_at,in_flight,expires_at) VALUES('pair',?,0,1,0,1)").run('A'.repeat(64)),/constraint/i);
    assert.equal(store.db.prepare("PRAGMA index_info('jobs_mutation_quiescence')").all().length,3);
  }finally{store.close();}
});

test('future migration history fails closed without rewriting the ledger', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-migration-future-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const path=join(root,'future.sqlite');
  const current=new Store(path);
  current.db.prepare('INSERT INTO migrations(version,applied_at,checksum) VALUES(5,?,?)').run(Date.now(),'f'.repeat(64));
  current.close();
  assert.throws(()=>new Store(path),{code:'MIGRATION_VERSION_UNSUPPORTED'});
  const inspection=new DatabaseSync(path,{readOnly:true});
  try{assert.equal(inspection.prepare('SELECT MAX(version) AS version FROM migrations').get().version,5);}
  finally{inspection.close();}
});

test('session touch and recovery compare-and-swap extend only a live current snapshot', () => {
  const store=new Store(':memory:');
  const now=1_700_000_000_000;
  try{
    insertReferences(store.db,now);
    const touched=store.touchSession({tokenHash:'session-a',previousExpiresAt:now+60_000,now:now+1_000,idleMs:90_000},ACTIVE_MUTATION_POLICY);
    assert.deepEqual(touched,{expiresAt:now+91_000,absoluteExpiresAt:now+120_000});
    assert.equal(store.touchSession({tokenHash:'session-a',previousExpiresAt:now+60_000,now:now+2_000,idleMs:90_000},ACTIVE_MUTATION_POLICY),null);
    const recovered=store.recoverSession({tokenHash:'session-a',previousCsrfHash:'csrf-a',nextCsrfHash:'csrf-b',previousExpiresAt:touched.expiresAt,now:now+3_000,idleMs:200_000},ACTIVE_MUTATION_POLICY);
    assert.deepEqual(recovered,{expiresAt:now+120_000,absoluteExpiresAt:now+120_000});
    assert.equal(store.recoverSession({tokenHash:'session-a',previousCsrfHash:'csrf-a',nextCsrfHash:'csrf-c',previousExpiresAt:touched.expiresAt,now:now+3_000,idleMs:1_000},ACTIVE_MUTATION_POLICY),null);
  }finally{store.close();}
});

test('login limiter reservations serialize across Store instances and persist only HMAC keys', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-limiter-store-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const path=join(root,'limiter.sqlite');
  const firstStore=new Store(path);
  const secondStore=new Store(path);
  const secret=randomBytes(32);
  const keys=deriveLoginLimitKeys({secret,account:'raw-account-must-not-persist',networkCohort:'socket-ip:203.0.113.77'});
  const first=new SqliteLoginAttemptLimiter({store:firstStore});
  const second=new SqliteLoginAttemptLimiter({store:secondStore});
  try{
    const one=await first.reserve({...keys,now:10_000,mutationPolicy:ACTIVE_MUTATION_POLICY});
    const two=await second.reserve({...keys,now:10_000,mutationPolicy:ACTIVE_MUTATION_POLICY});
    const denied=await first.reserve({...keys,now:10_000,mutationPolicy:ACTIVE_MUTATION_POLICY});
    assert.equal(one.allowed,true);
    assert.equal(two.allowed,true);
    assert.equal(denied.allowed,false);
    await first.finish({reservationId:one.reservationId,outcome:LOGIN_LIMIT_OUTCOME.FAILURE,now:10_001,mutationPolicy:ACTIVE_MUTATION_POLICY});
    await second.finish({reservationId:two.reservationId,outcome:LOGIN_LIMIT_OUTCOME.FAILURE,now:10_002,mutationPolicy:ACTIVE_MUTATION_POLICY});
    const durable=JSON.stringify({buckets:firstStore.db.prepare('SELECT * FROM login_limiter_buckets').all(),reservations:firstStore.db.prepare('SELECT * FROM login_limiter_reservations').all()});
    assert.equal(durable.includes('raw-account-must-not-persist'),false);
    assert.equal(durable.includes('203.0.113.77'),false);
    assert.match(durable,/[0-9a-f]{64}/);
  }finally{
    firstStore.close();
    secondStore.close();
    secret.fill(0);
  }
  const restartedStore=new Store(path);
  const restarted=new SqliteLoginAttemptLimiter({store:restartedStore});
  try{
    const reservation=await restarted.reserve({...keys,now:10_003,mutationPolicy:ACTIVE_MUTATION_POLICY});
    assert.equal(reservation.allowed,true);
    await restarted.finish({reservationId:reservation.reservationId,outcome:LOGIN_LIMIT_OUTCOME.SUCCESS,now:10_004,mutationPolicy:ACTIVE_MUTATION_POLICY});
  }finally{restartedStore.close();}
});

test('checksum mismatch fails before applying a pending migration', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-migration-checksum-'));
  t.after(() => rm(root, { recursive:true, force:true }));
  const path = join(root, 'checksum-v2.sqlite');
  const v2 = createV2(path);
  v2.prepare("UPDATE migrations SET checksum='tampered' WHERE version=2").run();
  v2.close();

  assert.throws(() => new Store(path), { code:'MIGRATION_CHECKSUM_MISMATCH' });
  const inspected = new DatabaseSync(path, { readOnly:true });
  try {
    assert.equal(inspected.prepare('SELECT MAX(version) AS version FROM migrations').get().version, 2);
    assert.equal(tableNames(inspected).includes('reauth_tickets'), false);
  } finally {
    inspected.close();
  }
});

test('reauthentication request path succeeds while SQLite denies all schema mutation', async () => {
  const store = new Store(':memory:');
  const authRoot = randomBytes(32);
  const fingerprintKey = randomBytes(32);
  const service = new SystemService({ store, authRoot, fingerprintKey });
  try {
    const user = await service.createUser({
      username:'migration-reauth',
      displayName:'Migration Reauth',
      password:'migration reauth password',
      roles:['OPERATOR'],
    });
    const now = Date.now();
    store.insertSession({
      tokenHash:'request-session',
      userId:user.id,
      csrfHash:'request-csrf',
      mfaAt:now,
      expiresAt:now + 60_000,
      absoluteExpiresAt:now + 120_000,
    },ACTIVE_MUTATION_POLICY);
    store.db.prepare('INSERT INTO operations(id,type,member_id,pool_id,requester_id,state,stage,plan_json,plan_hash,precondition_hash,capability_hash,expires_at,idempotency_key,request_hash,version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .run('request-operation', 'PROVISION_MEMBER', null, null, user.id, 'APPROVED', 'APPROVAL', '{}', 'request-plan', 'request-precondition', null, now + 60_000, 'request-idempotency', 'request-hash', 1, now, now);
    store.db.setAuthorizer((actionCode) => DDL_ACTIONS.has(actionCode) ? sqliteConstants.SQLITE_DENY : sqliteConstants.SQLITE_OK);

    const session = Object.freeze({ userId:user.id, tokenHash:'request-session' });
    const proof = await service.reauth({
      session,
      operationId:'request-operation',
      action:'APPLY',
      totp:service.enrollment(user.id).currentCode,
    });
    const operation = service.operation('request-operation');
    service.consumeTicket({ session, token:proof.ticket, operation, action:'APPLY' });
    assert.throws(
      () => service.consumeTicket({ session, token:proof.ticket, operation, action:'APPLY' }),
      { code:'REAUTH_INVALID' },
    );
    assert.equal(store.cleanupReauthTickets({ at:now + 1, limit:10 }), 1);
  } finally {
    service.close();
    store.close();
    authRoot.fill(0);
    fingerprintKey.fill(0);
  }
});
