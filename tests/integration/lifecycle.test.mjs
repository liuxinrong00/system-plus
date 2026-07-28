import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { createServer } from 'node:net';
import { access, chmod, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MIGRATION_REGISTRY, Store, createBackup, verifyBackup } from '../../src/db/store.mjs';
import { SystemService } from '../../src/services/system.mjs';
import { ensurePrivateDirectory } from '../../src/cli/secure-files.mjs';
import { createDefaultCliPorts } from '../../src/cli/default-ports.mjs';
import { startSystem } from '../../src/main.mjs';
import { signAuditDocument } from '../../src/security/audit-signing.mjs';
import { SqliteLoginAttemptLimiter } from '../../src/security/login-limiter.mjs';
import {
  canonicalBackupManifest,
  createBackupManifest,
  signBackupManifest,
  verifyBackupManifest,
  verifyExportManifest,
} from '../../src/shared/backup-manifest.mjs';
import { publishVerifiedSqliteCopy } from '../../src/backup/sqlite-publication.mjs';
const ACTIVE_MUTATION_POLICY = Object.freeze({executionMode:'active',writerEpoch:1});

async function freePort() {
  const server=createServer();
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const port=server.address().port;
  await new Promise((resolve,reject)=>server.close((error)=>error?reject(error):resolve()));
  return port;
}

test('provisioning requires independent approval and clears the handed-off provider key', async () => {
  const store=new Store(':memory:'), authRoot=randomBytes(32), fingerprintKey=randomBytes(32);
  const executor={assertExecutable(){},enqueueReady(){},async executeCredential({operationId,version,credential}){assert.equal(credential.toString(),'provider-key-canary-never-persist');const changed=store.db.prepare("UPDATE operations SET state='SUCCEEDED',stage='TEST_EXECUTOR',outcome_class='SUCCEEDED',version=version+1 WHERE id=? AND version=? AND state='AWAITING_SECRET'").run(operationId,version).changes;assert.equal(changed,1);}};
  const service=new SystemService({store,authRoot,fingerprintKey,executor});
  const requester=await service.createUser({username:'requester',displayName:'Requester',password:'requester password',roles:['REQUESTER','APPROVER','OPERATOR']});
  const approver=await service.createUser({username:'approver',displayName:'Approver',password:'approver password',roles:['APPROVER']});
  const now=Date.now();
  store.db.prepare('INSERT INTO instances(id,alias,target_key,capability_hash,created_at,updated_at) VALUES(?,?,?,?,?,?)').run('instance-a','staging','a'.repeat(64),'b'.repeat(64),now,now);
  store.db.prepare("INSERT INTO pools(id,instance_id,name,target_group,status,policy_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)").run('pool-a','instance-a','Pool A','team-a','ACTIVE','{}',now,now);
  const planned=service.createOperation({user:requester,input:{type:'PROVISION_MEMBER',poolId:'pool-a',reason:'authorized provisioning',policy:{provider:'openai',weight:10,allowedModels:['gpt-test'],desiredEnabled:false}},idempotencyKey:randomUUID()});
  const submitted=service.submit({user:requester,id:planned.id,version:planned.version});
  assert.equal(submitted.state,'AWAITING_APPROVAL');
  assert.throws(()=>service.approve({user:requester,id:planned.id,version:submitted.version,decision:'APPROVED'}),{code:'SELF_APPROVAL_FORBIDDEN'});
  const approved=service.approve({user:approver,id:planned.id,version:submitted.version,decision:'APPROVED'});
  const awaiting=await service.beginApply({user:requester,id:planned.id,version:approved.version});
  assert.equal(awaiting.state,'AWAITING_SECRET');
  const canary=Buffer.from('provider-key-canary-never-persist');
  const outcome=await service.consumeCredential({user:requester,id:planned.id,version:awaiting.version,credential:canary});
  assert.equal(outcome.state,'SUCCEEDED');
  assert.ok(canary.every((byte)=>byte===0));
  const serialized=JSON.stringify({operations:store.listOperations(),audit:store.listAudit(100)});
  assert.equal(serialized.includes('provider-key-canary-never-persist'),false);
  store.close();authRoot.fill(0);fingerprintKey.fill(0);
});


test('identity changes revoke active sessions and append audit atomically', async () => {
  const store=new Store(':memory:'),authRoot=randomBytes(32),fingerprintKey=randomBytes(32),loginRateLimitKey=randomBytes(32);
  const service=new SystemService({store,authRoot,fingerprintKey,loginRateLimitKey,loginLimiter:new SqliteLoginAttemptLimiter({store})});
  const roleUser=await service.createUser({username:'role-user',displayName:'Role User',password:'role password',roles:['REQUESTER']});
  const disabledUser=await service.createUser({username:'disabled-user',displayName:'Disabled User',password:'disabled password',roles:['OPERATOR']});
  await service.login({username:'role-user',password:'role password',totp:service.enrollment(roleUser.id).currentCode},'lifecycle-network');
  await service.login({username:'disabled-user',password:'disabled password',totp:service.enrollment(disabledUser.id).currentCode},'lifecycle-network');
  assert.equal(store.setUserRoles(roleUser.id,['AUDITOR'],ACTIVE_MUTATION_POLICY).revokedSessions,1);
  assert.equal(store.disableUser(disabledUser.id,ACTIVE_MUTATION_POLICY).revokedSessions,1);
  assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM sessions WHERE revoked_at IS NOT NULL').get().count,2);
  const actions=store.listAudit(100).map((event)=>event.action);
  assert.ok(actions.includes('USER_ROLES_UPDATED'));
  assert.ok(actions.includes('USER_DISABLED'));
  service.close();
  assert.ok(service.authRoot.every((byte)=>byte===0));
  assert.ok(service.fingerprintKey.every((byte)=>byte===0));
  assert.ok(service.loginRateLimitKey.every((byte)=>byte===0));
  store.close();authRoot.fill(0);fingerprintKey.fill(0);loginRateLimitKey.fill(0);
});

test('FREEZING and FROZEN preserve read authentication while blocking every owned service and identity write', async () => {
  const store=new Store(':memory:');
  const authRoot=randomBytes(32),fingerprintKey=randomBytes(32),loginRateLimitKey=randomBytes(32);
  const service=new SystemService({
    store,authRoot,fingerprintKey,loginRateLimitKey,
    loginLimiter:new SqliteLoginAttemptLimiter({store}),
  });
  try{
    const requester=await service.createUser({username:'fence-requester',displayName:'Fence Requester',password:'fence requester password',roles:['REQUESTER']});
    const approver=await service.createUser({username:'fence-approver',displayName:'Fence Approver',password:'fence approver password',roles:['APPROVER']});
    const now=Date.now();
    store.db.prepare('INSERT INTO instances(id,alias,target_key,capability_hash,created_at,updated_at) VALUES(?,?,?,?,?,?)').run('fence-instance','Fence','c'.repeat(64),'d'.repeat(64),now,now);
    store.db.prepare("INSERT INTO pools(id,instance_id,name,target_group,status,policy_json,created_at,updated_at) VALUES(?,?,?,?,?,'{}',?,?)").run('fence-pool','fence-instance','Fence Pool','fence-group','ACTIVE',now,now);
    const operationInput={type:'PROVISION_MEMBER',poolId:'fence-pool',reason:'fence coverage',policy:{provider:'openai',weight:10,allowedModels:['gpt-test'],desiredEnabled:false}};
    const awaitingSubmit=service.createOperation({user:requester,input:operationInput,idempotencyKey:randomUUID()});
    const awaitingApprovalPlan=service.createOperation({user:requester,input:operationInput,idempotencyKey:randomUUID()});
    const awaitingApproval=service.submit({user:requester,id:awaitingApprovalPlan.id,version:awaitingApprovalPlan.version});
    const enrollment=service.enrollment(requester.id);
    const signedIn=await service.login({username:requester.username,password:'fence requester password',totp:enrollment.currentCode},'fence-network');
    const session=service.authenticate(signedIn.sessionToken,{slide:false});

    const mutableSnapshot=()=>({
      users:store.db.prepare('SELECT id,roles_json,last_totp_counter,disabled_at,version FROM users ORDER BY id').all(),
      sessions:store.db.prepare('SELECT token_hash,csrf_hash,expires_at,last_seen_at,revoked_at FROM sessions ORDER BY token_hash').all(),
      operations:store.db.prepare('SELECT id,state,stage,version FROM operations ORDER BY id').all(),
      approvals:store.db.prepare('SELECT COUNT(*) AS count FROM approvals').get().count,
      audit:store.db.prepare('SELECT COUNT(*) AS count FROM audit_events').get().count,
      limiterBuckets:store.db.prepare('SELECT * FROM login_limiter_buckets ORDER BY dimension,key_hash').all(),
      limiterReservations:store.db.prepare('SELECT * FROM login_limiter_reservations ORDER BY id').all(),
    });

    for(const mode of ['FREEZING','FROZEN']){
      store.db.prepare('UPDATE operational_control SET mode=?').run(mode);
      const before=mutableSnapshot();
      await assert.rejects(
        service.createUser({username:`blocked-${mode.toLowerCase()}`,displayName:'Blocked',password:'blocked user password',roles:['AUDITOR']}),
        {code:'OPERATIONAL_MODE_BLOCKED'},
      );
      await assert.rejects(
        service.login({username:requester.username,password:'fence requester password',totp:enrollment.currentCode},'fence-network'),
        {code:'OPERATIONAL_MODE_BLOCKED'},
      );
      const readable=service.authenticate(signedIn.sessionToken);
      assert.equal(readable.expiresAt,session.expiresAt);
      assert.throws(()=>service.recoverSession(session),{code:'OPERATIONAL_MODE_BLOCKED'});
      assert.throws(()=>service.logout(signedIn.sessionToken,signedIn.csrfToken),{code:'OPERATIONAL_MODE_BLOCKED'});
      assert.throws(()=>service.submit({user:requester,id:awaitingSubmit.id,version:awaitingSubmit.version}),{code:'OPERATIONAL_MODE_BLOCKED'});
      assert.throws(()=>service.approve({user:approver,id:awaitingApproval.id,version:awaitingApproval.version,decision:'APPROVED'}),{code:'OPERATIONAL_MODE_BLOCKED'});
      assert.throws(()=>store.disableUser(requester.id,ACTIVE_MUTATION_POLICY),{code:'OPERATIONAL_MODE_BLOCKED'});
      assert.throws(()=>store.setUserRoles(requester.id,['AUDITOR'],ACTIVE_MUTATION_POLICY),{code:'OPERATIONAL_MODE_BLOCKED'});
      assert.deepEqual(mutableSnapshot(),before);
    }
  }finally{
    service.close();
    store.close();
    authRoot.fill(0);fingerprintKey.fill(0);loginRateLimitKey.fill(0);
  }
});

test('live WAL backups include committed state and verification leaves no copies', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-backup-test-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const source=join(root,'live.sqlite'),destination=join(root,'backup.sqlite');
  const store=new Store(source);
  store.db.exec('PRAGMA wal_autocheckpoint=0');
  const time=Date.now();
  store.db.prepare('INSERT INTO users(id,username,display_name,password_record,roles_json,last_totp_counter,version,created_at,updated_at) VALUES(?,?,?,?,?,-1,1,?,?)').run('backup-user','backup-user','Backup User','{}',JSON.stringify(['AUDITOR']),time,time);
  await createBackup(source,destination);
  const backedUp=new Store(destination);
  assert.equal(backedUp.db.prepare('SELECT COUNT(*) AS count FROM users WHERE id=?').get('backup-user').count,1);
  backedUp.close();
  assert.equal((await verifyBackup(destination)).valid,true);
  assert.equal((await readdir(root)).some((name)=>name.includes('.verify-')),false);
  if(process.platform!=='win32')assert.equal((await stat(destination)).mode&0o077,0);
  store.close();
});

test('canonical backup manifests separate signing purpose and reject tamper, wrong keys, and inconsistent evidence', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-manifest-test-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const signing=generateKeyPairSync('ed25519');
  const other=generateKeyPairSync('ed25519');
  const privatePath=join(root,'private.pem'),publicPath=join(root,'public.pem'),otherPublicPath=join(root,'other-public.pem');
  await writeFile(privatePath,signing.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
  await writeFile(publicPath,signing.publicKey.export({type:'spki',format:'pem'}),{mode:0o600});
  await writeFile(otherPublicPath,other.publicKey.export({type:'spki',format:'pem'}),{mode:0o600});
  const config={auditPrivateKeyPath:privatePath,auditPublicKeyPath:publicPath,secretDirectory:root};
  const checkpoint={version:1,sequence:0,hash:'GENESIS'};
  const checkpointSignature=await signAuditDocument(config,'checkpoint',checkpoint);
  const input={
    database:{engine:'sqlite',identityHash:'a'.repeat(64),bookmark:null},
    migrations:{minimum:1,maximum:4,current:4,ledger:[1,2,3,4].map((version)=>({version,checksum:String(version).repeat(64)}))},
    releaseSha:'b'.repeat(40),writerEpoch:7,
    audit:{tip:{sequence:0,hash:'GENESIS'},checkpoint:{sequence:0,hash:'GENESIS',signature:checkpointSignature}},
    artifact:{format:'sqlite',sha256:'c'.repeat(64),bytes:4096},
    counts:{business:{users:2,instances:1,pools:1,members:1,operations:1,alerts:0},pending:{operations:{planned:0,awaitingApproval:0,approved:0,awaitingSecret:0,ready:0,dispatching:0,verifying:0,outcomeUnknown:1,reconciling:0,manualIntervention:0},jobs:{ready:0,leased:0,retryWait:0}}},
    storage:{migrations:4,users:2,sessions:0,instances:1,pools:1,members:1,operations:1,approvals:0,jobs:0,healthChecks:0,alerts:0,auditEvents:0,auditCheckpoints:1,operationObservations:0,reauthTickets:0,loginLimiterBuckets:0,loginLimiterReservations:0,operationalControl:1},
    targetFingerprint:'e'.repeat(64),
    retentionClass:'operational',actorId:randomUUID(),capturedAt:'2026-07-27T00:00:00.000Z',
  };
  const document=createBackupManifest(input);
  const envelope=await signBackupManifest(config,document);
  assert.deepEqual(await verifyBackupManifest(config,envelope),document);
  assert.equal(canonicalBackupManifest(document),canonicalBackupManifest(structuredClone(document)));
  await assert.rejects(verifyExportManifest(config,envelope),{code:'BACKUP_MANIFEST_INVALID'});
  await assert.rejects(verifyBackupManifest({...config,auditPublicKeyPath:otherPublicPath},envelope),{code:'BACKUP_MANIFEST_INVALID'});

  const tampered=structuredClone(envelope);
  tampered.document.artifact.sha256='d'.repeat(64);
  await assert.rejects(verifyBackupManifest(config,tampered),{code:'BACKUP_MANIFEST_INVALID'});
  const badSignature=structuredClone(envelope);
  badSignature.signature=`${badSignature.signature[0]==='A'?'B':'A'}${badSignature.signature.slice(1)}`;
  await assert.rejects(verifyBackupManifest(config,badSignature),{code:'BACKUP_MANIFEST_INVALID'});
  const inconsistent=structuredClone(input);
  inconsistent.counts.pending.operations.planned=2;
  assert.throws(()=>createBackupManifest(inconsistent),{code:'BACKUP_MANIFEST_INVALID'});
  assert.throws(()=>createBackupManifest({...input,providerSecret:'must-never-persist'}),{code:'BACKUP_MANIFEST_INVALID'});
  assert.equal(JSON.stringify(envelope).includes('must-never-persist'),false);
});

test('restore publication verifies the destination and removes only files it created', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-restore-publication-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const source=join(root,'source.sqlite');
  await writeFile(source,'verified sqlite bytes',{mode:0o600});
  const destination=join(root,'restored.sqlite');
  const verified=[];
  await publishVerifiedSqliteCopy({source,destination,verify:async(path)=>{verified.push(path);return (await readFile(path,'utf8'))==='verified sqlite bytes';}});
  assert.equal(await readFile(destination,'utf8'),'verified sqlite bytes');
  assert.equal(verified.length,2);
  assert.equal((await readdir(root)).some((name)=>name.includes('.pending-')||name.includes('.remove-')),false);

  const existing=join(root,'existing.sqlite');
  await writeFile(existing,'operator-owned replacement',{mode:0o600});
  await assert.rejects(publishVerifiedSqliteCopy({source,destination:existing,verify:async()=>true}));
  assert.equal(await readFile(existing,'utf8'),'operator-owned replacement');

  const failed=join(root,'failed.sqlite');
  await assert.rejects(publishVerifiedSqliteCopy({source,destination:failed,verify:async(path)=>{
    if(path===failed)throw new Error('published verification failed');
    return true;
  }}),{code:'RESTORE_PUBLICATION_FAILED'});
  await assert.rejects(access(failed),{code:'ENOENT'});

  const raced=join(root,'raced.sqlite');
  await assert.rejects(publishVerifiedSqliteCopy({source,destination:raced,verify:async(path)=>{
    if(path===raced){await rm(path);await writeFile(path,'raced replacement',{mode:0o600});throw new Error('published verification failed');}
    return true;
  }}),{code:'RESTORE_CLEANUP_UNCONFIRMED'});
  assert.equal(await readFile(raced,'utf8'),'raced replacement');
  assert.equal((await readdir(root)).some((name)=>name.includes('.pending-')||name.includes('.remove-')),false);
});


test('signed backup requires freeze and restored startup has no adapter or worker capability',async(t)=>{
  const root=await mkdtemp(join(tmpdir(),'system-plus-signed-restore-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const databasePath=join(root,'source.sqlite');
  const backupPath=join(root,'backup.sqlite');
  const restoredPath=join(root,'restored.sqlite');
  const privatePath=join(root,'audit-private.pem');
  const publicPath=join(root,'audit-public.pem');
  const signing=generateKeyPairSync('ed25519');
  await writeFile(privatePath,signing.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});
  await writeFile(publicPath,signing.publicKey.export({type:'spki',format:'pem'}),{mode:0o600});
  const actorId=randomUUID();
  const store=new Store(databasePath);
  store.createUser({id:actorId,username:'backup-operator',displayName:'Backup Operator',passwordRecord:{version:1},roles:['OPERATOR']},ACTIVE_MUTATION_POLICY);
  store.close();
  const config={databasePath,auditPrivateKeyPath:privatePath,auditPublicKeyPath:publicPath,secretDirectory:root,production:false,targetConfigPath:join(root,'must-not-load-targets.json')};
  const ports=await createDefaultCliPorts();
  await assert.rejects(ports.backup.create({config,destination:backupPath,actorId,retentionClass:'operational'}),{code:'BACKUP_REQUIRES_FROZEN_WRITER'});
  await assert.rejects(access(backupPath),{code:'ENOENT'});
  const freezer=new Store(databasePath,{migrate:false});
  const frozen=freezer.freezeWriter({actorId,reasonCode:'BACKUP_DRILL'});
  freezer.close();
  assert.equal(frozen.mode,'FROZEN');
  const created=await ports.backup.create({config,destination:backupPath,actorId,retentionClass:'quarterly'});
  assert.equal(created.ok,true);
  assert.equal(created.document.releaseSha,'development');
  assert.deepEqual(created.document.migrations,{minimum:1,maximum:4,current:4,ledger:MIGRATION_REGISTRY.map(({version,checksum})=>({version,checksum}))});
  assert.match(created.document.targetFingerprint,/^[0-9a-f]{64}$/);
  assert.equal((await ports.backup.verify({config,backupPath})).ok,true);
  await ports.backup.restore({config,backupPath,destination:restoredPath});
  assert.equal((await verifyBackup(restoredPath)).valid,true);

  const authRoot=randomBytes(32),fingerprintKey=randomBytes(32),loginRateLimitKey=randomBytes(32);
  const port=await freePort();
  const restored=await startSystem({version:1,host:'127.0.0.1',port,origin:`http://127.0.0.1:${port}`,production:false,tlsTermination:'none',trustProxyHeaders:false,sessionCookieSecure:false,databasePath:restoredPath,targetConfigPath:config.targetConfigPath,authRoot,fingerprintKey,loginRateLimitKey,executionMode:'restore-verify',writerEpoch:frozen.writerEpoch});
  try{
    assert.equal(restored.executor,null);
    assert.equal(restored.targets.values().length,0);
    assert.equal(restored.mutationDispatchEnabled,false);
    assert.equal(restored.store.operationalState().mode,'FROZEN');
    assert.throws(()=>restored.store.db.prepare("UPDATE operational_control SET mode='ACTIVE'").run(),/readonly/i);
  }finally{await restored.stop();}
});

test('enrollment directory validation never chmods an existing shared directory', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-enrollment-dir-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  if(process.platform==='win32')return;
  await chmod(root,0o755);
  await assert.rejects(ensurePrivateDirectory(root),{code:'DIRECTORY_PERMISSIONS'});
  assert.equal((await stat(root)).mode&0o777,0o755);
});
