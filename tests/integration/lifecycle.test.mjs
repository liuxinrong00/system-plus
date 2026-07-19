import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { chmod, mkdtemp, readdir, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Store, createBackup, verifyBackup } from '../../src/db/store.mjs';
import { SystemService } from '../../src/services/system.mjs';
import { ensurePrivateDirectory } from '../../src/cli/secure-files.mjs';

test('provisioning requires independent approval and clears the handed-off provider key', async () => {
  const store=new Store(':memory:'), authRoot=randomBytes(32), fingerprintKey=randomBytes(32);
  const executor={assertExecutable(){},enqueueReady(){},async executeCredential({operationId,version,credential}){assert.equal(credential.toString(),'provider-key-canary-never-persist');const changed=store.db.prepare("UPDATE operations SET state='SUCCEEDED',stage='TEST_EXECUTOR',outcome_class='SUCCEEDED',version=version+1 WHERE id=? AND version=? AND state='AWAITING_SECRET'").run(operationId,version).changes;assert.equal(changed,1);}};
  const service=new SystemService({store,authRoot,fingerprintKey,executor});
  const requester=await service.createUser({username:'requester',displayName:'Requester',password:'requester password',roles:['REQUESTER','APPROVER','OPERATOR']});
  const approver=await service.createUser({username:'approver',displayName:'Approver',password:'approver password',roles:['APPROVER']});
  const now=Date.now();
  store.db.prepare('INSERT INTO instances(id,alias,target_key,capability_hash,created_at,updated_at) VALUES(?,?,?,?,?,?)').run('instance-a','staging','staging','test-capability',now,now);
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
  const store=new Store(':memory:'),authRoot=randomBytes(32),fingerprintKey=randomBytes(32);
  const service=new SystemService({store,authRoot,fingerprintKey});
  const roleUser=await service.createUser({username:'role-user',displayName:'Role User',password:'role password',roles:['REQUESTER']});
  const disabledUser=await service.createUser({username:'disabled-user',displayName:'Disabled User',password:'disabled password',roles:['OPERATOR']});
  await service.login({username:'role-user',password:'role password',totp:service.enrollment(roleUser.id).currentCode});
  await service.login({username:'disabled-user',password:'disabled password',totp:service.enrollment(disabledUser.id).currentCode});
  assert.equal(store.setUserRoles(roleUser.id,['AUDITOR']).revokedSessions,1);
  assert.equal(store.disableUser(disabledUser.id).revokedSessions,1);
  assert.equal(store.db.prepare('SELECT COUNT(*) AS count FROM sessions WHERE revoked_at IS NOT NULL').get().count,2);
  const actions=store.listAudit(100).map((event)=>event.action);
  assert.ok(actions.includes('USER_ROLES_UPDATED'));
  assert.ok(actions.includes('USER_DISABLED'));
  service.close();
  assert.ok(service.authRoot.every((byte)=>byte===0));
  assert.ok(service.fingerprintKey.every((byte)=>byte===0));
  store.close();authRoot.fill(0);fingerprintKey.fill(0);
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


test('enrollment directory validation never chmods an existing shared directory', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-enrollment-dir-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  if(process.platform==='win32')return;
  await chmod(root,0o755);
  await assert.rejects(ensurePrivateDirectory(root),{code:'DIRECTORY_PERMISSIONS'});
  assert.equal((await stat(root)).mode&0o777,0o755);
});
