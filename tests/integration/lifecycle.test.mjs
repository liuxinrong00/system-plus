import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { Store } from '../../src/db/store.mjs';
import { SystemService } from '../../src/services/system.mjs';

test('provisioning requires independent approval and never stores a provider key', async () => {
  const store=new Store(':memory:'), authRoot=randomBytes(32), fingerprintKey=randomBytes(32);
  const service=new SystemService({store,authRoot,fingerprintKey});
  const requester=await service.createUser({username:'requester',displayName:'Requester',password:'requester password',roles:['REQUESTER','APPROVER','OPERATOR']});
  const approver=await service.createUser({username:'approver',displayName:'Approver',password:'approver password',roles:['APPROVER']});
  const now=Date.now();
  store.db.prepare('INSERT INTO instances(id,alias,target_key,created_at,updated_at) VALUES(?,?,?,?,?)').run('instance-a','staging','staging',now,now);
  store.db.prepare("INSERT INTO pools(id,instance_id,name,target_group,status,policy_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)").run('pool-a','instance-a','Pool A','team-a','ACTIVE','{}',now,now);
  const planned=service.createOperation({user:requester,input:{type:'PROVISION_MEMBER',poolId:'pool-a',reason:'authorized rotation'},idempotencyKey:randomUUID()});
  const submitted=service.submit({user:requester,id:planned.id,version:planned.version});
  assert.equal(submitted.state,'AWAITING_APPROVAL');
  assert.throws(()=>service.approve({user:requester,id:planned.id,version:submitted.version,decision:'APPROVED'}),{code:'SELF_APPROVAL_FORBIDDEN'});
  const approved=service.approve({user:approver,id:planned.id,version:submitted.version,decision:'APPROVED'});
  const awaiting=service.beginApply({user:requester,id:planned.id,version:approved.version});
  assert.equal(awaiting.state,'AWAITING_SECRET');
  const canary=Buffer.from('provider-key-canary-never-persist');
  const outcome=service.consumeCredential({user:requester,id:planned.id,version:awaiting.version,credential:canary});
  assert.equal(outcome.state,'OUTCOME_UNKNOWN');
  assert.ok(canary.every((byte)=>byte===0));
  const serialized=JSON.stringify({operations:store.listOperations(),audit:store.listAudit(100)});
  assert.equal(serialized.includes('provider-key-canary-never-persist'),false);
  store.close();authRoot.fill(0);fingerprintKey.fill(0);
});
