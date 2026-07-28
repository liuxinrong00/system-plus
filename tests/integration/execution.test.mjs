import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startSystem } from '../../src/main.mjs';
import { deriveTotpSecret, generateHotp } from '../../src/security/totp.mjs';
import { startMockNewApi, testCapabilityProfile } from '../helpers/newapi.mjs';
import { EXECUTION_FAULT_POINTS } from '../../src/worker/contracts.mjs';
import { createTargetRegistry } from '../../src/newapi/runtime.mjs';

const PROVIDER_CANARY='provider-key-canary-never-persist-execution';
const ADMIN_CANARY='admin-token-canary-never-persist-execution';

async function freePort() {
  const server=createServer();
  await new Promise((resolve)=>server.listen(0,'127.0.0.1',resolve));
  const port=server.address().port;
  await new Promise((resolve)=>server.close(resolve));
  return port;
}

function nextTotp(service,userId) {
  const user=service.store.userById(userId);
  const secret=deriveTotpSecret(service.authRoot,userId);
  try{return generateHotp(secret,user.lastTotpCounter+1);}
  finally{secret.fill(0);}
}

async function fixture(t,overrides={}) {
  const {clientLimits={timeoutMs:1000,requestBytes:64*1024},denyDestination=false,...runtimeOverrides}=overrides;
  const root=await mkdtemp(join(tmpdir(),'system-plus-execution-'));
  const mock=await startMockNewApi();
  let mockClosed=false;
  const closeMock=async()=>{if(mockClosed)return;mockClosed=true;await mock.close();};
  const tokenPath=join(root,'admin.token');
  const targetPath=join(root,'targets.json');
  const databasePath=join(root,'system-plus.sqlite');
  await writeFile(tokenPath,ADMIN_CANARY,{mode:0o600});
  await writeFile(targetPath,JSON.stringify({version:1,targets:[{
    id:'instance-a',alias:'Mock NewAPI',adminTokenFile:'admin.token',adminUserId:'1',
    addressPolicy:{baseUrl:mock.baseUrl,testMode:true,allowHttpInTest:true,allowNonPublicInTest:false,allowedAddresses:[denyDestination?'203.0.113.10':'127.0.0.1'],allowedCidrs:[]},
    profile:testCapabilityProfile(),clientLimits,
  }]}));
  const port=await freePort();
  const authRoot=randomBytes(32),fingerprintKey=randomBytes(32),loginRateLimitKey=randomBytes(32);
  const system=await startSystem({
    version:1,host:'127.0.0.1',port,origin:`http://127.0.0.1:${port}`,production:false,tlsTermination:'none',trustProxyHeaders:false,sessionCookieSecure:false,
    databasePath,webRoot:join(process.cwd(),'src','web'),targetConfigPath:targetPath,authRoot,fingerprintKey,loginRateLimitKey,workerIntervalMs:60_000,workerLeaseMs:60_000,reconciliationDelayMs:60_000,...runtimeOverrides,
  });
  const requester=await system.service.createUser({username:'requester',displayName:'Requester',password:'requester test password',roles:['REQUESTER','OPERATOR']});
  const approver=await system.service.createUser({username:'approver',displayName:'Approver',password:'approver test password',roles:['APPROVER']});
  const now=Date.now();
  system.store.db.prepare("INSERT INTO pools(id,instance_id,name,target_group,status,policy_json,created_at,updated_at) VALUES('pool-a','instance-a','Pool A','team-a','ACTIVE','{}',?,?)").run(now,now);
  t.after(async()=>{await system.stop();await closeMock();authRoot.fill(0);fingerprintKey.fill(0);loginRateLimitKey.fill(0);await rm(root,{recursive:true,force:true});});
  return {root,mock,closeMock,system,requester,approver,url:`http://127.0.0.1:${port}`,origin:`http://127.0.0.1:${port}`,databasePath};
}

async function login(f,user,password) {
  const code=f.system.service.enrollment(user.id).currentCode;
  const response=await fetch(`${f.url}/api/v1/auth/login`,{method:'POST',headers:{'content-type':'application/json',origin:f.origin},body:JSON.stringify({username:user.username,password,totp:code})});
  assert.equal(response.status,200);
  return {cookie:response.headers.get('set-cookie').split(';',1)[0],data:(await response.json()).data};
}

function headers(f,auth,version,extra={}) {
  return {cookie:auth.cookie,origin:f.origin,'x-csrf-token':auth.data.csrfToken,'if-match':String(version),...extra};
}

async function prepareProvision(f,{desiredEnabled=false}={}) {
  const requesterAuth=await login(f,f.requester,'requester test password');
  const approverAuth=await login(f,f.approver,'approver test password');
  const create=await fetch(`${f.url}/api/v1/operations`,{method:'POST',headers:{...headers(f,requesterAuth,1), 'content-type':'application/json','idempotency-key':randomUUID()},body:JSON.stringify({type:'PROVISION_MEMBER',poolId:'pool-a',reason:'approved test provisioning',policy:{provider:'openai',weight:10,allowedModels:['gpt-test'],desiredEnabled}})});
  assert.equal(create.status,201,JSON.stringify(await create.clone().json()));
  const planned=(await create.json()).data;
  const submit=await fetch(`${f.url}/api/v1/operations/${planned.id}/submit`,{method:'POST',headers:headers(f,requesterAuth,planned.version)});
  const submitted=(await submit.json()).data;assert.equal(submitted.state,'AWAITING_APPROVAL');
  const approveProof=await fetch(`${f.url}/api/v1/operations/${planned.id}/reauth`,{method:'POST',headers:{...headers(f,approverAuth,submitted.version),'content-type':'application/json'},body:JSON.stringify({action:'APPROVE',totp:nextTotp(f.system.service,f.approver.id)})});
  const approveTicket=(await approveProof.json()).data.ticket;
  const approve=await fetch(`${f.url}/api/v1/operations/${planned.id}/approve`,{method:'POST',headers:{...headers(f,approverAuth,submitted.version),'x-reauth-ticket':approveTicket}});
  const approved=(await approve.json()).data;assert.equal(approved.state,'APPROVED');
  const prepare=await fetch(`${f.url}/api/v1/operations/${planned.id}/prepare`,{method:'POST',headers:headers(f,requesterAuth,approved.version)});
  const awaiting=(await prepare.json()).data;assert.equal(awaiting.state,'AWAITING_SECRET');
  const applyProof=await fetch(`${f.url}/api/v1/operations/${planned.id}/reauth`,{method:'POST',headers:{...headers(f,requesterAuth,awaiting.version),'content-type':'application/json'},body:JSON.stringify({action:'APPLY',totp:nextTotp(f.system.service,f.requester.id)})});
  const applyTicket=(await applyProof.json()).data.ticket;
  return {requesterAuth,approverAuth,operation:awaiting,applyTicket};
}

async function applyCredential(f,prepared) {
  const response=await fetch(`${f.url}/api/v1/operations/${prepared.operation.id}/apply`,{method:'POST',headers:{...headers(f,prepared.requesterAuth,prepared.operation.version),'content-type':'application/octet-stream','x-reauth-ticket':prepared.applyTicket},body:PROVIDER_CANARY});
  assert.equal(response.status,202,JSON.stringify(await response.clone().json()));
  return (await response.json()).data;
}

async function executeCredentialFree(f,{type,memberId,requesterAuth,approverAuth}) {
  const create=await fetch(`${f.url}/api/v1/operations`,{method:'POST',headers:{...headers(f,requesterAuth,1),'content-type':'application/json','idempotency-key':randomUUID()},body:JSON.stringify({type,memberId,reason:`contract ${type.toLowerCase()}`})});
  assert.equal(create.status,201);
  const planned=(await create.json()).data;
  const submit=await fetch(`${f.url}/api/v1/operations/${planned.id}/submit`,{method:'POST',headers:headers(f,requesterAuth,planned.version)});
  const submitted=(await submit.json()).data;
  const approveProof=await fetch(`${f.url}/api/v1/operations/${planned.id}/reauth`,{method:'POST',headers:{...headers(f,approverAuth,submitted.version),'content-type':'application/json'},body:JSON.stringify({action:'APPROVE',totp:nextTotp(f.system.service,f.approver.id)})});
  const approveTicket=(await approveProof.json()).data.ticket;
  const approve=await fetch(`${f.url}/api/v1/operations/${planned.id}/approve`,{method:'POST',headers:{...headers(f,approverAuth,submitted.version),'x-reauth-ticket':approveTicket}});
  const approved=(await approve.json()).data;
  const applyProof=await fetch(`${f.url}/api/v1/operations/${planned.id}/reauth`,{method:'POST',headers:{...headers(f,requesterAuth,approved.version),'content-type':'application/json'},body:JSON.stringify({action:'APPLY',totp:nextTotp(f.system.service,f.requester.id)})});
  const applyTicket=(await applyProof.json()).data.ticket;
  const prepare=await fetch(`${f.url}/api/v1/operations/${planned.id}/prepare`,{method:'POST',headers:{...headers(f,requesterAuth,approved.version),'x-reauth-ticket':applyTicket}});
  assert.equal(prepare.status,200,JSON.stringify(await prepare.clone().json()));
  assert.equal((await prepare.json()).data.state,'READY');
  await f.system.executor.drainOnce(Date.now()+120_000);
  return f.system.service.operation(planned.id);
}

async function durableText(root,databasePath) {
  const paths=[databasePath,`${databasePath}-wal`,`${databasePath}-shm`];
  const chunks=[];
  for(const path of paths){try{chunks.push((await readFile(path)).toString('latin1'));}catch{}}
  return chunks.join('\n')+JSON.stringify(root);
}

function singleExecutionFault(point,mutation) {
  let hits=0;
  return Object.freeze({
    inject(event){if(hits===0&&event.point===point&&event.mutation===mutation){hits+=1;throw new Error('simulated execution crash');}},
    hits(){return hits;},
  });
}

async function restartExecutionSystem(f,overrides={}) {
  const port=await freePort(),authRoot=randomBytes(32),fingerprintKey=randomBytes(32),loginRateLimitKey=randomBytes(32);
  const system=await startSystem({version:1,host:'127.0.0.1',port,origin:`http://127.0.0.1:${port}`,production:false,tlsTermination:'none',trustProxyHeaders:false,sessionCookieSecure:false,databasePath:f.databasePath,webRoot:join(process.cwd(),'src','web'),targetConfigPath:join(f.root,'targets.json'),authRoot,fingerprintKey,loginRateLimitKey,workerIntervalMs:60_000,workerLeaseMs:60_000,reconciliationDelayMs:60_000,...overrides});
  return Object.freeze({system,async close(){await system.stop();authRoot.fill(0);fingerprintKey.fill(0);loginRateLimitKey.fill(0);}});
}

async function activateNextWriter(f,now=Date.now()+120_000) {
  const frozen=f.system.store.freezeWriter({actorId:f.requester.id,reasonCode:'CUTOVER_FREEZE',now});
  const target=f.system.targets.get('instance-a');
  await target.adapter.status();
  f.system.store.recordTargetObservation({instanceId:target.id,targetKey:target.targetKey,capabilityHash:target.capabilityHash,observedAt:now+1});
  const active=f.system.store.activateWriter({actorId:f.requester.id,reasonCode:'CUTOVER_ACTIVATE',expectedEpoch:frozen.writerEpoch,expectedTargetFingerprint:frozen.frozenTargetFingerprint,now:now+2});
  return Object.freeze({frozen,active});
}

async function alternateTarget(f,t) {
  const mock=await startMockNewApi();
  t.after(()=>mock.close());
  await writeFile(join(f.root,'targets.json'),JSON.stringify({version:1,targets:[{
    id:'instance-a',alias:'Mock NewAPI',adminTokenFile:'admin.token',adminUserId:'1',
    addressPolicy:{baseUrl:mock.baseUrl,testMode:true,allowHttpInTest:true,allowNonPublicInTest:false,allowedAddresses:['127.0.0.1'],allowedCidrs:[]},
    profile:testCapabilityProfile(),clientLimits:{timeoutMs:1000,requestBytes:64*1024},
  }]}));
  const registry=await createTargetRegistry({targetConfigPath:join(f.root,'targets.json'),production:false,host:'127.0.0.1'});
  t.after(()=>registry.close());
  return Object.freeze({mock,target:registry.get('instance-a')});
}

async function prepareStateMutation(f,type,memberId) {
  const planned=f.system.service.createOperation({user:f.requester,input:{type,memberId,reason:`fault ${type.toLowerCase()}`},idempotencyKey:randomUUID()});
  const submitted=f.system.service.submit({user:f.requester,id:planned.id,version:planned.version});
  const approved=f.system.service.approve({user:f.approver,id:planned.id,version:submitted.version,decision:'APPROVED'});
  await f.system.service.beginApply({user:f.requester,id:planned.id,version:approved.version});
  return planned.id;
}

test('approved HTTP provisioning executes NewAPI and persists a verified observation',async(t)=>{
  const f=await fixture(t);
  const prepared=await prepareProvision(f,{desiredEnabled:true});
  const result=await applyCredential(f,prepared);
  assert.equal(result.state,'SUCCEEDED');
  assert.equal(f.mock.state.createCalls,1);
  const channel=[...f.mock.state.channels.values()][0];
  assert.equal(channel.status,1);
  const observations=f.system.store.listObservations(prepared.operation.id);
  assert.equal(observations.length,1);
  assert.equal(observations[0].source,'newapi-write-verified');
  assert.equal(f.system.store.listJobs().filter(job=>job.operationId===prepared.operation.id)[0].state,'SUCCEEDED');
  const durable=await durableText({jobs:f.system.store.listJobs(),observations,audit:f.system.store.listAudit(100),result},f.databasePath);
  assert.equal(durable.includes(PROVIDER_CANARY),false);
  assert.equal(durable.includes(ADMIN_CANARY),false);
});

test('reauthenticated HTTP enable and disable operations execute verified jobs',async(t)=>{
  const clock={value:Date.now(),now(){return this.value;}},f=await fixture(t,{clock});
  const provision=await prepareProvision(f,{desiredEnabled:false});
  assert.equal((await applyCredential(f,provision)).state,'SUCCEEDED');
  const member=f.system.store.listMembers()[0];
  clock.value+=60_000;
  const enabled=await executeCredentialFree(f,{type:'ENABLE_MEMBER',memberId:member.id,...provision});
  assert.equal(enabled.state,'SUCCEEDED');
  assert.equal([...f.mock.state.channels.values()][0].status,1);
  clock.value+=30_000;
  const disabled=await executeCredentialFree(f,{type:'DISABLE_MEMBER',memberId:member.id,...provision});
  assert.equal(disabled.state,'SUCCEEDED');
  assert.equal([...f.mock.state.channels.values()][0].status,0);
  assert.equal(f.mock.state.updateCalls,2);
  assert.equal(f.system.store.db.prepare('SELECT COUNT(*) AS count FROM operation_observations').get().count,3);
});

test('post-send ambiguity reconciles without repeating create',async(t)=>{
  const f=await fixture(t);
  f.mock.state.ambiguousNextCreate=true;
  const prepared=await prepareProvision(f,{desiredEnabled:false});
  const unknown=await applyCredential(f,prepared);
  assert.equal(unknown.state,'OUTCOME_UNKNOWN');
  assert.equal(f.mock.state.createCalls,1);
  const reconciliation=f.system.store.listJobs().find(job=>job.kind==='RECONCILIATION');
  assert.equal(reconciliation.state,'READY');
  await f.system.executor.drainOnce(Date.now()+120_000);
  assert.equal(f.system.service.operation(prepared.operation.id).state,'SUCCEEDED');
  assert.equal(f.mock.state.createCalls,1);
  assert.equal(f.system.store.listObservations(prepared.operation.id).at(-1).source,'newapi-reconciliation');
});

test('pre-send adapter failure is FAILED_SAFE and does not enqueue reconciliation',async(t)=>{
  const f=await fixture(t);
  const prepared=await prepareProvision(f,{desiredEnabled:false});
  f.system.targets.close();
  const failed=await applyCredential(f,prepared);
  assert.equal(failed.state,'FAILED_SAFE');
  assert.equal(f.mock.state.createCalls,0);
  assert.equal(f.system.store.listJobs().some(job=>job.kind==='RECONCILIATION'),false);
  assert.equal(f.system.store.listObservations(prepared.operation.id).length,0);
});

test('restart converts an expired credential dispatch lease to one reconciliation job',async(t)=>{
  const f=await fixture(t);
  const prepared=await prepareProvision(f,{desiredEnabled:false});
  const operation=f.system.store.operationExecutionContext(prepared.operation.id);
  const plan=JSON.parse(operation.plan_json);
  const execution=f.system.executor.createExecutionMember(operation,operation,plan,'test-fingerprint');
  f.system.store.db.prepare('UPDATE jobs SET leased_until=0 WHERE id=?').run(execution.job.id);
  assert.equal(f.system.store.completeJob({id:execution.job.id,workerId:execution.job.lease_owner,generation:execution.job.lease_generation+1,state:'SUCCEEDED'}),false);
  await f.system.stop();

  const port=await freePort(),authRoot=randomBytes(32),fingerprintKey=randomBytes(32),loginRateLimitKey=randomBytes(32);
  const restarted=await startSystem({version:1,host:'127.0.0.1',port,origin:`http://127.0.0.1:${port}`,production:false,tlsTermination:'none',trustProxyHeaders:false,sessionCookieSecure:false,databasePath:f.databasePath,webRoot:join(process.cwd(),'src','web'),targetConfigPath:join(f.root,'targets.json'),authRoot,fingerprintKey,loginRateLimitKey,workerIntervalMs:60_000,workerLeaseMs:60_000,reconciliationDelayMs:60_000});
  try{
    assert.equal(restarted.service.operation(prepared.operation.id).state,'OUTCOME_UNKNOWN');
    restarted.executor.recoverPendingOperations();
    restarted.executor.recoverPendingOperations();
    const reconciliationJobs=restarted.store.listJobs().filter(job=>job.operationId===prepared.operation.id&&job.kind==='RECONCILIATION');
    assert.equal(reconciliationJobs.length,1);
    await restarted.executor.drainOnce(Date.now()+120_000);
    assert.equal(restarted.service.operation(prepared.operation.id).state,'FAILED_SAFE');
    assert.equal(f.mock.state.createCalls,0);
  }finally{
    await restarted.stop();authRoot.fill(0);fingerprintKey.fill(0);loginRateLimitKey.fill(0);
  }
});

const crashBoundaries=[
  {point:EXECUTION_FAULT_POINTS.BEFORE_DURABLE_DISPATCH,expectedCalls:0,expectedState:'AWAITING_SECRET',recovery:false},
  {point:EXECUTION_FAULT_POINTS.AFTER_DURABLE_DISPATCH,expectedCalls:0,expectedState:'FAILED_SAFE',recovery:true},
  {point:EXECUTION_FAULT_POINTS.AFTER_UPSTREAM_COMMIT,expectedCalls:1,expectedState:'SUCCEEDED',recovery:true},
  {point:EXECUTION_FAULT_POINTS.AFTER_LOCAL_COMMIT,expectedCalls:1,expectedState:'SUCCEEDED',recovery:false},
];

for(const scenario of crashBoundaries)test(`create crash at ${scenario.point} never replays external mutation`,async(t)=>{
  const f=await fixture(t),fault=singleExecutionFault(scenario.point,'CREATE');
  const prepared=await prepareProvision(f,{desiredEnabled:false});
  f.system.executor.faultInjector=fault.inject;
  const response=await fetch(`${f.url}/api/v1/operations/${prepared.operation.id}/apply`,{method:'POST',headers:{...headers(f,prepared.requesterAuth,prepared.operation.version),'content-type':'application/octet-stream','x-reauth-ticket':prepared.applyTicket},body:PROVIDER_CANARY});
  assert.equal(response.status,500);
  await response.arrayBuffer();
  assert.equal(fault.hits(),1);
  assert.equal(f.mock.state.createCalls,scenario.expectedCalls);
  if(scenario.recovery)f.system.store.db.prepare("UPDATE jobs SET leased_until=0 WHERE operation_id=? AND state='LEASED'").run(prepared.operation.id);
  await f.system.stop();
  const restarted=await restartExecutionSystem(f);
  try{
    if(scenario.recovery)await restarted.system.executor.drainOnce(Date.now()+120_000);
    assert.equal(restarted.system.service.operation(prepared.operation.id).state,scenario.expectedState);
    assert.equal(f.mock.state.createCalls,scenario.expectedCalls);
    const jobs=restarted.system.store.listJobs().filter((job)=>job.operationId===prepared.operation.id);
    assert.equal(jobs.filter((job)=>job.kind==='OPERATION_EXECUTION').length,scenario.point===EXECUTION_FAULT_POINTS.BEFORE_DURABLE_DISPATCH?0:1);
    assert.equal(jobs.filter((job)=>job.kind==='RECONCILIATION').length,scenario.recovery?1:0);
    if(scenario.recovery)assert.ok(restarted.system.store.listAudit(100).some((event)=>event.operationId===prepared.operation.id&&event.action==='EXPIRED_DISPATCH_LEASE_REQUIRES_OBSERVATION'));
  }finally{await restarted.close();}
});

for(const mutation of ['ENABLE','DISABLE'])for(const scenario of crashBoundaries)test(`${mutation.toLowerCase()} crash at ${scenario.point} performs at most one external mutation`,async(t)=>{
  const f=await fixture(t);
  const provision=await prepareProvision(f,{desiredEnabled:mutation==='DISABLE'});
  assert.equal((await applyCredential(f,provision)).state,'SUCCEEDED');
  const member=f.system.store.listMembers()[0],baseline=f.mock.state.updateCalls;
  const operationId=await prepareStateMutation(f,`${mutation}_MEMBER`,member.id);
  const fault=singleExecutionFault(scenario.point,mutation);
  f.system.executor.faultInjector=fault.inject;
  await assert.rejects(f.system.executor.drainOnce(Date.now()+120_000),/simulated execution crash/);
  assert.equal(fault.hits(),1);
  const expectedDelta=scenario.point===EXECUTION_FAULT_POINTS.AFTER_UPSTREAM_COMMIT||scenario.point===EXECUTION_FAULT_POINTS.AFTER_LOCAL_COMMIT?1:0;
  assert.equal(f.mock.state.updateCalls-baseline,expectedDelta);
  if(scenario.point!==EXECUTION_FAULT_POINTS.AFTER_LOCAL_COMMIT)f.system.store.db.prepare("UPDATE jobs SET leased_until=0 WHERE operation_id=? AND state='LEASED'").run(operationId);
  await f.system.stop();
  const restarted=await restartExecutionSystem(f);
  try{
    if(scenario.point!==EXECUTION_FAULT_POINTS.AFTER_LOCAL_COMMIT)await restarted.system.executor.drainOnce(Date.now()+120_000);
    assert.equal(restarted.system.service.operation(operationId).state,expectedDelta===1?'SUCCEEDED':'FAILED_SAFE');
    assert.equal(f.mock.state.updateCalls-baseline,expectedDelta);
    assert.equal(f.mock.state.createCalls,1);
    const jobs=restarted.system.store.listJobs().filter((job)=>job.operationId===operationId);
    assert.equal(jobs.filter((job)=>job.kind==='OPERATION_EXECUTION').length,1);
    assert.equal(jobs.filter((job)=>job.kind==='RECONCILIATION').length,scenario.point===EXECUTION_FAULT_POINTS.AFTER_LOCAL_COMMIT?0:1);
    if(scenario.point!==EXECUTION_FAULT_POINTS.AFTER_LOCAL_COMMIT)assert.ok(restarted.system.store.listAudit(100).some((event)=>event.operationId===operationId&&event.action==='EXPIRED_DISPATCH_LEASE_REQUIRES_OBSERVATION'));
  }finally{await restarted.close();}
});


test('transient reconciliation failure stays unknown and can be explicitly requeued',async(t)=>{
  const f=await fixture(t);
  f.mock.state.ambiguousNextCreate=true;
  const prepared=await prepareProvision(f,{desiredEnabled:false});
  const unknown=await applyCredential(f,prepared);
  assert.equal(unknown.state,'OUTCOME_UNKNOWN');
  await f.closeMock();
  await f.system.executor.drainOnce(Date.now()+120_000);
  const deferred=f.system.service.operation(prepared.operation.id);
  assert.equal(deferred.state,'OUTCOME_UNKNOWN');
  const dead=f.system.store.listJobs().find((job)=>job.operationId===prepared.operation.id&&job.kind==='RECONCILIATION');
  assert.equal(dead.state,'DEAD');
  f.system.service.requestReconciliation({user:f.requester,id:prepared.operation.id,version:deferred.version});
  const requeued=f.system.store.listJobs().find((job)=>job.id===dead.id);
  assert.equal(requeued.state,'READY');
  assert.equal(requeued.attempts,0);
  assert.ok(f.system.store.listAudit(100).some((event)=>event.action==='OPERATION_RECONCILIATION_DEFERRED'));
});

test('expired credential-free dispatch becomes observation-only and never replays enable',async(t)=>{
  const f=await fixture(t);
  const prepared=await prepareProvision(f,{desiredEnabled:false});
  await applyCredential(f,prepared);
  const provisioned=f.system.service.operation(prepared.operation.id);
  const planned=f.system.service.createOperation({user:f.requester,input:{type:'ENABLE_MEMBER',memberId:provisioned.member_id,reason:'observe ambiguous enable'},idempotencyKey:randomUUID()});
  const submitted=f.system.service.submit({user:f.requester,id:planned.id,version:planned.version});
  const approved=f.system.service.approve({user:f.approver,id:planned.id,version:submitted.version,decision:'APPROVED'});
  await f.system.service.beginApply({user:f.requester,id:planned.id,version:approved.version});
  const now=Date.now()+1;
  const leased=f.system.store.leaseNextJob({workerId:'worker:crashed',writerEpoch:1,now,leaseMs:1});
  assert.equal(leased.operation_id,planned.id);
  f.system.store.db.prepare("UPDATE operations SET state='DISPATCHING',stage='EXTERNAL_DISPATCH' WHERE id=? AND state='READY'").run(planned.id);
  f.system.store.db.prepare('UPDATE jobs SET leased_until=? WHERE id=?').run(now-1,leased.id);
  f.system.executor.recoverExpiredLeases(now);
  assert.equal(f.system.service.operation(planned.id).state,'OUTCOME_UNKNOWN');
  const recovered=f.system.store.listJobs().find((job)=>job.id===leased.id);
  assert.equal(recovered.state,'DEAD');
  assert.equal(f.mock.state.updateCalls,0);
  await f.system.executor.drainOnce(now+120_000);
  assert.equal(f.system.service.operation(planned.id).state,'FAILED_SAFE');
  assert.equal(f.mock.state.updateCalls,0);
  assert.equal(f.system.store.listObservations(planned.id).at(-1).source,'newapi-reconciliation-no-effect');
  assert.ok(f.system.store.listAudit(100).some((event)=>event.operationId===planned.id&&event.action==='EXPIRED_DISPATCH_LEASE_REQUIRES_OBSERVATION'));
});

test('changed pool preconditions block apply before job or NewAPI dispatch',async(t)=>{
  const f=await fixture(t);
  const planned=f.system.service.createOperation({user:f.requester,input:{type:'PROVISION_MEMBER',poolId:'pool-a',reason:'stale plan',policy:{provider:'openai',weight:10,allowedModels:['gpt-test'],desiredEnabled:false}},idempotencyKey:randomUUID()});
  const submitted=f.system.service.submit({user:f.requester,id:planned.id,version:planned.version});
  const approved=f.system.service.approve({user:f.approver,id:planned.id,version:submitted.version,decision:'APPROVED'});
  f.system.store.db.prepare('UPDATE pools SET version=version+1,updated_at=? WHERE id=?').run(Date.now(),'pool-a');
  await assert.rejects(f.system.service.beginApply({user:f.requester,id:planned.id,version:approved.version}),{code:'PRECONDITION_CHANGED'});
  assert.equal(f.system.service.operation(planned.id).state,'APPROVED');
  assert.equal(f.system.store.listJobs().some(job=>job.operationId===planned.id),false);
  assert.equal(f.mock.state.createCalls,0);
});

test('reconciliation conflict requires manual intervention and locks target writes',async(t)=>{
  const f=await fixture(t);
  f.mock.state.ambiguousNextCreate=true;
  const prepared=await prepareProvision(f,{desiredEnabled:false});
  const failed=await applyCredential(f,prepared);
  assert.equal(failed.state,'OUTCOME_UNKNOWN');
  const channel=[...f.mock.state.channels.values()][0];
  channel.provider='conflicting-provider';
  await f.system.executor.drainOnce(Date.now()+120_000);
  assert.equal(f.system.service.operation(prepared.operation.id).state,'MANUAL_INTERVENTION');
  assert.equal(f.system.store.listInstances()[0].writesLockedReason,'OPERATION_RECONCILIATION_CONFLICT');
  assert.equal(f.system.store.listAlerts().some(alert=>alert.summaryCode==='RECONCILIATION_CONFLICT'),true);

  assert.throws(()=>f.system.service.createOperation({user:f.requester,input:{type:'PROVISION_MEMBER',poolId:'pool-a',reason:'must remain locked',policy:{provider:'openai',weight:10,allowedModels:['gpt-test'],desiredEnabled:false}},idempotencyKey:randomUUID()}),{code:'CAPABILITY_UNAVAILABLE'});
});

test('freeze blocks planning, worker drain, and adapter mutation before network I/O',async(t)=>{
  const f=await fixture(t);
  const frozen=f.system.store.freezeWriter({actorId:f.requester.id,reasonCode:'TEST_FREEZE'});
  assert.equal(frozen.mode,'FROZEN');
  assert.match(frozen.frozenTargetFingerprint,/^[0-9a-f]{64}$/);
  assert.throws(()=>f.system.service.createOperation({user:f.requester,input:{type:'PROVISION_MEMBER',poolId:'pool-a',reason:'blocked while frozen',policy:{provider:'openai',weight:10,allowedModels:['gpt-test'],desiredEnabled:false}},idempotencyKey:randomUUID()}),{code:'OPERATIONAL_MODE_BLOCKED'});
  assert.equal(await f.system.executor.drainOnce(Date.now()+1),null);
  const target=f.system.targets.get('instance-a');
  await assert.rejects(target.adapter.setChannelEnabled({channelId:'never-dispatch',enabled:true,values:{},expectedProjection:{name:'blocked',provider:'openai',weight:1,models:['gpt-test'],group:'team-a'},writerEpoch:1}),{code:'OPERATIONAL_MODE_BLOCKED'});
  assert.equal(f.mock.state.updateCalls,0);
});

test('activation requires post-freeze target observation and fences the stale source epoch',async(t)=>{
  const f=await fixture(t);
  const frozen=f.system.store.freezeWriter({actorId:f.requester.id,reasonCode:'CUTOVER_FREEZE'});
  assert.throws(()=>f.system.store.activateWriter({actorId:f.requester.id,reasonCode:'CUTOVER_ACTIVATE',expectedEpoch:1,expectedTargetFingerprint:frozen.frozenTargetFingerprint}),{code:'TARGET_REOBSERVATION_REQUIRED'});
  const target=f.system.targets.get('instance-a');
  await target.adapter.status();
  f.system.store.recordTargetObservation({instanceId:target.id,targetKey:target.targetKey,capabilityHash:target.capabilityHash,observedAt:frozen.frozenAt+1});
  const active=f.system.store.activateWriter({actorId:f.requester.id,reasonCode:'CUTOVER_ACTIVATE',expectedEpoch:1,expectedTargetFingerprint:frozen.frozenTargetFingerprint,now:frozen.frozenAt+2});
  assert.equal(active.mode,'ACTIVE');
  assert.equal(active.writerEpoch,2);
  const before=f.mock.state.updateCalls;
  await assert.rejects(target.adapter.setChannelEnabled({channelId:'stale-source',enabled:true,values:{},expectedProjection:{name:'blocked',provider:'openai',weight:1,models:['gpt-test'],group:'team-a'},writerEpoch:1}),{code:'STALE_WRITER_EPOCH'});
  assert.equal(f.mock.state.updateCalls,before);
  assert.throws(()=>f.system.service.createOperation({user:f.requester,input:{type:'PROVISION_MEMBER',poolId:'pool-a',reason:'stale source plan',policy:{provider:'openai',weight:10,allowedModels:['gpt-test'],desiredEnabled:false}},idempotencyKey:randomUUID()}),{code:'STALE_WRITER_EPOCH'});
});

test('freeze waits for a mutation lease and expired dispatch converges to observation-only evidence',async(t)=>{
  const f=await fixture(t);
  const provision=await prepareProvision(f,{desiredEnabled:false});
  await applyCredential(f,provision);
  const member=f.system.store.listMembers()[0];
  const operationId=await prepareStateMutation(f,'ENABLE_MEMBER',member.id);
  const now=Date.now()+120_000;
  const leased=f.system.store.leaseNextJob({workerId:'worker:freeze-crash',writerEpoch:1,now,leaseMs:1});
  assert.equal(leased.operation_id,operationId);
  assert.throws(()=>f.system.store.freezeWriter({actorId:f.requester.id,reasonCode:'DRAIN_FREEZE',now}),{code:'MUTATION_WORK_ACTIVE'});
  assert.equal(f.system.store.operationalState().mode,'FREEZING');
  f.system.executor.recoverExpiredLeases(now+2);
  assert.equal(f.system.service.operation(operationId).state,'OUTCOME_UNKNOWN');
  const frozen=f.system.store.freezeWriter({actorId:f.requester.id,reasonCode:'DRAIN_FREEZE',now:now+3});
  assert.equal(frozen.mode,'FROZEN');
  assert.equal(f.mock.state.updateCalls,0);
  const reconciliation=f.system.store.listJobs().find((job)=>job.operationId===operationId&&job.kind==='RECONCILIATION');
  assert.equal(reconciliation.state,'READY');
  assert.equal(await f.system.executor.drainOnce(now+4),null);
  assert.equal(f.system.store.listJobs().find((job)=>job.id===reconciliation.id).state,'READY');
});

test('approved operation rejects a same-id baseUrl swap before dispatch',async(t)=>{
  const f=await fixture(t);
  const provision=await prepareProvision(f,{desiredEnabled:false});
  await applyCredential(f,provision);
  const member=f.system.store.listMembers()[0];
  const operationId=await prepareStateMutation(f,'ENABLE_MEMBER',member.id);
  const original=f.system.targets.get('instance-a');
  const alternate=await alternateTarget(f,t);
  assert.equal(alternate.target.id,original.id);
  assert.notEqual(alternate.target.targetKey,original.targetKey);
  f.system.store.upsertInstance(alternate.target);
  const primaryUpdates=f.mock.state.updateCalls,alternateUpdates=alternate.mock.state.updateCalls;
  await f.system.executor.drainOnce(Date.now()+120_000);
  const operation=f.system.service.operation(operationId);
  assert.equal(operation.state,'FAILED_SAFE');
  assert.equal(operation.stage,'PRECONDITION_REJECTED');
  assert.equal(f.mock.state.updateCalls,primaryUpdates);
  assert.equal(alternate.mock.state.updateCalls,alternateUpdates);
});

test('post-freeze observation rejects a same-id baseUrl swap',async(t)=>{
  const f=await fixture(t);
  const original=f.system.targets.get('instance-a');
  const frozen=f.system.store.freezeWriter({actorId:f.requester.id,reasonCode:'CUTOVER_FREEZE'});
  const alternate=await alternateTarget(f,t);
  assert.equal(alternate.target.id,original.id);
  assert.equal(alternate.target.capabilityHash,original.capabilityHash);
  assert.notEqual(alternate.target.targetKey,original.targetKey);
  await alternate.target.adapter.status();
  assert.throws(()=>f.system.store.recordTargetObservation({instanceId:alternate.target.id,targetKey:alternate.target.targetKey,capabilityHash:alternate.target.capabilityHash,observedAt:frozen.frozenAt+1}),{code:'TARGET_REOBSERVATION_FAILED'});
  assert.equal(f.system.store.listInstances()[0].lastObservedAt,null);
  assert.throws(()=>f.system.store.activateWriter({actorId:f.requester.id,reasonCode:'CUTOVER_ACTIVATE',expectedEpoch:1,expectedTargetFingerprint:frozen.frozenTargetFingerprint,now:frozen.frozenAt+2}),{code:'TARGET_REOBSERVATION_REQUIRED'});
  assert.equal(alternate.mock.state.updateCalls,0);
});

test('freeze winning the lease race prevents mutation leasing atomically',async(t)=>{
  const f=await fixture(t);
  const provision=await prepareProvision(f,{desiredEnabled:false});
  await applyCredential(f,provision);
  const operationId=await prepareStateMutation(f,'ENABLE_MEMBER',f.system.store.listMembers()[0].id);
  const before=f.mock.state.updateCalls;
  const frozen=f.system.store.freezeWriter({actorId:f.requester.id,reasonCode:'DRAIN_FREEZE'});
  assert.equal(frozen.mode,'FROZEN');
  assert.equal(f.system.store.leaseNextJob({workerId:'worker:after-freeze',writerEpoch:1,now:Date.now()+120_000,leaseMs:1_000}),null);
  assert.equal(f.system.service.operation(operationId).state,'READY');
  assert.equal(f.system.store.listJobs().find((job)=>job.operationId===operationId).state,'READY');
  assert.equal(f.mock.state.updateCalls,before);
});

test('a live reconciliation lease wins the race and blocks freeze quiescence',async(t)=>{
  const f=await fixture(t);
  f.mock.state.ambiguousNextCreate=true;
  const prepared=await prepareProvision(f,{desiredEnabled:false});
  const unknown=await applyCredential(f,prepared);
  assert.equal(unknown.state,'OUTCOME_UNKNOWN');
  const now=Date.now()+120_000;
  const leased=f.system.store.leaseNextJob({workerId:'worker:reconciliation-race',writerEpoch:1,now,leaseMs:60_000});
  assert.equal(leased.kind,'RECONCILIATION');
  assert.equal(leased.writer_epoch,1);
  assert.throws(()=>f.system.store.freezeWriter({actorId:f.requester.id,reasonCode:'DRAIN_FREEZE',now}),{code:'MUTATION_WORK_ACTIVE'});
  assert.equal(f.system.store.operationalState().mode,'FREEZING');
  assert.equal(f.system.store.completeJob({id:leased.id,workerId:leased.lease_owner,generation:leased.lease_generation,state:'DEAD',errorClass:'OUTCOME_UNKNOWN',now:now+1}),true);
  assert.equal(f.system.store.freezeWriter({actorId:f.requester.id,reasonCode:'DRAIN_FREEZE',now:now+2}).mode,'FROZEN');
  assert.equal(f.mock.state.createCalls,1);
});

test('new writer startup fails old-epoch READY intent safe without replay or abort',async(t)=>{
  const f=await fixture(t);
  const provision=await prepareProvision(f,{desiredEnabled:false});
  await applyCredential(f,provision);
  const operationId=await prepareStateMutation(f,'ENABLE_MEMBER',f.system.store.listMembers()[0].id);
  const before=f.mock.state.updateCalls;
  const {active}=await activateNextWriter(f);
  assert.equal(active.writerEpoch,2);
  await f.system.stop();
  const restarted=await restartExecutionSystem(f,{writerEpoch:2});
  try{
    const operation=restarted.system.service.operation(operationId);
    assert.equal(operation.state,'FAILED_SAFE');
    assert.equal(operation.stage,'STALE_WRITER_EPOCH');
    const job=restarted.system.store.listJobs().find((candidate)=>candidate.operationId===operationId&&candidate.kind==='OPERATION_EXECUTION');
    assert.equal(job.state,'DEAD');
    assert.equal(job.writerEpoch,1);
    assert.equal(job.lastErrorClass,'STALE_WRITER_EPOCH');
    assert.ok(restarted.system.store.listAudit(100).some((event)=>event.operationId===operationId&&event.action==='STALE_READY_INTENT_FAILED_SAFE'));
    await restarted.system.executor.drainOnce(Date.now()+120_000);
    assert.equal(f.mock.state.updateCalls,before);
  }finally{await restarted.close();}
});

test('new writer startup re-fences stale OUTCOME_UNKNOWN reconciliation as observation-only',async(t)=>{
  const f=await fixture(t);
  const provision=await prepareProvision(f,{desiredEnabled:false});
  await applyCredential(f,provision);
  const operationId=await prepareStateMutation(f,'ENABLE_MEMBER',f.system.store.listMembers()[0].id);
  const before=f.mock.state.updateCalls,now=Date.now()+120_000;
  const leased=f.system.store.leaseNextJob({workerId:'worker:old-epoch-unknown',writerEpoch:1,now,leaseMs:1});
  assert.equal(leased.operation_id,operationId);
  f.system.store.db.prepare("UPDATE operations SET state='DISPATCHING',stage='EXTERNAL_DISPATCH' WHERE id=? AND state='READY'").run(operationId);
  f.system.store.db.prepare('UPDATE jobs SET leased_until=? WHERE id=?').run(now-1,leased.id);
  f.system.executor.recoverExpiredLeases(now);
  assert.equal(f.system.service.operation(operationId).state,'OUTCOME_UNKNOWN');
  const oldReconciliation=f.system.store.listJobs().find((job)=>job.operationId===operationId&&job.kind==='RECONCILIATION');
  assert.equal(oldReconciliation.writerEpoch,1);
  f.system.store.db.prepare("UPDATE jobs SET state='DEAD',writer_epoch=NULL,last_error_class='OUTCOME_UNKNOWN' WHERE id=?").run(oldReconciliation.id);
  const legacyReconciliation=f.system.store.listJobs().find((job)=>job.id===oldReconciliation.id);
  assert.equal(legacyReconciliation.state,'DEAD');
  assert.equal(legacyReconciliation.writerEpoch,null);
  await activateNextWriter(f,now+1);
  await f.system.stop();
  const restarted=await restartExecutionSystem(f,{writerEpoch:2});
  try{
    const recovered=restarted.system.store.listJobs().find((job)=>job.id===oldReconciliation.id);
    assert.ok(['READY','LEASED','SUCCEEDED'].includes(recovered.state));
    assert.equal(recovered.writerEpoch,2);
    assert.ok(recovered.attempts===0||recovered.attempts===1);
    for(let attempt=0;attempt<100&&['OUTCOME_UNKNOWN','RECONCILING'].includes(restarted.system.service.operation(operationId).state);attempt+=1){
      await restarted.system.executor.drainOnce(Date.now()+120_000);
      await new Promise((resolve)=>setTimeout(resolve,10));
    }
    assert.equal(restarted.system.service.operation(operationId).state,'FAILED_SAFE');
    assert.equal(f.mock.state.updateCalls,before);
    assert.equal(restarted.system.store.listObservations(operationId).at(-1).source,'newapi-reconciliation-no-effect');
  }finally{await restarted.close();}
});

const operationFailures=[
  {name:'destination policy denial',options:{denyDestination:true},state:'FAILED_SAFE',failureClass:'CAPABILITY_DISABLED',noTargetRequest:true},
  {name:'authentication rejection',failure:{status:401},state:'FAILED_SAFE',failureClass:'AUTHENTICATION'},
  {name:'rate limit',failure:{status:429,retryAfter:'2'},state:'FAILED_SAFE',failureClass:'RATE_LIMITED'},
  {name:'channel validation rejection',failure:{status:422},state:'FAILED_SAFE',failureClass:'CHANNEL_FAILURE'},
  {name:'upstream unavailable',failure:{status:503},state:'OUTCOME_UNKNOWN',failureClass:'UPSTREAM_UNAVAILABLE'},
  {name:'invalid JSON after commit',failure:{raw:'{',commit:true},state:'OUTCOME_UNKNOWN',failureClass:'INCOMPATIBLE_RESPONSE'},
  {name:'oversized response after commit',failure:{oversized:256,commit:true},state:'OUTCOME_UNKNOWN',failureClass:'INCOMPATIBLE_RESPONSE'},
  {name:'timeout after commit',failure:{delayMs:150,commit:true},state:'OUTCOME_UNKNOWN',failureClass:'UPSTREAM_UNAVAILABLE'},
];

for(const scenario of operationFailures)test(`operation exposes safe audit evidence for ${scenario.name}`,async(t)=>{
  const f=await fixture(t,{clientLimits:{timeoutMs:50,requestBytes:1024,responseBytes:64},...scenario.options});
  if(scenario.failure)f.mock.state.nextCreateFailure=scenario.failure;
  const prepared=await prepareProvision(f,{desiredEnabled:false});
  const result=await applyCredential(f,prepared);
  assert.equal(result.state,scenario.state);
  if(scenario.noTargetRequest)assert.equal(f.mock.state.requests.length,0);
  const action=scenario.state==='FAILED_SAFE'?'OPERATION_FAILED_SAFE':'OPERATION_OUTCOME_UNKNOWN';
  const audit=f.system.store.listAudit(100).find((entry)=>entry.operationId===prepared.operation.id&&entry.action===action);
  assert.ok(audit);
  assert.equal(audit.outcome,scenario.state);
  assert.equal(audit.details.failureClass,scenario.failureClass);
  assert.deepEqual(Object.keys(audit.details).sort(),['failureClass','memberId','requestBytesSent']);
  const job=f.system.store.listJobs().find((candidate)=>candidate.operationId===prepared.operation.id&&candidate.kind==='OPERATION_EXECUTION');
  assert.equal(job.state,'DEAD');
  assert.equal(job.lastErrorClass,scenario.failureClass);
  const reconciliation=f.system.store.listJobs().filter((candidate)=>candidate.operationId===prepared.operation.id&&candidate.kind==='RECONCILIATION');
  assert.equal(reconciliation.length,scenario.state==='OUTCOME_UNKNOWN'?1:0);
});

test('apply reauthentication ticket is single-use',async(t)=>{
  const f=await fixture(t);
  const prepared=await prepareProvision(f,{desiredEnabled:false});
  const first=await applyCredential(f,prepared);
  assert.equal(first.state,'SUCCEEDED');
  const replay=await fetch(`${f.url}/api/v1/operations/${prepared.operation.id}/apply`,{method:'POST',headers:{...headers(f,prepared.requesterAuth,prepared.operation.version),'content-type':'application/octet-stream','x-reauth-ticket':prepared.applyTicket},body:PROVIDER_CANARY});
  assert.equal(replay.status,403);
  assert.equal((await replay.json()).code,'REAUTH_INVALID');
  assert.equal(f.mock.state.createCalls,1);
});

test('expired apply reauthentication ticket cannot dispatch',async(t)=>{
  const clock={value:Date.now(),now(){return this.value;}},f=await fixture(t,{reauthMs:1_000,clock});
  const prepared=await prepareProvision(f,{desiredEnabled:false});
  clock.value+=1_001;
  const response=await fetch(`${f.url}/api/v1/operations/${prepared.operation.id}/apply`,{method:'POST',headers:{...headers(f,prepared.requesterAuth,prepared.operation.version),'content-type':'application/octet-stream','x-reauth-ticket':prepared.applyTicket},body:PROVIDER_CANARY});
  assert.equal(response.status,403);
  assert.equal((await response.json()).code,'REAUTH_INVALID');
  assert.equal(f.system.service.operation(prepared.operation.id).state,'AWAITING_SECRET');
  assert.equal(f.mock.state.createCalls,0);
});
