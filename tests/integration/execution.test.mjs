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
  const authRoot=randomBytes(32),fingerprintKey=randomBytes(32);
  const system=await startSystem({
    host:'127.0.0.1',port,origin:`http://127.0.0.1:${port}`,production:false,tlsTermination:'none',trustProxyHeaders:false,sessionCookieSecure:false,
    databasePath,webRoot:join(process.cwd(),'src','web'),targetConfigPath:targetPath,authRoot,fingerprintKey,workerIntervalMs:60_000,reconciliationDelayMs:60_000,...runtimeOverrides,
  });
  const requester=await system.service.createUser({username:'requester',displayName:'Requester',password:'requester test password',roles:['REQUESTER','OPERATOR']});
  const approver=await system.service.createUser({username:'approver',displayName:'Approver',password:'approver test password',roles:['APPROVER']});
  const now=Date.now();
  system.store.db.prepare("INSERT INTO pools(id,instance_id,name,target_group,status,policy_json,created_at,updated_at) VALUES('pool-a','instance-a','Pool A','team-a','ACTIVE','{}',?,?)").run(now,now);
  t.after(async()=>{await system.stop();await closeMock();authRoot.fill(0);fingerprintKey.fill(0);await rm(root,{recursive:true,force:true});});
  return {root,mock,closeMock,system,requester,approver,url:`http://127.0.0.1:${port}`,origin:`http://127.0.0.1:${port}`,databasePath};
}

async function login(f,user,password) {
  const code=f.system.service.enrollment(user.id).currentCode;
  const response=await fetch(`${f.url}/api/v1/auth/login`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({username:user.username,password,totp:code})});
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

  const port=await freePort(),authRoot=randomBytes(32),fingerprintKey=randomBytes(32);
  const restarted=await startSystem({host:'127.0.0.1',port,origin:`http://127.0.0.1:${port}`,production:false,tlsTermination:'none',trustProxyHeaders:false,sessionCookieSecure:false,databasePath:f.databasePath,webRoot:join(process.cwd(),'src','web'),targetConfigPath:join(f.root,'targets.json'),authRoot,fingerprintKey,workerIntervalMs:60_000,reconciliationDelayMs:60_000});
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
    await restarted.stop();authRoot.fill(0);fingerprintKey.fill(0);
  }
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

test('expired credential-free lease receives one bounded safe retry',async(t)=>{
  const f=await fixture(t);
  const prepared=await prepareProvision(f,{desiredEnabled:false});
  await applyCredential(f,prepared);
  const provisioned=f.system.service.operation(prepared.operation.id);
  const planned=f.system.service.createOperation({user:f.requester,input:{type:'ENABLE_MEMBER',memberId:provisioned.member_id,reason:'recover idempotent enable'},idempotencyKey:randomUUID()});
  const submitted=f.system.service.submit({user:f.requester,id:planned.id,version:planned.version});
  const approved=f.system.service.approve({user:f.approver,id:planned.id,version:submitted.version,decision:'APPROVED'});
  await f.system.service.beginApply({user:f.requester,id:planned.id,version:approved.version});
  const now=Date.now()+1;
  const leased=f.system.store.leaseNextJob({workerId:'worker:crashed',now,leaseMs:1});
  assert.equal(leased.operation_id,planned.id);
  f.system.store.db.prepare("UPDATE operations SET state='DISPATCHING',stage='EXTERNAL_DISPATCH' WHERE id=? AND state='READY'").run(planned.id);
  f.system.store.db.prepare('UPDATE jobs SET leased_until=? WHERE id=?').run(now-1,leased.id);
  f.system.executor.recoverExpiredLeases(now);
  assert.equal(f.system.service.operation(planned.id).state,'READY');
  const recovered=f.system.store.listJobs().find((job)=>job.id===leased.id);
  assert.equal(recovered.state,'READY');
  assert.equal(recovered.maxAttempts,2);
  await f.system.executor.drainOnce(now);
  assert.equal(f.system.service.operation(planned.id).state,'SUCCEEDED');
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
