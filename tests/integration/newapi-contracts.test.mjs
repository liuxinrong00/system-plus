import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compileTargetPolicy } from '../../src/newapi/address-policy.mjs';
import { createNewApiAdapter } from '../../src/newapi/adapter.mjs';
import { createNewApiHttpClient } from '../../src/newapi/client.mjs';
import { compileCapabilityProfile } from '../../src/newapi/profile.mjs';
import { createTargetRegistry } from '../../src/newapi/runtime.mjs';
import { startMockNewApi, testCapabilityProfile } from '../helpers/newapi.mjs';

const ADMIN_TOKEN='newapi-contract-admin-canary';
const PROVIDER_KEY='newapi-contract-provider-canary';
const lookupLoopback=async()=>[{address:'127.0.0.1',family:4}];

async function listen(server) {
  await new Promise((resolve)=>server.listen(0,'127.0.0.1',resolve));
  return server.address().port;
}

function policy(baseUrl) {
  return compileTargetPolicy({baseUrl,testMode:true,allowHttpInTest:baseUrl.startsWith('http:'),allowNonPublicInTest:false,allowedAddresses:['127.0.0.1'],allowedCidrs:[]});
}

function clientFor(baseUrl,options={}) {
  return createNewApiHttpClient({policy:policy(baseUrl),adminToken:ADMIN_TOKEN,adminUserId:'42',lookup:lookupLoopback,limits:options.limits,tlsCa:options.tlsCa});
}

function expected(overrides={}) {
  return {name:'contract-channel',provider:'openai',weight:10,models:['gpt-contract'],group:'team-a',...overrides};
}

test('closed adapter creates updates enables and disables with verified projections',async(t)=>{
  const mock=await startMockNewApi();
  t.after(mock.close);
  const client=clientFor(mock.baseUrl.replace('127.0.0.1','newapi.test'));
  const adapter=createNewApiAdapter({client,profile:compileCapabilityProfile(testCapabilityProfile())});
  t.after(()=>adapter.close());

  const created=await adapter.createDisabledChannel({values:{...expected(),key:PROVIDER_KEY},expectedProjection:expected()});
  assert.equal(created.observed.status,0);
  assert.equal(created.comparison.matches,true);

  const next=expected({name:'contract-channel-updated',weight:20,models:['gpt-contract-v2']});
  const updated=await adapter.updateChannel({channelId:created.channelId,values:{name:next.name,provider:next.provider,weight:next.weight,models:next.models,group:next.group},expectedProjection:{...next,status:0}});
  assert.equal(updated.comparison.matches,true);
  assert.equal(updated.observed.weight,20);

  const enabled=await adapter.setChannelEnabled({channelId:created.channelId,enabled:true,values:{},expectedProjection:next});
  assert.equal(enabled.observed.status,1);
  const disabled=await adapter.setChannelEnabled({channelId:created.channelId,enabled:false,values:{},expectedProjection:next});
  assert.equal(disabled.observed.status,0);
  assert.equal(mock.state.createCalls,1);
  assert.equal(mock.state.updateCalls,3);
  assert.ok(mock.state.requests.every((request)=>request.host===new URL(mock.baseUrl.replace('127.0.0.1','newapi.test')).host));
  assert.ok(mock.state.requests.every((request)=>request.authorization===`Bearer ${ADMIN_TOKEN}`));
  assert.ok(mock.state.requests.every((request)=>request.newApiUser==='42'));
});

test('DNS and IP policy rejects before any authenticated request reaches the target',async(t)=>{
  const mock=await startMockNewApi();
  t.after(mock.close);
  const baseUrl=mock.baseUrl.replace('127.0.0.1','newapi.test');
  const client=createNewApiHttpClient({policy:policy(baseUrl),adminToken:ADMIN_TOKEN,lookup:async()=>[{address:'10.0.0.8',family:4}]});
  t.after(()=>client.close());
  await assert.rejects(client.requestJson({method:'GET',path:'/api/status',authenticated:true,mutation:false,capability:'status'}),(error)=>{
    assert.equal(error.code,'NEWAPI_DESTINATION_DENIED');
    assert.equal(error.requestBytesSent,false);
    return true;
  });
  assert.equal(mock.state.requests.length,0);
});

test('pinned TLS uses the configured hostname for SNI Host and authentication',async(t)=>{
  const [key,cert]=await Promise.all([
    readFile(join(process.cwd(),'tests','helpers','newapi-test-key.pem')),
    readFile(join(process.cwd(),'tests','helpers','newapi-test-cert.pem')),
  ]);
  const captures=[];
  const server=createHttpsServer({key,cert},(req,res)=>{
    captures.push({host:req.headers.host,authorization:req.headers.authorization,newApiUser:req.headers['new-api-user'],serverName:req.socket.servername});
    res.setHeader('Content-Type','application/json');
    res.end(JSON.stringify({version:'test-1'}));
  });
  const port=await listen(server);
  t.after(()=>new Promise((resolve)=>server.close(resolve)));
  const client=clientFor(`https://newapi.test:${port}/`,{tlsCa:cert});
  t.after(()=>client.close());

  const response=await client.requestJson({method:'GET',path:'/api/status',authenticated:true,mutation:false,capability:'status'});
  assert.equal(response.body.version,'test-1');
  assert.deepEqual(captures,[{host:`newapi.test:${port}`,authorization:`Bearer ${ADMIN_TOKEN}`,newApiUser:'42',serverName:'newapi.test'}]);
});

test('transport failure matrix preserves safe code send-state and outcome',async(t)=>{
  const server=createServer((req,res)=>{
    res.setHeader('Content-Type','application/json');
    if(req.url==='/invalid-json'){res.end('{');return;}
    if(req.url==='/oversized'){res.end(JSON.stringify({padding:'x'.repeat(256)}));return;}
    if(req.url==='/timeout'){setTimeout(()=>{if(!res.destroyed)res.end('{}');},150);return;}
    const status=Number(req.url.slice(1));res.statusCode=status;
    if(status===429)res.setHeader('Retry-After','2');
    res.end('{}');
  });
  const port=await listen(server);
  t.after(()=>new Promise((resolve)=>server.close(resolve)));
  const client=clientFor(`http://newapi.test:${port}/`,{limits:{timeoutMs:50,requestBytes:1024,responseBytes:64}});
  t.after(()=>client.close());
  const cases=[
    ['/invalid-json','NEWAPI_INCOMPATIBLE',true,'OUTCOME_UNKNOWN'],
    ['/oversized','NEWAPI_RESPONSE_LIMIT',true,'OUTCOME_UNKNOWN'],
    ['/timeout','NEWAPI_TIMEOUT',true,'OUTCOME_UNKNOWN'],
    ['/401','NEWAPI_AUTH',true,'FAILED_SAFE'],
    ['/429','NEWAPI_RATE_LIMIT',true,'FAILED_SAFE'],
    ['/503','NEWAPI_UNAVAILABLE',true,'OUTCOME_UNKNOWN'],
    ['/422','NEWAPI_CHANNEL_FAILURE',true,'FAILED_SAFE'],
    ['/302','NEWAPI_DESTINATION_DENIED',false,'FAILED_SAFE'],
  ];
  for(const [path,code,requestBytesSent,outcome] of cases){
    await assert.rejects(client.requestJson({method:'POST',path,authenticated:true,mutation:true,capability:'createDisabled',body:{name:'bounded'}}),(error)=>{
      assert.equal(error.code,code,path);
      assert.equal(error.requestBytesSent,requestBytesSent,path);
      assert.equal(error.outcome,outcome,path);
      if(code==='NEWAPI_RATE_LIMIT')assert.equal(error.retryAfterMs,2000);
      assert.equal(JSON.stringify(error).includes(ADMIN_TOKEN),false);
      return true;
    });
  }
});

test('target registry key canonically binds the normalized destination without exposing it',async(t)=>{
  const root=await mkdtemp(join(tmpdir(),'system-plus-target-key-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  await writeFile(join(root,'admin.token'),ADMIN_TOKEN,{mode:0o600});
  const targetPath=join(root,'targets.json');
  const keyFor=async(baseUrl)=>{
    await writeFile(targetPath,JSON.stringify({version:1,targets:[{
      id:'stable-target-id',alias:'Stable target',adminTokenFile:'admin.token',adminUserId:'42',
      addressPolicy:{baseUrl,testMode:true,allowHttpInTest:true,allowNonPublicInTest:false,allowedAddresses:['127.0.0.1'],allowedCidrs:[]},
      profile:testCapabilityProfile(),
    }]}));
    const registry=await createTargetRegistry({targetConfigPath:targetPath,production:false,host:'127.0.0.1'});
    try{return registry.get('stable-target-id').targetKey;}
    finally{registry.close();}
  };
  const canonical=await keyFor('http://127.0.0.1:41001');
  const equivalent=await keyFor('HTTP://127.0.0.1:41001/');
  const swapped=await keyFor('http://127.0.0.1:41002');
  assert.match(canonical,/^[0-9a-f]{64}$/);
  assert.notEqual(canonical,'stable-target-id');
  assert.equal(equivalent,canonical);
  assert.notEqual(swapped,canonical);
});
