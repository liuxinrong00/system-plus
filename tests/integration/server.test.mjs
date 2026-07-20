import test from 'node:test';
import { request } from 'node:http';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import { Store } from '../../src/db/store.mjs';
import { SystemService } from '../../src/services/system.mjs';
import { createApp } from '../../src/server/app.mjs';
import { createApiClient } from '../../src/web/api.mjs';
import { classifyHttpProblem } from '../../src/web/state.mjs';

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-'));
  const store = new Store(join(root, 'data.sqlite'));
  const authRoot = randomBytes(32), fingerprintKey = randomBytes(32);
  const service = new SystemService({ store, authRoot, fingerprintKey });
  const user = await service.createUser({ username:'operator1', displayName:'Operator', password:'correct horse battery staple', roles:['REQUESTER','APPROVER','OPERATOR','AUDITOR'] });
  const enrollment = service.enrollment(user.id);
  const config = { webRoot:join(process.cwd(), 'src', 'web'), production:false, origin:null };
  const app = createApp({ service, config });
  await new Promise((resolve) => app.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${app.address().port}`;
  config.origin = url;
  t.after(async () => {
    await new Promise((resolve) => app.close(resolve));
    store.close(); authRoot.fill(0); fingerprintKey.fill(0);
    await rm(root, { recursive:true, force:true });
  });
  return { service, store, user, enrollment, url };
}

function rawRequest(url, options, body) {
  const target = new URL(url);
  return new Promise((resolve, reject) => {
    const pending = request({
      hostname:target.hostname, port:target.port, path:`${target.pathname}${target.search}`,
      method:options.method, headers:options.headers,
    }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve({status:response.statusCode,body:JSON.parse(Buffer.concat(chunks).toString('utf8'))}));
    });
    pending.on('error', reject);
    pending.end(body);
  });
}

test('HTTP boundary rejects ambiguous bodies, cookies, query bounds, and hosts', async (t) => {
  const f = await fixture(t);
  const credentials = { username:'operator1', password:'correct horse battery staple', totp:f.enrollment.currentCode };
  const wrongMedia = await fetch(`${f.url}/api/v1/auth/login`, {
    method:'POST', headers:{'content-type':'text/plain'}, body:JSON.stringify(credentials),
  });
  assert.equal(wrongMedia.status, 415);
  assert.equal((await wrongMedia.json()).code, 'UNSUPPORTED_MEDIA_TYPE');

  const unknownField = await fetch(`${f.url}/api/v1/auth/login`, {
    method:'POST', headers:{'content-type':'application/json'}, body:JSON.stringify({...credentials, debug:true}),
  });
  assert.equal(unknownField.status, 422);
  assert.equal((await unknownField.json()).code, 'UNKNOWN_FIELD');

  const login = await fetch(`${f.url}/api/v1/auth/login`, {
    method:'POST', headers:{'content-type':'application/json'}, body:JSON.stringify(credentials),
  });
  assert.equal(login.status, 200);
  const session = await login.json();
  const cookie = login.headers.get('set-cookie').split(';', 1)[0];
  const token = cookie.slice(cookie.indexOf('=') + 1);

  const malformedCookie = await fetch(`${f.url}/api/v1/dashboard`, { headers:{cookie:'sp_session=\"broken\"'} });
  assert.equal(malformedCookie.status, 400);
  assert.equal((await malformedCookie.json()).code, 'INVALID_COOKIE');
  const duplicateCookie = await fetch(`${f.url}/api/v1/dashboard`, { headers:{cookie:`sp_session=invalid; sp_session=${token}`} });
  assert.equal(duplicateCookie.status, 400);
  assert.equal((await duplicateCookie.json()).code, 'DUPLICATE_COOKIE');

  for (let index = 0; index < 250; index += 1) {
    f.store.appendAudit({action:'BOUNDARY_TEST',resourceType:'test',resourceId:String(index),outcome:'SUCCEEDED'});
  }
  const unboundedAudit = await fetch(`${f.url}/api/v1/audit?limit=-1`, { headers:{cookie} });
  assert.equal(unboundedAudit.status, 422);

  const operationBody = JSON.stringify({type:'PROVISION_MEMBER',poolId:'missing',reason:'host boundary',policy:{provider:'openai',weight:10,allowedModels:['gpt-test'],desiredEnabled:false}});
  const wrongHost = await rawRequest(`${f.url}/api/v1/operations`, {
    method:'POST',
    headers:{
      host:'attacker.invalid', origin:f.url, cookie, 'content-type':'application/json',
      'content-length':Buffer.byteLength(operationBody),
      'x-csrf-token':session.data.csrfToken, 'idempotency-key':randomUUID(),
    },
  }, operationBody);
  assert.equal(wrongHost.status, 403);
  assert.equal(wrongHost.body.code, 'FORBIDDEN');
});

test('login failures stay generic and become rate limited', async (t) => {
  const f = await fixture(t);
  const malformedTotp = await f.service.login({username:'operator1',password:'correct horse battery staple',totp:''}).then(
    () => null,
    (error) => error,
  );
  assert.equal(malformedTotp.code, 'INVALID_CREDENTIALS');
  for (let attempt = 0; attempt < 4; attempt += 1) {
    await assert.rejects(
      f.service.login({username:'operator1',password:'wrong password',totp:'000000'}),
      {code:'INVALID_CREDENTIALS'},
    );
  }
  await assert.rejects(
    f.service.login({username:'operator1',password:'correct horse battery staple',totp:f.enrollment.currentCode}),
    {code:'RATE_LIMITED',status:429},
  );
});

test('health and dashboard expose setup-safe state',async(t)=>{const f=await fixture(t);const live=await fetch(`${f.url}/health/live`);assert.equal(live.status,200);assert.equal((await live.json()).data.status,'live');const denied=await fetch(`${f.url}/api/v1/dashboard`);assert.equal(denied.status,401);});
test('MFA login creates session and dashboard has valid audit chain',async(t)=>{const f=await fixture(t);const login=await fetch(`${f.url}/api/v1/auth/login`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({username:'operator1',password:'correct horse battery staple',totp:f.enrollment.currentCode})});const payload=await login.json();assert.equal(login.status,200,JSON.stringify({code:payload.code,detail:payload.detail}));assert.ok(payload.data.csrfToken);const setCookie=login.headers.get('set-cookie');assert.match(setCookie,/HttpOnly/);const cookie=setCookie.split(';',1)[0];const dashboard=await fetch(`${f.url}/api/v1/dashboard`,{headers:{cookie}});assert.equal(dashboard.status,200);assert.equal((await dashboard.json()).data.audit.valid,true);});
test('forbidden API surface is absent',async(t)=>{const f=await fixture(t);for(const path of ['/api/v1/proxy','/api/v1/options','/api/v1/users/1','/api/v1/logs/delete','/api/v1/channels/bulk-delete']){const response=await fetch(`${f.url}${path}`);assert.equal(response.status,401);}});

test('control-plane queries expose real stores or capability unavailable',async(t)=>{const f=await fixture(t);const login=await fetch(`${f.url}/api/v1/auth/login`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({username:'operator1',password:'correct horse battery staple',totp:f.enrollment.currentCode})});const cookie=login.headers.get('set-cookie').split(';',1)[0];for(const capability of ['instances','jobs']){const response=await fetch(`${f.url}/api/v1/${capability}`,{headers:{cookie}});assert.equal(response.status,200);assert.ok(Array.isArray((await response.json()).data));}for(const capability of ['health','drift']){const response=await fetch(`${f.url}/api/v1/${capability}`,{headers:{cookie}});assert.equal(response.status,501);const problem=await response.json();assert.equal(problem.code,'CAPABILITY_UNAVAILABLE');assert.match(problem.detail,new RegExp(capability));}});

test('console distinguishes unavailable, empty, and observation failure states',()=>{assert.equal(classifyHttpProblem(501,'CAPABILITY_UNAVAILABLE').key,'capability-unavailable');assert.equal(classifyHttpProblem(503,'NEWAPI_UNAVAILABLE').key,'unavailable');});


test('browser API client enforces same-origin bounded no-store requests',async()=>{
  const calls=[];
  let response={status:200,body:{ok:true,data:{accepted:true},meta:{requestId:'test'}},headers:{'content-type':'application/json'}};
  const client=createApiClient({
    origin:'https://system-plus.test',
    fetchImpl:async(url,options)=>{calls.push({url,options});return new Response(JSON.stringify(response.body),{status:response.status,headers:response.headers});},
  });
  client.setCsrfToken('csrf-proof-with-safe-length');
  const accepted=await client.requestJson('/api/v1/operations',{method:'POST',body:{type:'test'}});
  assert.equal(accepted.data.accepted,true);
  assert.equal(calls[0].url,'https://system-plus.test/api/v1/operations');
  assert.equal(calls[0].options.credentials,'same-origin');
  assert.equal(calls[0].options.cache,'no-store');
  assert.equal(calls[0].options.redirect,'error');
  assert.equal(calls[0].options.headers['X-CSRF-Token'],'csrf-proof-with-safe-length');

  response={status:200,body:{ok:true,data:{}},headers:{'content-type':'application/json','content-length':'1048577'}};
  await assert.rejects(client.requestJson('/api/v1/dashboard'));
  response={status:401,body:{type:'urn:test',title:'Unauthorized',status:401,detail:'Authentication is required.',code:'AUTHENTICATION_REQUIRED',requestId:'test'},headers:{'content-type':'application/problem+json'}};
  await assert.rejects(client.requestJson('/api/v1/dashboard'),{status:401});
  response={status:200,body:{ok:true,data:{}},headers:{'content-type':'application/json'}};
  await client.requestJson('/api/v1/operations',{method:'POST',body:{}});
  assert.equal(Object.hasOwn(calls.at(-1).options.headers,'X-CSRF-Token'),false);
  await assert.rejects(client.requestJson('https://attacker.invalid/api/v1/dashboard'));
  assert.equal(calls.length,4);
});
