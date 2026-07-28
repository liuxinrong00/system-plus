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
import { createApiClient, loginProblemPresentation } from '../../src/web/api.mjs';
import { scheduleLoginRetry } from '../../src/web/app.mjs';
import {
  ContractError,
  decodeSession,
  decodeSessionDeadlineHeaders,
  encodeSessionDeadlineHeaders,
  mergeRenderableSessionDeadlines,
  SESSION_DEADLINE_HEADERS,
} from '../../src/web/contracts.mjs';
import { classifyHttpProblem } from '../../src/web/state.mjs';
import { canReadResource, READ_POLICY, READ_RESOURCE } from '../../src/security/read-policy.mjs';
import { READ_ROUTE_RESOURCES } from '../../src/server/read-authorization.mjs';
import { SqliteLoginAttemptLimiter } from '../../src/security/login-limiter.mjs';

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-'));
  const store = new Store(join(root, 'data.sqlite'));
  const authRoot = randomBytes(32), fingerprintKey = randomBytes(32), loginRateLimitKey=randomBytes(32);
  const loginLimiter=new SqliteLoginAttemptLimiter({store});
  const service = new SystemService({ store, authRoot, fingerprintKey, loginRateLimitKey, loginLimiter });
  const user = await service.createUser({ username:'operator1', displayName:'Operator', password:'correct horse battery staple', roles:['REQUESTER','APPROVER','OPERATOR','AUDITOR'] });
  const enrollment = service.enrollment(user.id);
  const config = { webRoot:join(process.cwd(), 'src', 'web'), production:false, origin:null };
  const app = createApp({ service, config });
  await new Promise((resolve) => app.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${app.address().port}`;
  config.origin = url;
  t.after(async () => {
    await new Promise((resolve) => app.close(resolve));
    service.close(); store.close(); authRoot.fill(0); fingerprintKey.fill(0); loginRateLimitKey.fill(0);
    await rm(root, { recursive:true, force:true });
  });
  return { service, store, user, enrollment, url };
}
async function loginUser(f, username, password, currentCode) {
  const response=await fetch(`${f.url}/api/v1/auth/login`,{
    method:'POST',
    headers:{origin:f.url,'content-type':'application/json'},
    body:JSON.stringify({username,password,totp:currentCode}),
  });
  const body=await response.json();
  assert.equal(response.status,200,JSON.stringify({code:body.code,detail:body.detail}));
  return {body,cookie:response.headers.get('set-cookie').split(';',1)[0]};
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
      response.on('end', () => {
        const bodyValue=JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve({status:response.statusCode,headers:response.headers,body:bodyValue});
      });
    });
    pending.on('error', reject);
    pending.end(body);
  });
}

function assertSessionDeadlineHeaders(response, present) {
  const deadlines=decodeSessionDeadlineHeaders(response.headers);
  if(!present){assert.equal(deadlines,null);return;}
  assert.ok(deadlines);
  assert.ok(deadlines.expiresAt<=deadlines.absoluteExpiresAt);
}

test('read authorization matrix is frozen and default-deny', () => {
  const roles=['REQUESTER','APPROVER','OPERATOR','AUDITOR','ADMIN'];
  const expected=new Map([
    [READ_RESOURCE.SESSION,roles],
    [READ_RESOURCE.DASHBOARD,['OPERATOR','AUDITOR','ADMIN']],
    [READ_RESOURCE.POOLS,roles],
    [READ_RESOURCE.MEMBERS,roles],
    [READ_RESOURCE.OPERATIONS,roles],
    [READ_RESOURCE.ALERTS,['OPERATOR','AUDITOR','ADMIN']],
    [READ_RESOURCE.INSTANCES,['OPERATOR','AUDITOR','ADMIN']],
    [READ_RESOURCE.HEALTH,['OPERATOR','AUDITOR','ADMIN']],
    [READ_RESOURCE.DRIFT,['OPERATOR','AUDITOR','ADMIN']],
    [READ_RESOURCE.JOBS,['OPERATOR','AUDITOR','ADMIN']],
    [READ_RESOURCE.AUDIT,['AUDITOR','ADMIN']],
    [READ_RESOURCE.AUDIT_VERIFY,['AUDITOR','ADMIN']],
  ]);
  assert.equal(Object.isFrozen(READ_POLICY),true);
  assert.equal(Object.isFrozen(READ_ROUTE_RESOURCES),true);
  assert.deepEqual(new Set(Object.values(READ_ROUTE_RESOURCES)),new Set(expected.keys()));
  for(const [resource,allowed] of expected){
    assert.equal(Object.isFrozen(READ_POLICY[resource]),true,resource);
    for(const role of roles)assert.equal(canReadResource({roles:[role]},resource),allowed.includes(role),`${role}:${resource}`);
  }
  assert.equal(canReadResource({roles:['ADMIN']},'unknown-resource'),false);
  assert.equal(canReadResource({roles:['UNKNOWN']},READ_RESOURCE.SESSION),false);
});
test('every protected read route enforces the frozen role matrix before service or capability work', async (t) => {
  const f=await fixture(t);
  const allPaths=['/auth/session','/dashboard','/pools','/members','/operations','/alerts','/instances','/health','/drift','/jobs','/audit','/audit/verify'];
  const base=['/auth/session','/pools','/members','/operations'];
  const operations=[...base,'/dashboard','/alerts','/instances','/health','/drift','/jobs'];
  const allowedByRole=new Map([
    ['REQUESTER',new Set(base)],
    ['APPROVER',new Set(base)],
    ['OPERATOR',new Set(operations)],
    ['AUDITOR',new Set([...operations,'/audit','/audit/verify'])],
    ['ADMIN',new Set([...operations,'/audit','/audit/verify'])],
  ]);

  for(const path of allPaths){
    const response=await fetch(`${f.url}/api/v1${path}`);
    assert.equal(response.status,401,`unauthenticated:${path}`);
    assertSessionDeadlineHeaders(response,false);
  }
  for(const [role,allowed] of allowedByRole){
    const username=`role-${role.toLowerCase()}`;
    const password=`${role.toLowerCase()} matrix password`;
    const user=await f.service.createUser({username,displayName:role,password,roles:[role]});
    const enrollment=f.service.enrollment(user.id);
    const signedIn=await loginUser(f,username,password,enrollment.currentCode);
    for(const path of allPaths){
      const response=await fetch(`${f.url}/api/v1${path}`,{headers:{cookie:signedIn.cookie}});
      assertSessionDeadlineHeaders(response,path!=='/auth/session');
      if(allowed.has(path)){
        const expected=path==='/health'||path==='/drift'?501:200;
        assert.equal(response.status,expected,`${role}:${path}`);
      }else{
        assert.equal(response.status,403,`${role}:${path}`);
        const problem=await response.json();
        assert.equal(problem.code,'AUTHORIZATION_DENIED');
        assert.ok(problem.detail.length>0&&problem.detail.length<=240);
        assert.equal(JSON.stringify(problem).includes(username),false);
      }
    }
  }
  assert.throws(()=>f.service.requireRead({roles:['ADMIN']},'unmapped-resource'),{code:'AUTHORIZATION_DENIED',status:403});
});


test('exact Origin and Host guard runs before cookies body login and sessions', async (t) => {
  const calls={login:0,logout:0,authenticate:0};
  const service={
    async login(){calls.login+=1;throw new Error('login must not run');},
    logout(){calls.logout+=1;},
    authenticate(){calls.authenticate+=1;throw new Error('session must not run');},
  };
  const config={origin:null,webRoot:join(process.cwd(),'src','web'),sessionCookieSecure:false};
  const app=createApp({service,config});
  await new Promise((resolve)=>app.listen(0,'127.0.0.1',resolve));
  const url=`http://127.0.0.1:${app.address().port}`;
  config.origin=url;
  t.after(()=>new Promise((resolve)=>app.close(resolve)));

  const wrongOrigin=await rawRequest(`${url}/api/v1/auth/logout`,{method:'POST',headers:{host:new URL(url).host,origin:'https://attacker.invalid',cookie:'malformed-cookie'}},'');
  assert.equal(wrongOrigin.status,403);
  assert.equal(wrongOrigin.headers['set-cookie'],undefined);
  const wrongHost=await rawRequest(`${url}/api/v1/auth/login`,{method:'POST',headers:{host:'ATTACKER.invalid',origin:url,'content-type':'application/json','content-length':'1'}},'{');
  assert.equal(wrongHost.status,403);
  assert.deepEqual(calls,{login:0,logout:0,authenticate:0});
  const deadLogout=await rawRequest(`${url}/api/v1/auth/logout`,{method:'POST',headers:{host:new URL(url).host,origin:url}},'');
  assert.equal(deadLogout.status,200);
  assert.equal(calls.logout,1);
});

test('public health exposes only bounded release and migration projection', async (t) => {
  const service={store:{ready:()=>true},setupRequired:()=>false};
  const health={packageVersion:'0.1.0',releaseSha:'0123456789012345678901234567890123456789',migrationVersion:4,supportedMigrationVersions:{minimum:1,maximum:4},executionMode:'frozen',accountId:'account-canary',bindingId:'binding-canary'};
  const app=createApp({service,config:{origin:'http://127.0.0.1',webRoot:join(process.cwd(),'src','web')},health});
  await new Promise((resolve)=>app.listen(0,'127.0.0.1',resolve));
  const url=`http://127.0.0.1:${app.address().port}`;
  t.after(()=>new Promise((resolve)=>app.close(resolve)));
  for(const path of ['/health/live','/health/ready']){
    const response=await fetch(`${url}${path}`);
    assert.equal(response.status,200);
    const data=(await response.json()).data;
    assert.equal(data.packageVersion,health.packageVersion);
    assert.equal(data.releaseSha,health.releaseSha);
    assert.equal(data.migrationVersion,health.migrationVersion);
    assert.deepEqual(data.supportedMigrationVersions,health.supportedMigrationVersions);
    assert.equal(data.executionMode,health.executionMode);
    assert.equal(JSON.stringify(data).includes('account-canary'),false);
    assert.equal(JSON.stringify(data).includes('binding-canary'),false);
  }
});

test('HTTP boundary rejects ambiguous bodies, cookies, query bounds, and hosts', async (t) => {
  const f = await fixture(t);
  const credentials = { username:'operator1', password:'correct horse battery staple', totp:f.enrollment.currentCode };
  const wrongMedia = await fetch(`${f.url}/api/v1/auth/login`, {
    method:'POST', headers:{origin:f.url,'content-type':'text/plain'}, body:JSON.stringify(credentials),
  });
  assert.equal(wrongMedia.status, 415);
  assert.equal((await wrongMedia.json()).code, 'UNSUPPORTED_MEDIA_TYPE');

  const unknownField = await fetch(`${f.url}/api/v1/auth/login`, {
    method:'POST', headers:{origin:f.url,'content-type':'application/json'}, body:JSON.stringify({...credentials, debug:true}),
  });
  assert.equal(unknownField.status, 422);
  assert.equal((await unknownField.json()).code, 'UNKNOWN_FIELD');

  const login = await fetch(`${f.url}/api/v1/auth/login`, {
    method:'POST', headers:{origin:f.url,'content-type':'application/json'}, body:JSON.stringify(credentials),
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

test('known and unknown login failures stay generic with a safe Retry-After denial', async (t) => {
  const f = await fixture(t);
  const attempt=(username,password,totp)=>fetch(`${f.url}/api/v1/auth/login`,{
    method:'POST',
    headers:{origin:f.url,'content-type':'application/json'},
    body:JSON.stringify({username,password,totp}),
  });
  const unknown=await attempt('unknown-account','wrong password','000000');
  const unknownProblem=await unknown.json();
  const known=await attempt('operator1','wrong password','000000');
  const knownProblem=await known.json();
  assert.equal(unknown.status,401);
  assert.equal(known.status,401);
  assert.deepEqual(
    {title:unknownProblem.title,detail:unknownProblem.detail,code:unknownProblem.code},
    {title:knownProblem.title,detail:knownProblem.detail,code:knownProblem.code},
  );
  for(let attemptIndex=1;attemptIndex<5;attemptIndex+=1){
    const response=await attempt('operator1','wrong password','000000');
    assert.equal(response.status,401);
  }
  const denied=await attempt('operator1','correct horse battery staple',f.enrollment.currentCode);
  const deniedProblem=await denied.json();
  assert.equal(denied.status,429);
  assert.equal(deniedProblem.code,'RATE_LIMITED');
  assert.match(denied.headers.get('retry-after'),/^[1-9][0-9]{0,3}$/);
  assert.equal(JSON.stringify(deniedProblem).includes('operator1'),false);
});
test('login limiter malformed responses and outages fail closed without leaking causes or identities', async (t) => {
  const f=await fixture(t);
  const post=()=>fetch(`${f.url}/api/v1/auth/login`,{
    method:'POST',
    headers:{origin:f.url,'content-type':'application/json'},
    body:JSON.stringify({username:'operator1',password:'wrong password',totp:'000000'}),
  });
  for(const loginLimiter of [
    {reserve:async()=>{throw new Error('reserve-outage-canary operator1');},finish:async()=>{}},
    {reserve:async()=>({reservationId:'operator1',allowed:true,retryAfterMs:0}),finish:async()=>{}},
    {reserve:async()=>({reservationId:randomUUID(),allowed:true,retryAfterMs:0}),finish:async()=>{throw new Error('finish-outage-canary operator1');}},
  ]){
    f.service.loginLimiter=loginLimiter;
    const response=await post();
    const problem=await response.json();
    assert.equal(response.status,503);
    assert.equal(problem.code,'AUTH_RATE_LIMIT_UNAVAILABLE');
    const rendered=JSON.stringify(problem);
    assert.equal(rendered.includes('outage-canary'),false);
    assert.equal(rendered.includes('operator1'),false);
  }
});


test('health and dashboard expose setup-safe state',async(t)=>{const f=await fixture(t);const live=await fetch(`${f.url}/health/live`);assert.equal(live.status,200);assert.equal((await live.json()).data.status,'live');const denied=await fetch(`${f.url}/api/v1/dashboard`);assert.equal(denied.status,401);});
test('MFA login creates session and dashboard has valid audit chain',async(t)=>{const f=await fixture(t);const login=await fetch(`${f.url}/api/v1/auth/login`,{method:'POST',headers:{origin:f.url,'content-type':'application/json'},body:JSON.stringify({username:'operator1',password:'correct horse battery staple',totp:f.enrollment.currentCode})});const payload=await login.json();assert.equal(login.status,200,JSON.stringify({code:payload.code,detail:payload.detail}));assert.ok(payload.data.csrfToken);const setCookie=login.headers.get('set-cookie');assert.match(setCookie,/HttpOnly/);const cookie=setCookie.split(';',1)[0];const dashboard=await fetch(`${f.url}/api/v1/dashboard`,{headers:{cookie}});assert.equal(dashboard.status,200);assert.equal((await dashboard.json()).data.audit.valid,true);});
test('forbidden API surface is absent',async(t)=>{const f=await fixture(t);for(const path of ['/api/v1/proxy','/api/v1/options','/api/v1/users/1','/api/v1/logs/delete','/api/v1/channels/bulk-delete']){const response=await fetch(`${f.url}${path}`);assert.equal(response.status,401);}});

test('control-plane queries expose real stores or capability unavailable',async(t)=>{const f=await fixture(t);const login=await fetch(`${f.url}/api/v1/auth/login`,{method:'POST',headers:{origin:f.url,'content-type':'application/json'},body:JSON.stringify({username:'operator1',password:'correct horse battery staple',totp:f.enrollment.currentCode})});const cookie=login.headers.get('set-cookie').split(';',1)[0];for(const capability of ['instances','jobs']){const response=await fetch(`${f.url}/api/v1/${capability}`,{headers:{cookie}});assert.equal(response.status,200);assert.ok(Array.isArray((await response.json()).data));}for(const capability of ['health','drift']){const response=await fetch(`${f.url}/api/v1/${capability}`,{headers:{cookie}});assert.equal(response.status,501);const problem=await response.json();assert.equal(problem.code,'CAPABILITY_UNAVAILABLE');assert.match(problem.detail,new RegExp(capability));}});

test('console distinguishes bounded denial unavailable and capability states',()=>{
  const forbidden=classifyHttpProblem(403,'AUTHORIZATION_DENIED');
  assert.equal(forbidden.key,'forbidden');
  assert.ok(forbidden.message.length>0&&forbidden.message.length<=160);
  assert.equal(classifyHttpProblem(501,'CAPABILITY_UNAVAILABLE').key,'capability-unavailable');
  assert.equal(classifyHttpProblem(503,'NEWAPI_UNAVAILABLE').key,'unavailable');
});

test('session deadline headers are exact ordered and merge only monotonic renderable state',()=>{
  const headers=new Headers(encodeSessionDeadlineHeaders({expiresAt:15_000,absoluteExpiresAt:20_000}));
  assert.deepEqual(decodeSessionDeadlineHeaders(headers),{expiresAt:15_000,absoluteExpiresAt:20_000});
  assert.equal(decodeSessionDeadlineHeaders(new Headers()),null);
  for(const values of [
    {[SESSION_DEADLINE_HEADERS.expiresAt]:'15000'},
    {[SESSION_DEADLINE_HEADERS.expiresAt]:'015000',[SESSION_DEADLINE_HEADERS.absoluteExpiresAt]:'20000'},
    {[SESSION_DEADLINE_HEADERS.expiresAt]:'20001',[SESSION_DEADLINE_HEADERS.absoluteExpiresAt]:'20000'},
    {[SESSION_DEADLINE_HEADERS.expiresAt]:'9007199254740992',[SESSION_DEADLINE_HEADERS.absoluteExpiresAt]:'9007199254740992'},
  ])assert.throws(()=>decodeSessionDeadlineHeaders(new Headers(values)),ContractError);

  const user={id:randomUUID(),username:'operator',displayName:'Operator',roles:['OPERATOR']};
  const current={user,expiresAt:10_000,absoluteExpiresAt:20_000,csrfToken:'must-not-copy'};
  const advanced=mergeRenderableSessionDeadlines(current,{expiresAt:15_000,absoluteExpiresAt:20_000});
  assert.deepEqual(advanced,{user,expiresAt:15_000,absoluteExpiresAt:20_000});
  assert.deepEqual(Object.keys(advanced),['user','expiresAt','absoluteExpiresAt']);
  assert.deepEqual(mergeRenderableSessionDeadlines(advanced,{expiresAt:12_000,absoluteExpiresAt:20_000}),advanced);
  assert.deepEqual(mergeRenderableSessionDeadlines(advanced,{expiresAt:16_000,absoluteExpiresAt:21_000}),advanced);
});

test('browser login preserves bounded 401 429 and limiter-outage presentations with capped retry timing',async()=>{
  let response;
  const client=createApiClient({
    origin:'https://system-plus.test',
    fetchImpl:async()=>new Response(JSON.stringify(response.body),{status:response.status,headers:response.headers}),
  });
  const cases=[
    {
      response:{status:401,body:{status:401,code:'INVALID_CREDENTIALS',detail:'credential-detail-canary'},headers:{'content-type':'application/problem+json'}},
      key:'unauthenticated',retryAfterMs:null,copy:'登录失败。请检查您的凭据和身份验证器代码。',
    },
    {
      response:{status:429,body:{status:429,code:'RATE_LIMITED',detail:'identity-rate-canary'},headers:{'content-type':'application/problem+json','retry-after':'2'}},
      key:'rate-limited',retryAfterMs:2_000,copy:'2 秒后重试',
    },
    {
      response:{status:429,body:{status:429,code:'RATE_LIMITED',detail:'uncapped-rate-canary'},headers:{'content-type':'application/problem+json','retry-after':'999999'}},
      key:'rate-limited',retryAfterMs:3_600_000,copy:'3600 秒后重试',
    },
    {
      response:{status:503,body:{status:503,code:'AUTH_RATE_LIMIT_UNAVAILABLE',detail:'limiter-outage-identity-canary'},headers:{'content-type':'application/problem+json'}},
      key:'unavailable',retryAfterMs:null,copy:'System Plus cannot complete this request right now.',
    },
  ];
  for(const entry of cases){
    response=entry.response;
    const problem=await client.requestJson('/api/v1/auth/login',{method:'POST',body:{}}).catch((error)=>error);
    assert.equal(problem.status,entry.response.status);
    assert.equal(problem.code,entry.response.body.code);
    const presentation=loginProblemPresentation(problem);
    assert.equal(presentation.key,entry.key);
    assert.equal(presentation.retryAfterMs,entry.retryAfterMs);
    assert.equal(presentation.message.includes(entry.copy),true);
    assert.equal(JSON.stringify(presentation).includes('canary'),false);
  }
  const button={disabled:false,textContent:'登录'};
  const form={isConnected:true};
  let release;
  let scheduledDelay=null;
  assert.equal(scheduleLoginRetry(button,form,2_000,(callback,delay)=>{release=callback;scheduledDelay=delay;}),true);
  assert.equal(button.disabled,true);
  assert.equal(button.textContent,'2 秒后重试');
  assert.equal(scheduledDelay,2_000);
  release();
  assert.equal(button.disabled,false);
  assert.equal(button.textContent,'登录');
  assert.equal(scheduleLoginRetry(button,form,null,()=>{throw new Error('must not schedule');}),false);
});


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

  response={status:200,body:{ok:true,data:{unchanged:true},meta:{requestId:'deadline-test'}},headers:{
    'content-type':'application/json',
    [SESSION_DEADLINE_HEADERS.expiresAt]:'15000',
    [SESSION_DEADLINE_HEADERS.absoluteExpiresAt]:'20000',
  }};
  const sliding=await client.requestJson('/api/v1/dashboard');
  assert.deepEqual(sliding.data,{unchanged:true});
  assert.deepEqual(sliding.sessionDeadlines,{expiresAt:15_000,absoluteExpiresAt:20_000});
  response={status:200,body:{ok:true,data:{}},headers:{
    'content-type':'application/json',
    [SESSION_DEADLINE_HEADERS.expiresAt]:'15000',
  }};
  await assert.rejects(client.requestJson('/api/v1/dashboard'),{status:502,code:'INVALID_RESPONSE'});

  response={status:200,body:{ok:true,data:{}},headers:{'content-type':'application/json','content-length':'1048577'}};
  await assert.rejects(client.requestJson('/api/v1/dashboard'));
  response={status:401,body:{type:'urn:test',title:'Unauthorized',status:401,detail:'Authentication is required.',code:'AUTHENTICATION_REQUIRED',requestId:'test'},headers:{'content-type':'application/problem+json'}};
  await assert.rejects(client.requestJson('/api/v1/dashboard'),{status:401});
  response={status:200,body:{ok:true,data:{}},headers:{'content-type':'application/json'}};
  await client.requestJson('/api/v1/operations',{method:'POST',body:{}});
  assert.equal(Object.hasOwn(calls.at(-1).options.headers,'X-CSRF-Token'),false);
  await assert.rejects(client.requestJson('https://attacker.invalid/api/v1/dashboard'));
  assert.equal(calls.length,6);
});

test('browser session contract keeps deadlines exact and logout clears in-memory CSRF only after success', async () => {
  const expiresAt=10_000,absoluteExpiresAt=20_000;
  const decoded=decodeSession({csrfToken:'csrf-proof-with-safe-length',user:{id:randomUUID(),username:'operator',displayName:'Operator',roles:['OPERATOR']},expiresAt,absoluteExpiresAt});
  assert.equal(decoded.expiresAt,expiresAt);
  assert.equal(decoded.absoluteExpiresAt,absoluteExpiresAt);
  assert.throws(()=>decodeSession({...decoded,absoluteExpiresAt:expiresAt-1}),ContractError);
  assert.throws(()=>decodeSession({csrfToken:decoded.csrfToken,user:decoded.user,expiresAt}),ContractError);

  const calls=[];
  let status=200;
  const client=createApiClient({origin:'https://system-plus.test',fetchImpl:async(url,options)=>{
    calls.push({url,options});
    const body=status===200?{ok:true,data:{signedOut:true},meta:{requestId:'logout-test'}}:{type:'urn:test',title:'Forbidden',status:403,detail:'CSRF validation failed.',code:'FORBIDDEN',requestId:'logout-test'};
    return new Response(JSON.stringify(body),{status,headers:{'content-type':status===200?'application/json':'application/problem+json'}});
  }});
  client.setCsrfToken(decoded.csrfToken);
  status=403;
  await assert.rejects(client.logout(),{status:403});
  assert.equal(calls.at(-1).options.headers['X-CSRF-Token'],decoded.csrfToken);
  status=200;
  await client.logout();
  assert.equal(calls.at(-1).options.headers['X-CSRF-Token'],decoded.csrfToken);
  await client.requestJson('/api/v1/operations',{method:'POST',body:{}});
  assert.equal(Object.hasOwn(calls.at(-1).options.headers,'X-CSRF-Token'),false);
});
