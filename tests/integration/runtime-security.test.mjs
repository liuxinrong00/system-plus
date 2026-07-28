import test from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { randomBytes, randomUUID } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadRuntimeConfig, validateRuntimeTransport } from '../../src/config/runtime.mjs';
import { Store } from '../../src/db/store.mjs';
import { SystemService } from '../../src/services/system.mjs';
import { createApp } from '../../src/server/app.mjs';
import { readRuntimeReleaseHealth, startSystem } from '../../src/main.mjs';
import { deriveLoginLimitKeys, LOGIN_LIMIT_OUTCOME, SqliteLoginAttemptLimiter } from '../../src/security/login-limiter.mjs';
import { DurableObjectLoginAttemptLimiter, LoginRateLimitDurableObject, finishDurableLoginAttempt, reserveDurableLoginAttempt } from '../../src/security/durable-login-limiter.mjs';
import { requireExactMutationRequest } from '../../src/server/request-security.mjs';
import { createReleaseMetadata } from '../../src/shared/release-metadata.mjs';

const validProduction = Object.freeze({
  host: '0.0.0.0',
  port: 8443,
  production: true,
  tlsTermination: 'trusted-reverse-proxy',
  trustProxyHeaders: false,
  sessionCookieSecure: true,
  origin: 'https://system-plus.example',
});
const ACTIVE_MUTATION_POLICY = Object.freeze({executionMode:'active',writerEpoch:1});

class FakeDurableStorage {
  constructor() {
    this.values = new Map();
    this.pending = Promise.resolve();
  }
  async get(key) { return this.values.has(key) ? structuredClone(this.values.get(key)) : undefined; }
  async put(key, value) { this.values.set(key, structuredClone(value)); }
  async delete(key) { return this.values.delete(key); }
  async list(options={}) {
    const prefix=options.prefix??'';
    const startAfter=options.startAfter;
    const limit=options.limit??Number.MAX_SAFE_INTEGER;
    return new Map([...this.values.entries()].filter(([key])=>key.startsWith(prefix)&&(startAfter===undefined||key>startAfter)).sort(([left],[right])=>left.localeCompare(right)).slice(0,limit).map(([key,value])=>[key,structuredClone(value)]));
  }
  transaction(callback) {
    const run = this.pending.then(() => callback({
      get:(key)=>this.get(key), put:(key,value)=>this.put(key,value), delete:(key)=>this.delete(key), list:(options)=>this.list(options),
    }));
    this.pending = run.catch(() => undefined);
    return run;
  }
}

function durableLimiterHarness(policy) {
  const storage = new FakeDurableStorage();
  let object = new LoginRateLimitDurableObject({ storage }, policy ? { loginLimitPolicy:policy } : {});
  const namespace = {
    idFromName(name) { return name; },
    get() { return { fetch:(request)=>object.fetch(request) }; },
  };
  return {
    storage,
    namespace,
    restart(nextPolicy=policy) { object = new LoginRateLimitDurableObject({ storage }, nextPolicy ? { loginLimitPolicy:nextPolicy } : {}); },
  };
}

function postJson(url, headers, body = '{}') {
  const target = new URL(url);
  return new Promise((resolve, reject) => {
    const pending = request({
      hostname:target.hostname, port:target.port, path:target.pathname, method:'POST',
      headers:{...headers,'content-length':Buffer.byteLength(body)},
    }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve({status:response.statusCode,headers:response.headers,body:JSON.parse(Buffer.concat(chunks).toString('utf8'))}));
    });
    pending.on('error', reject);

    pending.end(body);
  });
}
async function freePort() {
  const server=createNetServer();
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const {port}=server.address();
  await new Promise((resolve)=>server.close(resolve));
  return port;
}


test('mutation request guard requires exact configured Origin and Host', () => {
  const config={origin:'https://system-plus.example:8443'};
  assert.equal(requireExactMutationRequest({headers:{origin:config.origin,host:'system-plus.example:8443'}},config),config.origin);
  for(const headers of [
    {origin:'https://attacker.example',host:'system-plus.example:8443'},
    {origin:config.origin,host:'SYSTEM-PLUS.EXAMPLE:8443'},
    {origin:config.origin,host:'system-plus.example'},
    {host:'system-plus.example:8443'},
  ])assert.throws(()=>requireExactMutationRequest({headers},config),{code:'FORBIDDEN',status:403});
  assert.throws(()=>requireExactMutationRequest({headers:{origin:config.origin,host:'system-plus.example:8443'}},{origin:null}),{code:'INSECURE_TRANSPORT_CONFIG',status:503});
});

test('loopback HTTP is safe by default', () => {
  const ipv4 = validateRuntimeTransport({ host: '127.0.0.1', port: 3100 });
  assert.equal(ipv4.origin, 'http://127.0.0.1:3100');
  assert.equal(ipv4.sessionCookieSecure, false);
  const ipv6 = validateRuntimeTransport({ host: '::1', port: 3101 });
  assert.equal(ipv6.origin, 'http://[::1]:3101');
});

test('non-loopback and incomplete production combinations fail closed', async () => {
  const invalid = [
    { host: '0.0.0.0' },
    { ...validProduction, production: false },
    { ...validProduction, tlsTermination: 'none' },
    { ...validProduction, sessionCookieSecure: false },
    { ...validProduction, origin: 'http://system-plus.example' },
    { ...validProduction, origin: null },
    { ...validProduction, trustProxyHeaders: true },
  ];
  for (const config of invalid) {
    assert.throws(() => validateRuntimeTransport(config), { code: 'INSECURE_TRANSPORT_CONFIG' });
  }
  await assert.rejects(startSystem({ version:1, host: '0.0.0.0' }), { code: 'INSECURE_TRANSPORT_CONFIG' });
});

test('explicit reverse-proxy TLS configuration is accepted', () => {
  const config = validateRuntimeTransport(validProduction);
  assert.equal(config.origin, 'https://system-plus.example');
  assert.equal(config.sessionCookieSecure, true);
  assert.equal(config.tlsTermination, 'trusted-reverse-proxy');
  assert.equal(config.trustProxyHeaders, false);
  const loopbackProxy = validateRuntimeTransport({...validProduction,host:'127.0.0.1',port:3100});
  assert.equal(loopbackProxy.origin,'https://system-plus.example');
});


test('configured runtime secrets fail closed and require owner-only stable files', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-secrets-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const secretDirectory=join(root,'secrets'),dataDirectory=join(root,'data'),configPath=join(root,'runtime.json');
  await writeFile(configPath,JSON.stringify({version:1,host:'127.0.0.1',port:3100,secretDirectory,dataDirectory}));
  await assert.rejects(loadRuntimeConfig(configPath),{code:'RUNTIME_SECRET_INVALID'});
  await mkdir(secretDirectory,{recursive:true,mode:0o700});
  await writeFile(join(secretDirectory,'auth-root.key'),randomBytes(32),{mode:0o600});
  await writeFile(join(secretDirectory,'fingerprint.key'),randomBytes(32),{mode:0o600});
  await writeFile(join(secretDirectory,'login-rate-limit.key'),randomBytes(32),{mode:0o600});
  if(process.platform!=='win32'){
    await chmod(join(secretDirectory,'auth-root.key'),0o644);
    await assert.rejects(loadRuntimeConfig(configPath),{code:'RUNTIME_SECRET_INVALID'});
    await chmod(join(secretDirectory,'auth-root.key'),0o600);
  }
  const first=await loadRuntimeConfig(configPath),second=await loadRuntimeConfig(configPath);
  assert.deepEqual(first.authRoot,second.authRoot);
  assert.deepEqual(first.fingerprintKey,second.fingerprintKey);
  assert.deepEqual(first.loginRateLimitKey,second.loginRateLimitKey);
  first.authRoot.fill(0);first.fingerprintKey.fill(0);first.loginRateLimitKey.fill(0);second.authRoot.fill(0);second.fingerprintKey.fill(0);second.loginRateLimitKey.fill(0);
});


test('configured runtime secrets fail closed and require owner-only stable files', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-secrets-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const secretDirectory=join(root,'secrets'),dataDirectory=join(root,'data'),configPath=join(root,'runtime.json');
  await writeFile(configPath,JSON.stringify({version:1,host:'127.0.0.1',port:3100,secretDirectory,dataDirectory}));
  await assert.rejects(loadRuntimeConfig(configPath),{code:'RUNTIME_SECRET_INVALID'});
  await mkdir(secretDirectory,{recursive:true,mode:0o700});
  await writeFile(join(secretDirectory,'auth-root.key'),randomBytes(32),{mode:0o600});
  await writeFile(join(secretDirectory,'fingerprint.key'),randomBytes(32),{mode:0o600});
  await writeFile(join(secretDirectory,'login-rate-limit.key'),randomBytes(32),{mode:0o600});
  if(process.platform!=='win32'){
    await chmod(join(secretDirectory,'auth-root.key'),0o644);
    await assert.rejects(loadRuntimeConfig(configPath),{code:'RUNTIME_SECRET_INVALID'});
    await chmod(join(secretDirectory,'auth-root.key'),0o600);
  }
  const first=await loadRuntimeConfig(configPath),second=await loadRuntimeConfig(configPath);
  assert.deepEqual(first.authRoot,second.authRoot);
  assert.deepEqual(first.fingerprintKey,second.fingerprintKey);
  assert.deepEqual(first.loginRateLimitKey,second.loginRateLimitKey);
  first.authRoot.fill(0);first.fingerprintKey.fill(0);first.loginRateLimitKey.fill(0);second.authRoot.fill(0);second.fingerprintKey.fill(0);second.loginRateLimitKey.fill(0);

});

test('production cookies stay Secure and mutation origin is fixed', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-transport-'));
  const store = new Store(join(root, 'data.sqlite'));
  const authRoot = randomBytes(32);
  const fingerprintKey = randomBytes(32);
  const loginRateLimitKey=randomBytes(32);
  const loginLimiter=new SqliteLoginAttemptLimiter({store});
  const service = new SystemService({ store, authRoot, fingerprintKey, loginRateLimitKey, loginLimiter });
  const user = await service.createUser({ username:'transport', displayName:'Transport', password:'transport test password', roles:['REQUESTER'] });
  const enrollment = service.enrollment(user.id);
  const config = { webRoot:join(process.cwd(),'src','web'), ...validProduction };
  const app = createApp({ service, config });
  await new Promise((resolve) => app.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${app.address().port}`;
  t.after(async () => {
    await new Promise((resolve) => app.close(resolve));
    service.close(); store.close(); authRoot.fill(0); fingerprintKey.fill(0); loginRateLimitKey.fill(0);
    await rm(root, { recursive:true, force:true });
  });

  const login = await postJson(`${url}/api/v1/auth/login`, {
    host:new URL(validProduction.origin).host,
    origin:validProduction.origin,
    'content-type':'application/json',
  },JSON.stringify({username:'transport',password:'transport test password',totp:enrollment.currentCode}));
  assert.equal(login.status,200,JSON.stringify(login.body));
  const rawCookie=login.headers['set-cookie'];
  const setCookie=Array.isArray(rawCookie)?rawCookie[0]:rawCookie;
  assert.match(setCookie, /; Secure;/);
  assert.match(setCookie, /; HttpOnly;/);
  assert.match(setCookie, /; SameSite=Strict$/);
  const cookie = setCookie.split(';', 1)[0];

  const mutationHeaders = {
    host:new URL(validProduction.origin).host,
    cookie,
    'content-type':'application/json',
    'x-csrf-token':login.body.data.csrfToken,
    'idempotency-key':randomUUID(),
  };
  const denied = await postJson(`${url}/api/v1/operations`, {...mutationHeaders,origin:'https://attacker.example'});
  assert.equal(denied.status,403);
  const acceptedOrigin = await postJson(`${url}/api/v1/operations`, {...mutationHeaders,origin:validProduction.origin,'idempotency-key':randomUUID()});
  assert.notEqual(acceptedOrigin.status,403);

  const logout = await postJson(`${url}/api/v1/auth/logout`, {
    host:new URL(validProduction.origin).host,
    origin:validProduction.origin,
    cookie,
    'x-csrf-token':login.body.data.csrfToken,
  },'');
  assert.equal(logout.status,200);
  const rawCleared=logout.headers['set-cookie'];
  const cleared=Array.isArray(rawCleared)?rawCleared[0]:rawCleared;
  assert.match(cleared, /; Secure;/);
  assert.match(cleared, /; HttpOnly;/);
  assert.match(cleared, /; SameSite=Strict$/);
  assert.match(cleared, /Max-Age=0/);
});

test('SQLite limiter shares reservations across contexts and restart without raw identity or account-only lockout', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-sqlite-limiter-'));
  const databasePath=join(root,'limiter.sqlite');
  const secret=randomBytes(32);
  let stores=[];
  t.after(async()=>{
    for(const store of stores){try{store.close();}catch{}}
    secret.fill(0);
    await rm(root,{recursive:true,force:true});
  });
  const firstStore=new Store(databasePath);
  const secondStore=new Store(databasePath,{migrate:false});
  stores=[firstStore,secondStore];
  const first=new SqliteLoginAttemptLimiter({store:firstStore});
  const second=new SqliteLoginAttemptLimiter({store:secondStore});
  const rawAccount='Raw-Account-Limiter-Canary';
  const rawNetwork='socket-ip:198.51.100.44';
  const keys=deriveLoginLimitKeys({secret,account:rawAccount,networkCohort:rawNetwork});

  const concurrent=await Promise.all([
    first.reserve({...keys,now:10_000,mutationPolicy:ACTIVE_MUTATION_POLICY}),
    second.reserve({...keys,now:10_000,mutationPolicy:ACTIVE_MUTATION_POLICY}),
    first.reserve({...keys,now:10_000,mutationPolicy:ACTIVE_MUTATION_POLICY}),
  ]);
  assert.equal(concurrent.filter((entry)=>entry.allowed).length,2);
  assert.equal(concurrent.filter((entry)=>!entry.allowed).length,1);
  for(const reservation of concurrent.filter((entry)=>entry.allowed)){
    await second.finish({reservationId:reservation.reservationId,outcome:LOGIN_LIMIT_OUTCOME.FAILURE,now:10_001,mutationPolicy:ACTIVE_MUTATION_POLICY});
  }
  for(let attempt=0;attempt<3;attempt+=1){
    const reservation=await (attempt%2===0?first:second).reserve({...keys,now:10_010+attempt,mutationPolicy:ACTIVE_MUTATION_POLICY});
    assert.equal(reservation.allowed,true);
    await first.finish({reservationId:reservation.reservationId,outcome:LOGIN_LIMIT_OUTCOME.FAILURE,now:10_010+attempt,mutationPolicy:ACTIVE_MUTATION_POLICY});
  }

  firstStore.close();
  secondStore.close();
  stores=[];
  const restartedStore=new Store(databasePath,{migrate:false});
  stores=[restartedStore];
  const restarted=new SqliteLoginAttemptLimiter({store:restartedStore});
  const bucketCountBefore=restartedStore.db.prepare('SELECT COUNT(*) AS count FROM login_limiter_buckets').get().count;
  const denied=await restarted.reserve({...keys,now:11_000,mutationPolicy:ACTIVE_MUTATION_POLICY});
  assert.equal(denied.allowed,false);
  assert.ok(denied.retryAfterMs>0);
  assert.equal(restartedStore.db.prepare('SELECT COUNT(*) AS count FROM login_limiter_buckets').get().count,bucketCountBefore);

  const cleanKeys=deriveLoginLimitKeys({secret,account:rawAccount,networkCohort:'socket-ip:198.51.100.45'});
  const clean=await restarted.reserve({...cleanKeys,now:11_000,mutationPolicy:ACTIVE_MUTATION_POLICY});
  assert.equal(clean.allowed,true);
  await restarted.finish({reservationId:clean.reservationId,outcome:LOGIN_LIMIT_OUTCOME.SUCCESS,now:11_001,mutationPolicy:ACTIVE_MUTATION_POLICY});
  const persisted=JSON.stringify({
    buckets:restartedStore.db.prepare('SELECT * FROM login_limiter_buckets ORDER BY dimension,key_hash').all(),
    reservations:restartedStore.db.prepare('SELECT * FROM login_limiter_reservations ORDER BY id').all(),
  });
  assert.equal(persisted.includes(rawAccount),false);
  assert.equal(persisted.includes(rawNetwork),false);
  assert.ok(restartedStore.db.prepare('SELECT key_hash FROM login_limiter_buckets').all().every((row)=>/^[0-9a-f]{64}$/.test(row.key_hash)));
  restartedStore.close();
  stores=[];
  for(const path of [databasePath,`${databasePath}-wal`]){
    const bytes=await readFile(path).catch((error)=>error?.code==='ENOENT'?Buffer.alloc(0):Promise.reject(error));
    assert.equal(bytes.includes(Buffer.from(rawAccount)),false);
    assert.equal(bytes.includes(Buffer.from(rawNetwork)),false);
  }
});

test('runtime release health is source-anchored in production and exposes only safe fields', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-release-health-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const sourceSha='a'.repeat(40);
  const metadata=createReleaseMetadata({
    packageVersion:'0.1.0',
    sourceSha,
    sourceEpoch:1_700_000_000,
    migrations:{minimum:1,maximum:4,current:4},
  });
  const metadataPath=join(root,'release.json');
  await writeFile(metadataPath,`${JSON.stringify(metadata)}\n`,{mode:0o444});
  if(process.platform!=='win32')await chmod(metadataPath,0o444);
  const config={production:true,executionMode:'frozen',releaseMetadata:Object.freeze({version:1,sourceSha})};
  const health=await readRuntimeReleaseHealth(config,4,{metadataPath,packageVersion:'0.1.0'});
  assert.deepEqual(health,{
    packageVersion:'0.1.0',releaseSha:sourceSha,migrationVersion:4,
    supportedMigrationVersions:{minimum:1,maximum:4},executionMode:'frozen',
  });
  assert.deepEqual(Object.keys(health),['packageVersion','releaseSha','migrationVersion','supportedMigrationVersions','executionMode']);
  await assert.rejects(readRuntimeReleaseHealth({...config,releaseMetadata:undefined},4,{metadataPath,packageVersion:'0.1.0'}),{code:'RELEASE_METADATA_INVALID'});
  await assert.rejects(readRuntimeReleaseHealth({...config,releaseMetadata:{version:1,sourceSha:'b'.repeat(40)}},4,{metadataPath,packageVersion:'0.1.0'}),{code:'RELEASE_METADATA_INVALID'});
  await assert.rejects(readRuntimeReleaseHealth({...config,releaseMetadata:{version:1,sourceSha,accountId:'binding-canary'}},4,{metadataPath,packageVersion:'0.1.0'}),{code:'RELEASE_METADATA_INVALID'});
  const symbolExpectation={version:1,sourceSha};
  symbolExpectation[Symbol('binding-canary')]=true;
  await assert.rejects(readRuntimeReleaseHealth({...config,releaseMetadata:symbolExpectation},4,{metadataPath,packageVersion:'0.1.0'}),{code:'RELEASE_METADATA_INVALID'});
  await assert.rejects(readRuntimeReleaseHealth(config,4,{metadataPath:join(root,'missing.json'),packageVersion:'0.1.0'}),{code:'RELEASE_METADATA_INVALID'});
  const development=await readRuntimeReleaseHealth({production:false,executionMode:'restore-verify'},4,{metadataPath:join(root,'missing.json'),packageVersion:'0.1.0'});
  assert.equal(development.releaseSha,'development');
});

test('main injects the durable limiter and release projection without weakening startup fences', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-main-health-'));
  const authRoot=randomBytes(32),fingerprintKey=randomBytes(32),loginRateLimitKey=randomBytes(32);
  let system=null;
  t.after(async()=>{
    if(system)await system.stop();
    authRoot.fill(0);fingerprintKey.fill(0);loginRateLimitKey.fill(0);
    await rm(root,{recursive:true,force:true});
  });
  const port=await freePort();
  system=await startSystem({
    version:1,host:'127.0.0.1',port,origin:`http://127.0.0.1:${port}`,
    production:false,tlsTermination:'none',trustProxyHeaders:false,sessionCookieSecure:false,
    databasePath:join(root,'system.sqlite'),webRoot:join(process.cwd(),'src','web'),
    authRoot,fingerprintKey,loginRateLimitKey,workerIntervalMs:60_000,workerLeaseMs:60_000,
  });
  assert.ok(system.service.loginLimiter instanceof SqliteLoginAttemptLimiter);
  assert.equal(system.mutationDispatchEnabled,true);
  for(const path of ['/health/live','/health/ready']){
    const response=await fetch(`http://127.0.0.1:${port}${path}`);
    assert.equal(response.status,200);
    const data=(await response.json()).data;
    assert.equal(data.releaseSha,'development');
    assert.equal(data.migrationVersion,4);
    assert.deepEqual(data.supportedMigrationVersions,{minimum:1,maximum:4});
    assert.equal(data.executionMode,'active');
    assert.deepEqual(Object.keys(data).sort(),path.endsWith('/live')
      ? ['executionMode','migrationVersion','packageVersion','releaseSha','status','supportedMigrationVersions'].sort()
      : ['executionMode','migrationVersion','packageVersion','releaseSha','setupRequired','status','supportedMigrationVersions'].sort());
  }
});

test('Durable Object limiter serializes Worker contexts and survives restart without raw identities', async () => {
  const harness = durableLimiterHarness();
  const first = new DurableObjectLoginAttemptLimiter({ namespace:harness.namespace });
  const second = new DurableObjectLoginAttemptLimiter({ namespace:harness.namespace });
  const secret = randomBytes(32);
  const keys = deriveLoginLimitKeys({ secret, account:'raw-user-canary', networkCohort:'socket-ip:198.51.100.10' });
  try {
    const reservations = await Promise.all([
      first.reserve({ ...keys, now:1_000 }),
      second.reserve({ ...keys, now:1_000 }),
      first.reserve({ ...keys, now:1_000 }),
    ]);
    assert.equal(reservations.filter((entry)=>entry.allowed).length,2);
    assert.equal(reservations.filter((entry)=>!entry.allowed).length,1);
    for (const reservation of reservations.filter((entry)=>entry.allowed)) {
      await first.finish({ reservationId:reservation.reservationId, outcome:LOGIN_LIMIT_OUTCOME.FAILURE, now:1_001 });
    }
    for (let attempt=0; attempt<3; attempt+=1) {
      const reservation=await second.reserve({ ...keys, now:1_002+attempt });
      assert.equal(reservation.allowed,true);
      await second.finish({ reservationId:reservation.reservationId, outcome:LOGIN_LIMIT_OUTCOME.FAILURE, now:1_002+attempt });
    }
    harness.restart();
    const afterRestart = new DurableObjectLoginAttemptLimiter({ namespace:harness.namespace });
    const denied = await afterRestart.reserve({ ...keys, now:2_000 });
    assert.equal(denied.allowed,false);
    assert.ok(denied.retryAfterMs>0);
    const persisted = JSON.stringify([...harness.storage.values.entries()]);
    assert.equal(persisted.includes('raw-user-canary'),false);
    assert.equal(persisted.includes('198.51.100.10'),false);
    assert.ok([...harness.storage.values.values()].every((value)=>JSON.stringify(value).length<512));
  } finally {
    secret.fill(0);
  }
});

test('Durable Object limiter enforces pair network global TTL and pair success reset', async () => {
  const policy = Object.freeze({
    version:1, windowMs:2_000, bucketTtlMs:5_000, reservationTtlMs:1_000,
    pairFailureLimit:2, pairInFlightLimit:1, networkFailureLimit:2, networkInFlightLimit:2,
    globalFailureLimit:3, globalInFlightLimit:3, maximumBuckets:100, maximumReservations:20,
  });
  const secret = randomBytes(32);
  try {
    const networkHarness=durableLimiterHarness(policy);
    const networkLimiter=new DurableObjectLoginAttemptLimiter({namespace:networkHarness.namespace});
    const fail=async(keys,now)=>{const reservation=await networkLimiter.reserve({...keys,now});assert.equal(reservation.allowed,true);await networkLimiter.finish({reservationId:reservation.reservationId,outcome:LOGIN_LIMIT_OUTCOME.FAILURE,now});};
    const sharedA=deriveLoginLimitKeys({secret,account:'alpha',networkCohort:'socket-ip:203.0.113.1'});
    const sharedB=deriveLoginLimitKeys({secret,account:'beta',networkCohort:'socket-ip:203.0.113.1'});
    await fail(sharedA,10_000);
    await fail(sharedB,10_001);
    assert.equal((await networkLimiter.reserve({...deriveLoginLimitKeys({secret,account:'gamma',networkCohort:'socket-ip:203.0.113.1'}),now:10_002})).allowed,false);
    assert.equal((await networkLimiter.reserve({...deriveLoginLimitKeys({secret,account:'alpha',networkCohort:'socket-ip:203.0.113.2'}),now:10_002})).allowed,true);

    const resetPolicy=Object.freeze({...policy,networkFailureLimit:10,globalFailureLimit:10});
    const resetHarness=durableLimiterHarness(resetPolicy);
    const resetLimiter=new DurableObjectLoginAttemptLimiter({namespace:resetHarness.namespace});
    const resetKeys=deriveLoginLimitKeys({secret,account:'reset-user',networkCohort:'socket-ip:192.0.2.1'});
    let reservation=await resetLimiter.reserve({...resetKeys,now:20_000});
    await resetLimiter.finish({reservationId:reservation.reservationId,outcome:LOGIN_LIMIT_OUTCOME.FAILURE,now:20_000});
    reservation=await resetLimiter.reserve({...resetKeys,now:20_001});
    await resetLimiter.finish({reservationId:reservation.reservationId,outcome:LOGIN_LIMIT_OUTCOME.SUCCESS,now:20_001});
    reservation=await resetLimiter.reserve({...resetKeys,now:20_002});
    await resetLimiter.finish({reservationId:reservation.reservationId,outcome:LOGIN_LIMIT_OUTCOME.FAILURE,now:20_002});
    assert.equal((await resetLimiter.reserve({...resetKeys,now:20_003})).allowed,true);

    const ttlHarness=durableLimiterHarness(policy);
    const ttlLimiter=new DurableObjectLoginAttemptLimiter({namespace:ttlHarness.namespace});
    const ttlKeys=deriveLoginLimitKeys({secret,account:'ttl-user',networkCohort:'socket-ip:192.0.2.2'});
    const held=await ttlLimiter.reserve({...ttlKeys,now:30_000});
    assert.equal(held.allowed,true);
    assert.equal((await ttlLimiter.reserve({...ttlKeys,now:30_999})).allowed,false);
    assert.equal((await ttlLimiter.reserve({...ttlKeys,now:31_000})).allowed,true);

    const globalHarness=durableLimiterHarness(policy);
    const globalLimiter=new DurableObjectLoginAttemptLimiter({namespace:globalHarness.namespace});
    for(let attempt=0;attempt<3;attempt+=1){
      const keys=deriveLoginLimitKeys({secret,account:`global-${attempt}`,networkCohort:`socket-ip:198.51.100.${attempt+1}`});
      const current=await globalLimiter.reserve({...keys,now:40_000+attempt});
      await globalLimiter.finish({reservationId:current.reservationId,outcome:LOGIN_LIMIT_OUTCOME.FAILURE,now:40_000+attempt});
    }
    const globalKeys=deriveLoginLimitKeys({secret,account:'global-denied',networkCohort:'socket-ip:198.51.100.20'});
    assert.equal((await globalLimiter.reserve({...globalKeys,now:40_010})).allowed,false);
    const storedBeforeDenials=globalHarness.storage.values.size;
    for(let attempt=0;attempt<20;attempt+=1){
      const deniedKeys=deriveLoginLimitKeys({secret,account:`denied-${attempt}`,networkCohort:`socket-ip:203.0.113.${attempt+1}`});
      assert.equal((await globalLimiter.reserve({...deniedKeys,now:40_011+attempt})).allowed,false);
    }
    assert.equal(globalHarness.storage.values.size,storedBeforeDenials);
    assert.equal((await globalLimiter.reserve({...globalKeys,now:42_002})).allowed,true);
  } finally {
    secret.fill(0);
  }
});

test('Durable limiter drains old capacity and rejects corrupted bucket order', async () => {
  const highPolicy=Object.freeze({version:1,windowMs:2_000,bucketTtlMs:5_000,reservationTtlMs:1_000,pairFailureLimit:2,pairInFlightLimit:2,networkFailureLimit:4,networkInFlightLimit:4,globalFailureLimit:4,globalInFlightLimit:4,maximumBuckets:30,maximumReservations:4});
  const lowerPolicy=Object.freeze({...highPolicy,networkInFlightLimit:2,globalInFlightLimit:2,maximumBuckets:20,maximumReservations:2});
  const secret=randomBytes(32);
  try{
    const harness=durableLimiterHarness(highPolicy);
    const limiter=new DurableObjectLoginAttemptLimiter({namespace:harness.namespace});
    for(let attempt=0;attempt<4;attempt+=1){
      const keys=deriveLoginLimitKeys({secret,account:`capacity-${attempt}`,networkCohort:`socket-ip:192.0.2.${attempt+10}`});
      assert.equal((await limiter.reserve({...keys,now:50_000})).allowed,true);
    }
    harness.restart(lowerPolicy);
    const afterReduction=new DurableObjectLoginAttemptLimiter({namespace:harness.namespace});
    const fresh=deriveLoginLimitKeys({secret,account:'fresh',networkCohort:'socket-ip:192.0.2.99'});
    assert.equal((await afterReduction.reserve({...fresh,now:51_000})).allowed,true);

    const keys=deriveLoginLimitKeys({secret,account:'corrupt',networkCohort:'socket-ip:192.0.2.100'});
    const reservationId=randomUUID();
    const transition=reserveDurableLoginAttempt(undefined,{...keys,reservationId,now:60_000},highPolicy);
    transition.state.reservations[reservationId].bucketIds.reverse();
    assert.throws(()=>finishDurableLoginAttempt(transition.state,{reservationId,outcome:LOGIN_LIMIT_OUTCOME.SUCCESS,now:60_001},highPolicy),/reservation buckets/);
  }finally{secret.fill(0);}
});

test('Durable limiter paginates bounded bucket and reservation records', async () => {
  const policy=Object.freeze({version:1,windowMs:2_000,bucketTtlMs:5_000,reservationTtlMs:1_000,pairFailureLimit:1,pairInFlightLimit:1,networkFailureLimit:1,networkInFlightLimit:1,globalFailureLimit:1,globalInFlightLimit:150,maximumBuckets:400,maximumReservations:150});
  const secret=randomBytes(32);
  try{
    const harness=durableLimiterHarness(policy);
    const limiter=new DurableObjectLoginAttemptLimiter({namespace:harness.namespace});
    for(let attempt=0;attempt<130;attempt+=1){
      const keys=deriveLoginLimitKeys({secret,account:`page-${attempt}`,networkCohort:`trusted-cohort-${attempt}`});
      assert.equal((await limiter.reserve({...keys,now:70_000})).allowed,true);
    }
    harness.restart();
    const restarted=new DurableObjectLoginAttemptLimiter({namespace:harness.namespace});
    const finalKeys=deriveLoginLimitKeys({secret,account:'page-final',networkCohort:'trusted-cohort-final'});
    assert.equal((await restarted.reserve({...finalKeys,now:70_001})).allowed,true);
  }finally{secret.fill(0);}
});

test('Durable Object adapter rejects non-authoritative bindings malformed allows and outages', async () => {
  assert.throws(()=>new DurableObjectLoginAttemptLimiter({namespace:{limit(){return {success:true};}}}),/Durable Object namespace/);
  const secret=randomBytes(32);
  try{
    const keys=deriveLoginLimitKeys({secret,account:'user',networkCohort:'socket-ip:127.0.0.1'});
    const outage=new DurableObjectLoginAttemptLimiter({namespace:{idFromName:(name)=>name,get:()=>({fetch:async()=>{throw new Error('outage-canary');}})}});
    await assert.rejects(outage.reserve({...keys,now:1_000}),/outage-canary/);
    const malformed=new DurableObjectLoginAttemptLimiter({namespace:{idFromName:(name)=>name,get:()=>({fetch:async(request)=>{
      const body=await request.json();
      return new Response(JSON.stringify({allowed:true,reservationId:body.reservationId}),{status:200,headers:{'content-type':'application/json'}});
    }})}});
    await assert.rejects(malformed.reserve({...keys,now:1_000}),/invalid reservation/);
    const extraField=new DurableObjectLoginAttemptLimiter({namespace:{idFromName:(name)=>name,get:()=>({fetch:async(request)=>{
      const body=await request.json();
      return new Response(JSON.stringify({allowed:true,reservationId:body.reservationId,retryAfterMs:0,outerShed:true}),{status:200,headers:{'content-type':'application/json'}});
    }})}});
    await assert.rejects(extraField.reserve({...keys,now:1_000}),/invalid reservation/);
  }finally{secret.fill(0);}
});
