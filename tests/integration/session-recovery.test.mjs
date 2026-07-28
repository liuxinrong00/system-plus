import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Store } from '../../src/db/store.mjs';
import { SystemService } from '../../src/services/system.mjs';
import { createApp } from '../../src/server/app.mjs';
import { SqliteLoginAttemptLimiter } from '../../src/security/login-limiter.mjs';
import { SESSION_DEADLINE_HEADERS } from '../../src/web/contracts.mjs';

async function fixture(t, options = {}) {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-session-'));
  const store = new Store(join(root, 'data.sqlite'));
  const authRoot = randomBytes(32);
  const fingerprintKey = randomBytes(32);
  const loginRateLimitKey = randomBytes(32);
  const loginLimiter = new SqliteLoginAttemptLimiter({ store });
  const clock = options.clock ?? Date;
  const service = new SystemService({
    store,
    authRoot,
    fingerprintKey,
    loginRateLimitKey,
    loginLimiter,
    clock,
    config: {
      sessionIdleMs:options.sessionIdleMs ?? 30 * 60_000,
      sessionAbsoluteMs:options.sessionAbsoluteMs ?? 8 * 60 * 60_000,
    },
  });
  const user = await service.createUser({ username:'session-user', displayName:'Session User', password:'session test password', roles:['REQUESTER'] });
  const enrollment = service.enrollment(user.id);
  const config = { webRoot:join(process.cwd(),'src','web'), origin:null, sessionCookieSecure:false };
  const app = createApp({ service, config });
  await new Promise((resolve) => app.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${app.address().port}`;
  config.origin = url;
  t.after(async () => {
    await new Promise((resolve) => app.close(resolve));
    service.close();
    store.close();
    authRoot.fill(0);
    fingerprintKey.fill(0);
    loginRateLimitKey.fill(0);
    await rm(root, { recursive:true, force:true });
  });
  return { store, service, user, enrollment, url, origin:url, clock };
}

async function login(f) {
  const response = await fetch(`${f.url}/api/v1/auth/login`, {
    method:'POST',
    headers:{origin:f.origin,'content-type':'application/json'},
    body:JSON.stringify({username:'session-user',password:'session test password',totp:f.enrollment.currentCode}),
  });
  const body = await response.json();
  assert.equal(response.status,200,JSON.stringify({code:body.code,detail:body.detail}));
  const setCookie=response.headers.get('set-cookie');
  assert.ok(setCookie);
  return { body, cookie:setCookie.split(';',1)[0], setCookie };
}

function sessionToken(cookie) {
  const match = /^sp_session=([^;]+)/.exec(cookie);
  assert.ok(match);
  return match[1];
}

function latestSessionRow(store) {
  return store.db.prepare('SELECT * FROM sessions ORDER BY created_at DESC LIMIT 1').get();
}

async function protectedMutation(f, cookie, csrfToken) {
  return fetch(`${f.url}/api/v1/operations`, {
    method:'POST',
    headers:{
      cookie,
      origin:f.origin,
      'content-type':'application/json',
      'x-csrf-token':csrfToken,
      'idempotency-key':randomUUID(),
    },
    body:'{}',
  });
}

function logout(f, cookie, csrfToken, origin = f.origin) {
  const headers={origin};
  if(cookie!==undefined)headers.cookie=cookie;
  if(csrfToken!==undefined)headers['x-csrf-token']=csrfToken;
  return fetch(`${f.url}/api/v1/auth/logout`,{method:'POST',headers});
}

function assertClearedCookie(response, secure = false) {
  const value=response.headers.get('set-cookie');
  assert.ok(value);
  assert.match(value,/^sp_session=; Path=\/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly;/);
  assert.equal(value.includes('; Secure;'),secure);
  assert.match(value,/; SameSite=Strict$/);
}

test('session recovery rotates CSRF and the replacement authorizes mutation', async (t) => {
  const f = await fixture(t);
  const signedIn = await login(f);
  const original = signedIn.body.data.csrfToken;
  const recoveredResponse = await fetch(`${f.url}/api/v1/auth/session`, { headers:{cookie:signedIn.cookie} });
  assert.equal(recoveredResponse.status,200);
  const recovered = await recoveredResponse.json();
  assert.ok(recovered.data.csrfToken);
  assert.notEqual(recovered.data.csrfToken,original);
  assert.ok(recovered.data.expiresAt<=recovered.data.absoluteExpiresAt);

  const stale = await protectedMutation(f,signedIn.cookie,original);
  assert.equal(stale.status,403);
  const current = await protectedMutation(f,signedIn.cookie,recovered.data.csrfToken);
  assert.notEqual(current.status,403);
});

test('sliding activity and recovery expose effective expiry capped by the immutable absolute deadline', async (t) => {
  const base=1_700_000_000_000;
  const clock={value:base,now(){return this.value;}};
  const f=await fixture(t,{clock,sessionIdleMs:1_000,sessionAbsoluteMs:3_000});
  const signedIn=await login(f);
  const token=sessionToken(signedIn.cookie);
  assert.equal(signedIn.body.data.expiresAt,base+1_000);
  assert.equal(signedIn.body.data.absoluteExpiresAt,base+3_000);

  clock.value=base+500;
  const first=f.service.authenticate(token);
  assert.equal(first.expiresAt,base+1_500);
  assert.equal(first.absoluteExpiresAt,base+3_000);

  clock.value=base+1_400;
  const snapshot=f.service.authenticate(token,{slide:false});
  const recovered=f.service.recoverSession(snapshot);
  assert.equal(recovered.expiresAt,base+2_400);
  assert.equal(recovered.absoluteExpiresAt,base+3_000);

  clock.value=base+2_300;
  assert.equal(f.service.authenticate(token).expiresAt,base+3_000);
  clock.value=base+2_999;
  assert.equal(f.service.authenticate(token).expiresAt,base+3_000);
  clock.value=base+3_000;
  assert.throws(()=>f.service.authenticate(token),{code:'AUTHENTICATION_REQUIRED',status:401});
});

test('protected read returns persisted deadlines in headers without changing resource JSON',async(t)=>{
  const base=1_700_050_000_000;
  const clock={value:base,now(){return this.value;}};
  const f=await fixture(t,{clock,sessionIdleMs:1_000,sessionAbsoluteMs:3_000});
  const signedIn=await login(f);
  clock.value=base+500;
  const response=await fetch(`${f.url}/api/v1/pools`,{headers:{cookie:signedIn.cookie}});
  assert.equal(response.status,200);
  const payload=await response.json();
  assert.deepEqual(payload.data,[]);
  assert.equal(Object.hasOwn(payload.data,'expiresAt'),false);
  assert.equal(Object.hasOwn(payload.data,'absoluteExpiresAt'),false);
  assert.equal(response.headers.get(SESSION_DEADLINE_HEADERS.expiresAt),String(base+1_500));
  assert.equal(response.headers.get(SESSION_DEADLINE_HEADERS.absoluteExpiresAt),String(base+3_000));
  const persisted=latestSessionRow(f.store);
  assert.equal(persisted.expires_at,base+1_500);
  assert.equal(persisted.absolute_expires_at,base+3_000);
});

test('idle and absolute equality are expired and never rotate CSRF', async (t) => {
  const base=1_700_100_000_000;
  const clock={value:base,now(){return this.value;}};
  const f=await fixture(t,{clock,sessionIdleMs:1_000,sessionAbsoluteMs:3_000});
  const signedIn=await login(f);
  const before=latestSessionRow(f.store);
  clock.value=before.expires_at;
  const response=await fetch(`${f.url}/api/v1/auth/session`,{headers:{cookie:signedIn.cookie}});
  assert.equal(response.status,401);
  assert.equal(JSON.stringify(await response.json()).includes('csrfToken'),false);
  const after=latestSessionRow(f.store);
  assert.equal(after.csrf_hash,before.csrf_hash);
  assert.equal(after.expires_at,before.expires_at);
});

test('compare-and-swap permits only one recovery from the same session snapshot', async (t) => {
  const f = await fixture(t);
  const signedIn = await login(f);
  const token = sessionToken(signedIn.cookie);
  const firstSnapshot = f.service.authenticate(token,{slide:false});
  const racingSnapshot = f.service.authenticate(token,{slide:false});
  const recovered = f.service.recoverSession(firstSnapshot);
  assert.throws(() => f.service.recoverSession(racingSnapshot), { code:'SESSION_CHANGED', status:409 });
  const current = f.service.authenticate(token,{slide:false});
  assert.doesNotThrow(() => f.service.requireMutation(current,recovered.csrfToken));
});

test('live logout requires current CSRF while dead sessions clear exactly and never slide or re-revoke', async (t) => {
  const base=1_700_200_000_000;
  const clock={value:base,now(){return this.value;}};
  const f=await fixture(t,{clock,sessionIdleMs:1_000,sessionAbsoluteMs:3_000});
  let revokeCalls=0;
  const revokeSession=f.store.revokeSession.bind(f.store);
  f.store.revokeSession=(...args)=>{revokeCalls+=1;return revokeSession(...args);};

  const absent=await logout(f);
  assert.equal(absent.status,200);
  assertClearedCookie(absent);
  assert.equal(revokeCalls,0);

  const signedIn=await login(f);
  const csrf=signedIn.body.data.csrfToken;
  const original=latestSessionRow(f.store);
  clock.value=base+400;

  for(const proof of [undefined,'wrong-csrf-proof']){
    const denied=await logout(f,signedIn.cookie,proof);
    assert.equal(denied.status,403);
    assert.equal(denied.headers.get('set-cookie'),null);
    assert.equal(latestSessionRow(f.store).revoked_at,null);
    assert.equal(revokeCalls,0);
  }
  const crossSite=await logout(f,signedIn.cookie,csrf,'https://attacker.invalid');
  assert.equal(crossSite.status,403);
  assert.equal(crossSite.headers.get('set-cookie'),null);
  assert.equal(revokeCalls,0);

  const valid=await logout(f,signedIn.cookie,csrf);
  assert.equal(valid.status,200);
  assertClearedCookie(valid);
  const revoked=latestSessionRow(f.store);
  assert.equal(revoked.revoked_at,clock.value);
  assert.equal(revoked.expires_at,original.expires_at);
  assert.equal(revokeCalls,1);

  const repeated=await logout(f,signedIn.cookie,csrf);
  assert.equal(repeated.status,200);
  assertClearedCookie(repeated);
  assert.equal(latestSessionRow(f.store).revoked_at,clock.value);
  assert.equal(revokeCalls,1);

  f.store.db.prepare('UPDATE sessions SET revoked_at=NULL,expires_at=? WHERE token_hash=?').run(clock.value,revoked.token_hash);
  const expired=await logout(f,signedIn.cookie);
  assert.equal(expired.status,200);
  assertClearedCookie(expired);
  assert.equal(revokeCalls,1);
});

test('concurrent valid logout requests converge with one CAS winner', async (t) => {
  const f=await fixture(t);
  const signedIn=await login(f);
  let revokeCalls=0;
  const revokeSession=f.store.revokeSession.bind(f.store);
  f.store.revokeSession=(...args)=>{revokeCalls+=1;return revokeSession(...args);};
  const responses=await Promise.all([
    logout(f,signedIn.cookie,signedIn.body.data.csrfToken),
    logout(f,signedIn.cookie,signedIn.body.data.csrfToken),
  ]);
  for(const response of responses){assert.equal(response.status,200);assertClearedCookie(response);}
  assert.equal(revokeCalls,1);
  assert.notEqual(latestSessionRow(f.store).revoked_at,null);
});

test('missing revoked expired and disabled sessions disclose no CSRF token', async (t) => {
  const f = await fixture(t);
  const missing = await fetch(`${f.url}/api/v1/auth/session`);
  assert.equal(missing.status,401);
  assert.equal(JSON.stringify(await missing.json()).includes('csrfToken'),false);

  const signedIn = await login(f);
  const signedOut=await logout(f,signedIn.cookie,signedIn.body.data.csrfToken);
  assert.equal(signedOut.status,200);
  const revoked = await fetch(`${f.url}/api/v1/auth/session`, { headers:{cookie:signedIn.cookie} });
  assert.equal(revoked.status,401);
  assert.equal(JSON.stringify(await revoked.json()).includes('csrfToken'),false);

  const tokenHash = latestSessionRow(f.store).token_hash;
  f.store.db.prepare('UPDATE sessions SET revoked_at=NULL,expires_at=0 WHERE token_hash=?').run(tokenHash);
  const expired = await fetch(`${f.url}/api/v1/auth/session`, { headers:{cookie:signedIn.cookie} });
  assert.equal(expired.status,401);
  assert.equal(JSON.stringify(await expired.json()).includes('csrfToken'),false);

  f.store.db.prepare('UPDATE sessions SET expires_at=?,absolute_expires_at=?,revoked_at=NULL WHERE token_hash=?').run(Date.now()+60_000,Date.now()+120_000,tokenHash);
  f.store.db.prepare('UPDATE users SET disabled_at=? WHERE id=?').run(Date.now(),f.user.id);
  const disabled = await fetch(`${f.url}/api/v1/auth/session`, { headers:{cookie:signedIn.cookie} });
  assert.equal(disabled.status,401);
  assert.equal(JSON.stringify(await disabled.json()).includes('csrfToken'),false);
});
