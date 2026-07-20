import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Store } from '../../src/db/store.mjs';
import { SystemService } from '../../src/services/system.mjs';
import { createApp } from '../../src/server/app.mjs';

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-session-'));
  const store = new Store(join(root, 'data.sqlite'));
  const authRoot = randomBytes(32);
  const fingerprintKey = randomBytes(32);
  const service = new SystemService({ store, authRoot, fingerprintKey });
  const user = await service.createUser({ username:'session-user', displayName:'Session User', password:'session test password', roles:['REQUESTER'] });
  const enrollment = service.enrollment(user.id);
  const config = { webRoot:join(process.cwd(),'src','web'), origin:null, sessionCookieSecure:true };
  const app = createApp({ service, config });
  await new Promise((resolve) => app.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${app.address().port}`;
  config.origin = url;
  t.after(async () => {
    await new Promise((resolve) => app.close(resolve));
    store.close(); authRoot.fill(0); fingerprintKey.fill(0);
    await rm(root, { recursive:true, force:true });
  });
  return { store, service, user, enrollment, url, origin:url };
}

async function login(f) {
  const response = await fetch(`${f.url}/api/v1/auth/login`, {
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({username:'session-user',password:'session test password',totp:f.enrollment.currentCode}),
  });
  assert.equal(response.status,200);
  return { body:await response.json(), cookie:response.headers.get('set-cookie').split(';',1)[0] };
}

function sessionToken(cookie) {
  const match = /^sp_session=([^;]+)/.exec(cookie);
  assert.ok(match);
  return match[1];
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

test('session recovery rotates CSRF and the replacement authorizes mutation', async (t) => {
  const f = await fixture(t);
  const signedIn = await login(f);
  const original = signedIn.body.data.csrfToken;
  const recoveredResponse = await fetch(`${f.url}/api/v1/auth/session`, { headers:{cookie:signedIn.cookie} });
  assert.equal(recoveredResponse.status,200);
  const recovered = await recoveredResponse.json();
  assert.ok(recovered.data.csrfToken);
  assert.notEqual(recovered.data.csrfToken,original);

  const stale = await protectedMutation(f,signedIn.cookie,original);
  assert.equal(stale.status,403);
  const current = await protectedMutation(f,signedIn.cookie,recovered.data.csrfToken);
  assert.notEqual(current.status,403);
});

test('compare-and-swap permits only one rotation from the same session snapshot', async (t) => {
  const f = await fixture(t);
  const signedIn = await login(f);
  const token = sessionToken(signedIn.cookie);
  const firstSnapshot = f.service.authenticate(token);
  const racingSnapshot = f.service.authenticate(token);
  const recovered = f.service.recoverSession(firstSnapshot);
  assert.throws(() => f.service.recoverSession(racingSnapshot), { code:'SESSION_CHANGED' });
  const current = f.service.authenticate(token);
  assert.doesNotThrow(() => f.service.requireMutation(current,recovered.csrfToken,f.origin,f.origin));
});

test('missing revoked expired and disabled sessions disclose no CSRF token', async (t) => {
  const f = await fixture(t);
  const missing = await fetch(`${f.url}/api/v1/auth/session`);
  assert.equal(missing.status,401);
  assert.equal(JSON.stringify(await missing.json()).includes('csrfToken'),false);

  const signedIn = await login(f);
  await fetch(`${f.url}/api/v1/auth/logout`, { method:'POST', headers:{cookie:signedIn.cookie} });
  const revoked = await fetch(`${f.url}/api/v1/auth/session`, { headers:{cookie:signedIn.cookie} });
  assert.equal(revoked.status,401);
  assert.equal(JSON.stringify(await revoked.json()).includes('csrfToken'),false);

  const tokenHash = f.store.db.prepare('SELECT token_hash FROM sessions ORDER BY created_at DESC LIMIT 1').get().token_hash;
  f.store.db.prepare('UPDATE sessions SET revoked_at=NULL,expires_at=0 WHERE token_hash=?').run(tokenHash);
  const expired = await fetch(`${f.url}/api/v1/auth/session`, { headers:{cookie:signedIn.cookie} });
  assert.equal(expired.status,401);
  assert.equal(JSON.stringify(await expired.json()).includes('csrfToken'),false);

  f.store.db.prepare('UPDATE sessions SET expires_at=?,revoked_at=NULL WHERE token_hash=?').run(Date.now()+60_000,tokenHash);
  f.store.db.prepare('UPDATE users SET disabled_at=? WHERE id=?').run(Date.now(),f.user.id);
  const disabled = await fetch(`${f.url}/api/v1/auth/session`, { headers:{cookie:signedIn.cookie} });
  assert.equal(disabled.status,401);
  assert.equal(JSON.stringify(await disabled.json()).includes('csrfToken'),false);
});
