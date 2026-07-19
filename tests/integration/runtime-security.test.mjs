import test from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { validateRuntimeTransport } from '../../src/config/runtime.mjs';
import { Store } from '../../src/db/store.mjs';
import { SystemService } from '../../src/services/system.mjs';
import { createApp } from '../../src/server/app.mjs';
import { startSystem } from '../../src/main.mjs';

const validProduction = Object.freeze({
  host: '0.0.0.0',
  port: 8443,
  production: true,
  tlsTermination: 'trusted-reverse-proxy',
  trustProxyHeaders: false,
  sessionCookieSecure: true,
  origin: 'https://system-plus.example',
});

function postJson(url, headers, body = '{}') {
  const target = new URL(url);
  return new Promise((resolve, reject) => {
    const pending = request({
      hostname:target.hostname, port:target.port, path:target.pathname, method:'POST',
      headers:{...headers,'content-length':Buffer.byteLength(body)},
    }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve({status:response.statusCode,body:JSON.parse(Buffer.concat(chunks).toString('utf8'))}));
    });
    pending.on('error', reject);
    pending.end(body);
  });
}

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
  await assert.rejects(startSystem({ host: '0.0.0.0' }), { code: 'INSECURE_TRANSPORT_CONFIG' });
});

test('explicit reverse-proxy TLS configuration is accepted', () => {
  const config = validateRuntimeTransport(validProduction);
  assert.equal(config.origin, 'https://system-plus.example');
  assert.equal(config.sessionCookieSecure, true);
  assert.equal(config.tlsTermination, 'trusted-reverse-proxy');
  assert.equal(config.trustProxyHeaders, false);
});

test('production cookies stay Secure and mutation origin is fixed', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-transport-'));
  const store = new Store(join(root, 'data.sqlite'));
  const authRoot = randomBytes(32);
  const fingerprintKey = randomBytes(32);
  const service = new SystemService({ store, authRoot, fingerprintKey });
  const user = await service.createUser({ username:'transport', displayName:'Transport', password:'transport test password', roles:['REQUESTER'] });
  const enrollment = service.enrollment(user.id);
  const config = { webRoot:join(process.cwd(),'src','web'), ...validProduction };
  const app = createApp({ service, config });
  await new Promise((resolve) => app.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${app.address().port}`;
  t.after(async () => {
    await new Promise((resolve) => app.close(resolve));
    store.close(); authRoot.fill(0); fingerprintKey.fill(0);
    await rm(root, { recursive:true, force:true });
  });

  const login = await fetch(`${url}/api/v1/auth/login`, {
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({username:'transport',password:'transport test password',totp:enrollment.currentCode}),
  });
  const loginBody = await login.json();
  const setCookie = login.headers.get('set-cookie');
  assert.match(setCookie, /; Secure;/);
  assert.match(setCookie, /; HttpOnly;/);
  assert.match(setCookie, /; SameSite=Strict$/);
  const cookie = setCookie.split(';', 1)[0];

  const mutationHeaders = {
    host:new URL(validProduction.origin).host,
    cookie,
    'content-type':'application/json',
    'x-csrf-token':loginBody.data.csrfToken,
    'idempotency-key':randomUUID(),
  };
  const denied = await postJson(`${url}/api/v1/operations`, {...mutationHeaders,origin:'https://attacker.example'});
  assert.equal(denied.status,403);
  const acceptedOrigin = await postJson(`${url}/api/v1/operations`, {...mutationHeaders,origin:validProduction.origin,'idempotency-key':randomUUID()});
  assert.notEqual(acceptedOrigin.status,403);

  const logout = await fetch(`${url}/api/v1/auth/logout`, { method:'POST', headers:{cookie} });
  const cleared = logout.headers.get('set-cookie');
  assert.match(cleared, /; Secure;/);
  assert.match(cleared, /; HttpOnly;/);
  assert.match(cleared, /; SameSite=Strict$/);
  assert.match(cleared, /Max-Age=0/);
});
