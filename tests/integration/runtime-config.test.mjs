import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { access, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import {
  RUNTIME_CONFIG_VERSION,
  EXPECTED_RELEASE_SOURCE_SHA_ENV,
  assembleRuntimeConfig,
  loadRuntimeConfig,
  loadExpectedReleaseIdentity,
  parseRuntimeConfigJson,
  parseRuntimeConfigV1,
  projectCloudflareBindings,
  projectRuntimeEnvironment,
  validateCloudflareBindingProjection,
  validateExpectedReleaseIdentity,
} from '../../src/config/runtime.mjs';
import { createDefaultCliPorts } from '../../src/cli/default-ports.mjs';
import { startSystem } from '../../src/main.mjs';

function assertCode(run, code) {
  assert.throws(run, (error) => error?.code === code && error?.safe === true && error?.status === 503);
}

async function assertRejectCode(run, code) {
  await assert.rejects(run, (error) => error?.code === code && error?.safe === true && error?.status === 503);
}

function secretAssembly() {
  return {
    authRoot:randomBytes(32),
    fingerprintKey:randomBytes(32),
    loginRateLimitKey:randomBytes(32),
  };
}

function clearSecrets(secrets) {
  secrets.authRoot.fill(0);
  secrets.fingerprintKey.fill(0);
  secrets.loginRateLimitKey.fill(0);
}

function bindingEnvironment() {
  return {
    SYSTEM_PLUS_DATABASE:{prepare(){},batch(){},exec(){}},
    SYSTEM_PLUS_LOGIN_LIMITER:{idFromName(){},get(){}},
    SYSTEM_PLUS_MUTATION_QUEUE:{send(){}},
    SYSTEM_PLUS_BACKUP_ARCHIVE:{get(){},put(){}},
    PROVIDER_OWNED_EXTRA:'ignored',
  };
}

test('valid version 1 runtime config normalizes transport, paths, durations, and writer identity', async (t) => {
  const baseDirectory = await mkdtemp(join(tmpdir(), 'system-plus-runtime-valid-'));
  t.after(() => rm(baseDirectory, { recursive:true, force:true }));
  const config = parseRuntimeConfigV1({
    version:1,
    host:'127.0.0.1',
    port:4310,
    production:false,
    origin:'http://127.0.0.1:4310',
    tlsTermination:'none',
    trustProxyHeaders:false,
    sessionCookieSecure:false,
    dataDirectory:'var/data',
    secretDirectory:'var/secrets',
    databasePath:'var/data/runtime.sqlite',
    webRoot:'web',
    targetConfigPath:'config/targets.json',
    auditPrivateKeyPath:'var/secrets/audit.pem',
    auditPublicKeyPath:'config/audit.pub',
    sessionIdleMs:60_000,
    sessionAbsoluteMs:120_000,
    reauthMs:10_000,
    planMs:180_000,
    workerIntervalMs:500,
    workerLeaseMs:5_000,
    reconciliationDelayMs:750,
    executionMode:'frozen',
    writerEpoch:9,
  }, { baseDirectory });

  assert.equal(config.version, RUNTIME_CONFIG_VERSION);
  assert.equal(config.origin, 'http://127.0.0.1:4310');
  assert.equal(config.dataDirectory, resolve(baseDirectory, 'var/data'));
  assert.equal(config.secretDirectory, resolve(baseDirectory, 'var/secrets'));
  assert.equal(config.databasePath, resolve(baseDirectory, 'var/data/runtime.sqlite'));
  assert.equal(config.webRoot, resolve(baseDirectory, 'web'));
  assert.equal(config.targetConfigPath, resolve(baseDirectory, 'config/targets.json'));
  assert.equal(config.executionMode, 'frozen');
  assert.equal(config.writerEpoch, 9);
  assert.equal(config.workerLeaseMs, 5_000);
  assert.ok(Object.isFrozen(config));
});

test('runtime config has stable wrong, missing, malformed, and unknown-key failures', () => {
  assertCode(() => parseRuntimeConfigV1({}), 'RUNTIME_CONFIG_VERSION_REQUIRED');
  assertCode(() => parseRuntimeConfigV1({version:2}), 'RUNTIME_CONFIG_VERSION_UNSUPPORTED');
  assertCode(() => parseRuntimeConfigV1({version:'1'}), 'RUNTIME_CONFIG_VERSION_UNSUPPORTED');
  assertCode(() => parseRuntimeConfigJson('{'), 'RUNTIME_CONFIG_MALFORMED');
  assertCode(() => parseRuntimeConfigJson('null'), 'RUNTIME_CONFIG_TYPE_INVALID');
  for (const key of ['unknown', 'authRoot', 'fingerprintKey', 'loginRateLimitKey', 'clock', 'adapters', 'bindings', 'releaseMetadata']) {
    assertCode(() => parseRuntimeConfigV1({version:1,[key]:true}), 'RUNTIME_CONFIG_UNKNOWN_KEY');
  }
  const symbol=Symbol('unknown');
  assertCode(()=>parseRuntimeConfigV1({version:1,[symbol]:true}),'RUNTIME_CONFIG_UNKNOWN_KEY');
});

test('every runtime primitive class rejects without coercion', () => {
  const invalid = [
    ['host', 127, 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['port', '3100', 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['production', 0, 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['origin', 3100, 'INSECURE_TRANSPORT_CONFIG'],
    ['tlsTermination', false, 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['trustProxyHeaders', 0, 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['sessionCookieSecure', 1, 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['dataDirectory', 1, 'RUNTIME_CONFIG_PATH_INVALID'],
    ['secretDirectory', false, 'RUNTIME_CONFIG_PATH_INVALID'],
    ['databasePath', {}, 'RUNTIME_CONFIG_PATH_INVALID'],
    ['webRoot', [], 'RUNTIME_CONFIG_PATH_INVALID'],
    ['targetConfigPath', null, 'RUNTIME_CONFIG_PATH_INVALID'],
    ['auditPrivateKeyPath', 1, 'RUNTIME_CONFIG_PATH_INVALID'],
    ['auditPublicKeyPath', 1, 'RUNTIME_CONFIG_PATH_INVALID'],
    ['sessionIdleMs', 1.5, 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['sessionAbsoluteMs', '1000', 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['reauthMs', true, 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['planMs', null, 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['workerIntervalMs', '50', 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['workerLeaseMs', 1.5, 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['reconciliationDelayMs', false, 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['executionMode', 1, 'RUNTIME_CONFIG_TYPE_INVALID'],
    ['writerEpoch', '1', 'RUNTIME_CONFIG_TYPE_INVALID'],
  ];
  for (const [field, value, code] of invalid) {
    assertCode(() => parseRuntimeConfigV1({version:1,[field]:value}), code);
  }
});

test('runtime enums and every bounded numeric class fail closed', () => {
  assertCode(() => parseRuntimeConfigV1({version:1,tlsTermination:'edge'}), 'RUNTIME_CONFIG_ENUM_INVALID');
  assertCode(() => parseRuntimeConfigV1({version:1,executionMode:'read-only'}), 'RUNTIME_CONFIG_ENUM_INVALID');
  const invalidRanges = [
    ['port', 0],
    ['sessionIdleMs', 999],
    ['sessionAbsoluteMs', 30 * 24 * 60 * 60_000 + 1],
    ['reauthMs', 999],
    ['planMs', 999],
    ['workerIntervalMs', 49],
    ['workerLeaseMs', 999],
    ['reconciliationDelayMs', -1],
    ['writerEpoch', 0],
  ];
  for (const [field, value] of invalidRanges) {
    assertCode(() => parseRuntimeConfigV1({version:1,[field]:value}), 'RUNTIME_CONFIG_RANGE_INVALID');
  }
});

test('runtime path, origin, transport, and cross-field relations fail closed', () => {
  assertCode(() => parseRuntimeConfigV1({version:1,dataDirectory:''}), 'RUNTIME_CONFIG_PATH_INVALID');
  assertCode(() => parseRuntimeConfigV1({version:1,databasePath:'bad\u0000path'}), 'RUNTIME_CONFIG_PATH_INVALID');
  assertCode(() => parseRuntimeConfigV1({version:1,origin:'http://127.0.0.1:3100/path'}), 'INSECURE_TRANSPORT_CONFIG');
  assertCode(() => parseRuntimeConfigV1({version:1,host:'0.0.0.0'}), 'INSECURE_TRANSPORT_CONFIG');
  assertCode(() => parseRuntimeConfigV1({version:1,sessionIdleMs:2_000,sessionAbsoluteMs:1_000}), 'RUNTIME_CONFIG_RELATION_INVALID');
  assertCode(() => parseRuntimeConfigV1({version:1,workerIntervalMs:2_000,workerLeaseMs:1_000}), 'RUNTIME_CONFIG_RELATION_INVALID');
});

test('PORT environment projection uses the same parser and file value has precedence', () => {
  const projected = projectRuntimeEnvironment({version:1}, {PORT:'4321'});
  assert.equal(parseRuntimeConfigV1(projected).port, 4321);
  assert.equal(parseRuntimeConfigJson('{"version":1}', {environment:{PORT:'4322'}}).port, 4322);
  assert.equal(parseRuntimeConfigJson('{"version":1,"port":4323}', {environment:{PORT:'9999'}}).port, 4323);
  assertCode(() => projectRuntimeEnvironment({version:1}, {PORT:'not-a-port'}), 'RUNTIME_CONFIG_ENV_INVALID');
  assertCode(() => projectRuntimeEnvironment({version:1}, {PORT:'65536'}), 'RUNTIME_CONFIG_ENV_INVALID');
});

test('invalid file config fails before data, secret, or database side effects', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-runtime-order-'));
  t.after(() => rm(root, { recursive:true, force:true }));
  const dataDirectory = join(root, 'must-not-exist', 'data');
  const configPath = join(root, 'runtime.json');
  await writeFile(configPath, JSON.stringify({
    version:1,
    dataDirectory,
    databasePath:join(dataDirectory, 'runtime.sqlite'),
    unknown:true,
  }));
  await assertRejectCode(loadRuntimeConfig(configPath), 'RUNTIME_CONFIG_UNKNOWN_KEY');
  await assert.rejects(access(dirname(dataDirectory)), { code:'ENOENT' });

  await writeFile(configPath, '{');
  await assertRejectCode(loadRuntimeConfig(configPath), 'RUNTIME_CONFIG_MALFORMED');
  await assert.rejects(access(dirname(dataDirectory)), { code:'ENOENT' });
});

test('local production loader requires one exact independent source SHA before secret or data side effects', async (t) => {
  const root=await mkdtemp(join(tmpdir(),'system-plus-production-identity-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const sideEffectRoot=join(root,'must-not-exist');
  const secretDirectory=join(sideEffectRoot,'secrets');
  const dataDirectory=join(sideEffectRoot,'data');
  const configPath=join(root,'runtime.json');
  const document={
    version:1,host:'127.0.0.1',port:4311,production:true,
    origin:'https://system-plus.test',tlsTermination:'trusted-reverse-proxy',
    trustProxyHeaders:false,sessionCookieSecure:true,secretDirectory,dataDirectory,
  };
  await writeFile(configPath,JSON.stringify(document));
  const sourceSha='a'.repeat(40);

  for(const value of [undefined,'development','A'.repeat(40),'a'.repeat(39),`${sourceSha} `]){
    const environment=value===undefined?{}:{[EXPECTED_RELEASE_SOURCE_SHA_ENV]:value};
    await assertRejectCode(loadRuntimeConfig(configPath,{environment}),'RELEASE_METADATA_INVALID');
    await assert.rejects(access(sideEffectRoot),{code:'ENOENT'});
  }
  const accessorEnvironment={};
  Object.defineProperty(accessorEnvironment,EXPECTED_RELEASE_SOURCE_SHA_ENV,{get(){throw new Error('must not execute');}});
  await assertRejectCode(loadRuntimeConfig(configPath,{environment:accessorEnvironment}),'RELEASE_METADATA_INVALID');
  await assert.rejects(access(sideEffectRoot),{code:'ENOENT'});

  await mkdir(secretDirectory,{recursive:true,mode:0o700});
  const expected=secretAssembly();
  await writeFile(join(secretDirectory,'auth-root.key'),expected.authRoot,{mode:0o600});
  await writeFile(join(secretDirectory,'fingerprint.key'),expected.fingerprintKey,{mode:0o600});
  await writeFile(join(secretDirectory,'login-rate-limit.key'),expected.loginRateLimitKey,{mode:0o600});
  const loaded=await loadRuntimeConfig(configPath,{environment:{[EXPECTED_RELEASE_SOURCE_SHA_ENV]:sourceSha}});
  try{
    assert.deepEqual(loaded.releaseMetadata,{version:1,sourceSha});
    assert.equal(Object.isFrozen(loaded.releaseMetadata),true);
    assert.equal(JSON.stringify(document).includes(EXPECTED_RELEASE_SOURCE_SHA_ENV),false);
  }finally{
    loaded.authRoot.fill(0);loaded.fingerprintKey.fill(0);loaded.loginRateLimitKey.fill(0);
    clearSecrets(expected);
  }

  assert.deepEqual(loadExpectedReleaseIdentity({[EXPECTED_RELEASE_SOURCE_SHA_ENV]:sourceSha},{production:true}),{version:1,sourceSha});
  const symbolIdentity={version:1,sourceSha};
  symbolIdentity[Symbol('unexpected')]=true;
  assertCode(()=>validateExpectedReleaseIdentity(symbolIdentity,{production:true}),'RELEASE_METADATA_INVALID');
});

test('invalid startup assembly fails before directory, database, target, or listen effects', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-start-order-'));
  t.after(() => rm(root, { recursive:true, force:true }));
  const databasePath = join(root, 'must-not-exist', 'runtime.sqlite');
  const secrets = secretAssembly();
  try {
    await assertRejectCode(startSystem({
      version:1,
      databasePath,
      sessionIdleMs:2_000,
      sessionAbsoluteMs:1_000,
      ...secrets,
    }), 'RUNTIME_CONFIG_RELATION_INVALID');
    await assert.rejects(access(dirname(databasePath)), { code:'ENOENT' });
  } finally {
    clearSecrets(secrets);
  }
});

test('no-file development assembly remains loopback and creates only fixed secret files', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-runtime-default-'));
  t.after(() => rm(root, { recursive:true, force:true }));
  const loaded = await loadRuntimeConfig(undefined, {environment:{}, baseDirectory:root});
  try {
    assert.equal(loaded.version, 1);
    assert.equal(loaded.host, '127.0.0.1');
    assert.equal(loaded.origin, 'http://127.0.0.1:3100');
    assert.equal(loaded.executionMode, 'active');
    assert.equal(loaded.writerEpoch, 1);
    await access(join(root, '.runtime', 'secrets', 'auth-root.key'));
    await access(join(root, '.runtime', 'secrets', 'fingerprint.key'));
    await access(join(root, '.runtime', 'secrets', 'login-rate-limit.key'));
  } finally {
    loaded.authRoot.fill(0);
    loaded.fingerprintKey.fill(0);
    loaded.loginRateLimitKey.fill(0);
  }
});

test('configured runtime loads exactly three stable owner-only 32-byte secrets', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-runtime-secrets-'));
  t.after(() => rm(root, { recursive:true, force:true }));
  const secretDirectory = join(root, 'secrets');
  const dataDirectory = join(root, 'data');
  const configPath = join(root, 'runtime.json');
  await mkdir(secretDirectory, { recursive:true, mode:0o700 });
  const expected = secretAssembly();
  await writeFile(join(secretDirectory, 'auth-root.key'), expected.authRoot, {mode:0o600});
  await writeFile(join(secretDirectory, 'fingerprint.key'), expected.fingerprintKey, {mode:0o600});
  await writeFile(join(secretDirectory, 'login-rate-limit.key'), expected.loginRateLimitKey, {mode:0o600});
  const document = {version:1,secretDirectory,dataDirectory};
  await writeFile(configPath, JSON.stringify(document));
  const loaded = await loadRuntimeConfig(configPath);
  try {
    assert.deepEqual(loaded.authRoot, expected.authRoot);
    assert.deepEqual(loaded.fingerprintKey, expected.fingerprintKey);
    assert.deepEqual(loaded.loginRateLimitKey, expected.loginRateLimitKey);
    assert.equal(JSON.stringify(document).includes('loginRateLimitKey'), false);
  } finally {
    loaded.authRoot.fill(0);
    loaded.fingerprintKey.fill(0);
    loaded.loginRateLimitKey.fill(0);
    clearSecrets(expected);
  }
});

test('test assembly keeps clock, secrets, bindings, and release data outside runtime JSON', () => {
  const secrets = secretAssembly();
  const clock = {now(){return 1_700_000_000_000;}};
  const releaseMetadata = Object.freeze({version:1,sourceSha:'development'});
  const bindings = projectCloudflareBindings(bindingEnvironment());
  try {
    const config = assembleRuntimeConfig({
      version:1,
      ...secrets,
      clock,
      bindings,
      releaseMetadata,
    }, {source:'test'});
    assert.strictEqual(config.authRoot, secrets.authRoot);
    assert.strictEqual(config.clock, clock);
    assert.deepEqual(config.releaseMetadata, releaseMetadata);
    assert.equal(Object.isFrozen(config.releaseMetadata),true);
    assert.equal(config.bindings.version, 1);
    assert.equal(config.runtimeSource, 'local-node');
    assertCode(() => parseRuntimeConfigV1({version:1,clock}), 'RUNTIME_CONFIG_UNKNOWN_KEY');
  } finally {
    clearSecrets(secrets);
  }
});

test('local and Cloudflare runtime sources cannot be confused', () => {
  const localSecrets=secretAssembly();
  const cloudflareSecrets=secretAssembly();
  const bindings=projectCloudflareBindings(bindingEnvironment());
  try{
    assertCode(()=>assembleRuntimeConfig({version:1,...localSecrets,bindings}),'RUNTIME_ASSEMBLY_INVALID');
    assertCode(()=>assembleRuntimeConfig({version:1,...cloudflareSecrets},{source:'cloudflare'}),'RUNTIME_ASSEMBLY_INVALID');
    const local=assembleRuntimeConfig({version:1,...localSecrets});
    const cloudflare=assembleRuntimeConfig({version:1,...cloudflareSecrets,bindings},{source:'cloudflare'});
    assert.equal(local.runtimeSource,'local-node');
    assert.equal(Object.hasOwn(local,'bindings'),false);
    assert.equal(cloudflare.runtimeSource,'cloudflare-worker');
    assert.equal(cloudflare.bindings.version,1);
  }finally{
    clearSecrets(localSecrets);
    clearSecrets(cloudflareSecrets);
  }
});

test('production Cloudflare composition requires the same external release identity capability', () => {
  const secrets=secretAssembly();
  const bindings=projectCloudflareBindings(bindingEnvironment());
  const production={
    version:1,host:'127.0.0.1',port:4312,production:true,
    origin:'https://system-plus.test',tlsTermination:'trusted-reverse-proxy',
    trustProxyHeaders:false,sessionCookieSecure:true,
  };
  const sourceSha='b'.repeat(40);
  try{
    assertCode(()=>assembleRuntimeConfig({...production,...secrets,bindings},{source:'cloudflare'}),'RELEASE_METADATA_INVALID');
    const config=assembleRuntimeConfig({
      ...production,...secrets,bindings,releaseMetadata:{version:1,sourceSha},
    },{source:'cloudflare'});
    assert.deepEqual(config.releaseMetadata,{version:1,sourceSha});
    assert.equal(config.runtimeSource,'cloudflare-worker');
  }finally{
    clearSecrets(secrets);
  }
});

test('Cloudflare projection ignores provider extras but exact-validates every owned capability', () => {
  const environment = bindingEnvironment();
  const projected = projectCloudflareBindings(environment);
  const validated = validateCloudflareBindingProjection(projected);
  assert.strictEqual(validated.database, environment.SYSTEM_PLUS_DATABASE);
  assert.strictEqual(validated.loginLimiter, environment.SYSTEM_PLUS_LOGIN_LIMITER);
  assert.strictEqual(validated.mutationQueue, environment.SYSTEM_PLUS_MUTATION_QUEUE);
  assert.strictEqual(validated.backupArchive, environment.SYSTEM_PLUS_BACKUP_ARCHIVE);
  assert.deepEqual(Object.keys(validated).sort(), ['backupArchive','database','loginLimiter','mutationQueue','version']);
  assert.equal(Object.hasOwn(validated, 'PROVIDER_OWNED_EXTRA'), false);

  assertCode(
    () => validateCloudflareBindingProjection({...projected,database:undefined}),
    'CLOUDFLARE_BINDING_REQUIRED',
  );
  assertCode(
    () => validateCloudflareBindingProjection({...projected,mutationQueue:{}}),
    'CLOUDFLARE_BINDING_CAPABILITY_INVALID',
  );
  assertCode(
    () => validateCloudflareBindingProjection({...projected,unknown:true}),
    'CLOUDFLARE_BINDING_PROJECTION_INVALID',
  );
  assertCode(
    () => validateCloudflareBindingProjection({...projected,[Symbol('unknown')]:true}),
    'CLOUDFLARE_BINDING_PROJECTION_INVALID',
  );
  assertCode(
    () => validateCloudflareBindingProjection({...projected,version:2}),
    'CLOUDFLARE_BINDING_PROJECTION_VERSION_UNSUPPORTED',
  );
  assertCode(
    () => validateCloudflareBindingProjection(projectCloudflareBindings({})),
    'CLOUDFLARE_BINDING_REQUIRED',
  );
});

test('restore verification accepts only the read database binding and rejects mutation capabilities', () => {
  const database={prepare(){}};
  const projected=projectCloudflareBindings({SYSTEM_PLUS_DATABASE:database});
  const validated=validateCloudflareBindingProjection(projected,'restore-verify');
  assert.deepEqual(Object.keys(validated),['version','database']);
  assert.strictEqual(validated.database,database);

  const secrets=secretAssembly();
  try{
    const assembled=assembleRuntimeConfig({
      version:1,
      executionMode:'restore-verify',
      ...secrets,
      bindings:projected,
    },{source:'cloudflare'});
    assert.deepEqual(Object.keys(assembled.bindings),['version','database']);
    const activeProjection=projectCloudflareBindings({SYSTEM_PLUS_DATABASE:bindingEnvironment().SYSTEM_PLUS_DATABASE});
    assertCode(()=>assembleRuntimeConfig({
      version:1,
      executionMode:'active',
      ...secrets,
      bindings:activeProjection,
    },{source:'cloudflare'}),'CLOUDFLARE_BINDING_REQUIRED');
  }finally{
    clearSecrets(secrets);
  }

  for(const name of ['loginLimiter','mutationQueue','backupArchive']){
    assertCode(
      ()=>validateCloudflareBindingProjection({...projected,[name]:{}},'restore-verify'),
      'CLOUDFLARE_BINDING_MODE_FORBIDDEN',
    );
  }
  assertCode(
    ()=>validateCloudflareBindingProjection(projectCloudflareBindings(bindingEnvironment()),'restore-verify'),
    'CLOUDFLARE_BINDING_MODE_FORBIDDEN',
  );
  assertCode(
    ()=>validateCloudflareBindingProjection(projected,'unknown-mode'),
    'CLOUDFLARE_BINDING_MODE_INVALID',
  );
});

test('generated loopback runtime config is versioned and accepted by the schema owner', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-generated-config-'));
  t.after(() => rm(root, { recursive:true, force:true }));
  const ports = await createDefaultCliPorts();
  const paths = {
    databasePath:join(root, 'data', 'system-plus.sqlite'),
    secretDirectory:join(root, 'secrets'),
    targetConfigPath:join(root, 'config', 'targets.json'),
    auditPrivateKeyPath:join(root, 'secrets', 'audit-private.pem'),
    auditPublicKeyPath:join(root, 'config', 'audit-public.pem'),
  };
  const generated = await ports.config.createInitial({paths});
  const parsed = parseRuntimeConfigV1(generated.runtimeConfig, {baseDirectory:root});
  assert.equal(generated.runtimeConfig.version, 1);
  assert.equal(generated.runtimeConfig.executionMode, 'active');
  assert.equal(generated.runtimeConfig.writerEpoch, 1);
  assert.equal(parsed.origin, 'http://127.0.0.1:3100');
  assert.equal(parsed.databasePath, paths.databasePath);
});
