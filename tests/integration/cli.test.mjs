import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:net';
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  stat,
  writeFile,
  symlink,
} from 'node:fs/promises';
import { existsSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, parse } from 'node:path';
import { Store } from '../../src/db/store.mjs';
import { createDefaultCliPorts } from '../../src/cli/default-ports.mjs';
import { runCli } from '../../src/cli/runner.mjs';
import {
  removeCreatedFile,
  writePrivateFile,
  writePrivateJson,
} from '../../src/cli/secure-files.mjs';
import { verifyAuditDocument } from '../../src/security/audit-signing.mjs';
import { startMockNewApi, testCapabilityProfile } from '../helpers/newapi.mjs';

function captureStream() {
  let output = '';
  return {
    stream: {
      write(chunk) {
        output += String(chunk);
        return true;
      },
    },
    output: () => output,
  };
}

async function invokeCli(argv, ports) {
  const stdout = captureStream();
  const stderr = captureStream();
  const options = { stdout: stdout.stream, stderr: stderr.stream };
  if (ports === undefined) {
    options.portsFactory = createDefaultCliPorts;
  } else {
    options.ports = ports;
  }
  const status = await runCli(argv, options);
  return { status, stdout: stdout.output(), stderr: stderr.output() };
}

async function runtimeFixture(t, prefix) {
  const temporaryRoot = await mkdtemp(join(tmpdir(), prefix));
  const runtimeRoot = join(temporaryRoot, 'runtime');
  t.after(() => rm(temporaryRoot, { recursive: true, force: true }));
  const initialized = await invokeCli(['init-runtime', '--root', runtimeRoot]);
  assert.equal(initialized.status, 0, initialized.stderr);
  return Object.freeze({
    runtimeRoot,
    configPath: join(runtimeRoot, 'config', 'system-plus.json'),
    databasePath: join(runtimeRoot, 'data', 'system-plus.sqlite'),
    backupDirectory: join(runtimeRoot, 'backups'),
  });
}

const DOCTOR_FINDING_CODES = Object.freeze([
  'DATABASE',
  'AUDIT_CHAIN',
  'CONFIG_SCHEMA',
  'SECRET_SOURCE',
  'TARGET_REACHABILITY',
  'TARGET_CAPABILITY',
  'TARGET_BINDING',
  'WRITE_LOCK',
  'MIGRATION',
  'BACKUP_FRESHNESS',
  'RECOVERY_DRILL',
  'RELEASE_METADATA',
  'SBOM_PROVENANCE',
]);

async function freePort() {
  const server = createServer();
  await new Promise((resolveListen, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolveListen);
  });
  const port = server.address().port;
  await new Promise((resolveClose, reject) => server.close((error) => error ? reject(error) : resolveClose()));
  return port;
}

async function updateRuntimeConfig(fixture, change) {
  const document = JSON.parse(await readFile(fixture.configPath, 'utf8'));
  await change(document);
  await writeFile(fixture.configPath, `${JSON.stringify(document, null, 2)}\n`);
  return document;
}

async function doctorFixture(t, prefix) {
  const fixture = await runtimeFixture(t, prefix);
  const port = await freePort();
  await updateRuntimeConfig(fixture, async (config) => {
    config.host = '127.0.0.1';
    config.port = port;
    config.origin = `http://127.0.0.1:${port}`;
  });
  return fixture;
}

async function configureDoctorTarget(fixture, mock, options = {}) {
  const token = options.token ?? 'doctor-admin-token-canary';
  const tokenPath = join(fixture.runtimeRoot, 'config', 'doctor-admin.token');
  try {
    await lstat(tokenPath);
    await writeFile(tokenPath, token);
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
    await writePrivateFile(tokenPath, token);
  }
  await writeFile(join(fixture.runtimeRoot, 'config', 'targets.json'), `${JSON.stringify({
    version: 1,
    targets: [{
      id: 'doctor-target',
      alias: options.alias ?? 'doctor-alias-canary',
      adminTokenFile: 'doctor-admin.token',
      adminUserId: '1',
      addressPolicy: {
        baseUrl: mock.baseUrl,
        testMode: true,
        allowHttpInTest: true,
        allowNonPublicInTest: false,
        allowedAddresses: ['127.0.0.1'],
        allowedCidrs: [],
      },
      profile: options.profile ?? testCapabilityProfile(),
      clientLimits: { timeoutMs: 250 },
    }],
  }, null, 2)}\n`);
  return { token, alias: options.alias ?? 'doctor-alias-canary' };
}

function doctorFindings(output) {
  return output.split('\n').flatMap((line) => {
    const match = /^(OK|WARN|ERROR) ([A-Z0-9_]{1,64})$/.exec(line);
    return match ? [{ code: match[2], status: match[1].toLowerCase() }] : [];
  });
}

function assertDoctorFindingOrder(result) {
  assert.deepEqual(doctorFindings(result.stdout).map((finding) => finding.code), DOCTOR_FINDING_CODES);
}

function findingStatus(result, code) {
  return doctorFindings(result.stdout).find((finding) => finding.code === code)?.status;
}

function assertDiagnosticCanariesAbsent(result, canaries) {
  const output = `${result.stdout}${result.stderr}`;
  for (const canary of canaries) assert.equal(output.includes(canary), false);
}

function checkpointState(databasePath) {
  const store = new Store(databasePath);
  try {
    return {
      chain: store.verifyAudit(),
      rows: store.db.prepare(
        'SELECT seq,entry_hash,signature FROM audit_checkpoints ORDER BY seq',
      ).all(),
    };
  } finally {
    store.close();
  }
}

async function assertCheckpointArtifact(fixture, artifactPath) {
  const text = await readFile(artifactPath, 'utf8');
  assert.equal(text.endsWith('\n'), true);
  assert.equal(text.endsWith('\n\n'), false);
  const envelope = JSON.parse(text);
  assert.deepEqual(Object.keys(envelope), ['document', 'signature']);
  assert.deepEqual(Object.keys(envelope.document), ['version', 'sequence', 'hash']);
  assert.equal(envelope.document.version, 1);
  assert.equal(Number.isSafeInteger(envelope.document.sequence), true);
  assert.match(envelope.document.hash, /^[a-f0-9]{64}$/);
  assert.match(envelope.signature, /^[A-Za-z0-9_-]{86}$/);

  const runtimeConfig = JSON.parse(await readFile(fixture.configPath, 'utf8'));
  assert.equal(
    await verifyAuditDocument(runtimeConfig, 'checkpoint', envelope.document, envelope.signature),
    true,
  );

  const state = checkpointState(fixture.databasePath);
  assert.equal(state.chain.valid, true);
  assert.equal(state.rows.length, 1);
  assert.deepEqual(envelope.document, {
    version: 1,
    sequence: state.chain.sequence,
    hash: state.chain.hash,
  });
  assert.equal(state.rows[0].seq, envelope.document.sequence);
  assert.equal(state.rows[0].entry_hash, envelope.document.hash);
  assert.equal(state.rows[0].signature, envelope.signature);
  return envelope;
}

function assertNoCheckpointSuccess(result, canaries = []) {
  assert.equal(result.stdout, '');
  assert.equal(result.stderr.includes('Signed audit checkpoint'), false);
  for (const canary of canaries) {
    assert.equal(result.stderr.includes(canary), false);
  }
}

test('audit checkpoint --to writes a verifiable database-matched artifact with POSIX 0600 mode', async (t) => {
  const fixture = await runtimeFixture(t, 'system-plus-checkpoint-success-');
  const artifactPath = join(fixture.backupDirectory, 'checkpoint.json');
  const result = await invokeCli([
    'audit', 'checkpoint', '--config', fixture.configPath, '--to', artifactPath,
  ]);

  assert.deepEqual(result, {
    status: 0,
    stdout: 'Signed audit checkpoint artifact created and matching database checkpoint stored.\n',
    stderr: '',
  });
  await assertCheckpointArtifact(fixture, artifactPath);
  if (process.platform !== 'win32') {
    assert.equal((await stat(artifactPath)).mode & 0o777, 0o600);
  }

  const verified = await invokeCli(['audit', 'verify', '--config', fixture.configPath]);
  assert.deepEqual(verified, {
    status: 0,
    stdout: 'Audit chain and signed checkpoints are valid.\n',
    stderr: '',
  });
});

test('audit checkpoint without --to reports and performs database-only storage', async (t) => {
  const fixture = await runtimeFixture(t, 'system-plus-checkpoint-database-');
  const filesBefore = await readdir(fixture.backupDirectory);
  const result = await invokeCli(['audit', 'checkpoint', '--config', fixture.configPath]);

  assert.deepEqual(result, {
    status: 0,
    stdout: 'Signed audit checkpoint stored in the database only.\n',
    stderr: '',
  });
  assert.deepEqual(await readdir(fixture.backupDirectory), filesBefore);
  const state = checkpointState(fixture.databasePath);
  assert.equal(state.rows.length, 1);
  assert.equal(state.rows[0].seq, state.chain.sequence);
  assert.equal(state.rows[0].entry_hash, state.chain.hash);
  const runtimeConfig = JSON.parse(await readFile(fixture.configPath, 'utf8'));
  assert.equal(
    await verifyAuditDocument(
      runtimeConfig,
      'checkpoint',
      { version: 1, sequence: state.rows[0].seq, hash: state.rows[0].entry_hash },
      state.rows[0].signature,
    ),
    true,
  );

  const help = await invokeCli(['help']);
  assert.equal(help.status, 0);
  assert.equal(help.stderr, '');
  assert.equal(
    help.stdout.includes('Audit checkpoints are always stored in the configured database; --to additionally creates a new signed artifact.'),
    true,
  );
});

test('checkpoint path validation and exclusive creation preserve existing and unwritable paths', async (t) => {
  const fixture = await runtimeFixture(t, 'system-plus-checkpoint-paths-');

  const relativeCanary = 'relative-checkpoint-path-canary.json';
  const relative = await invokeCli([
    'audit', 'checkpoint', '--config', fixture.configPath, '--to', relativeCanary,
  ]);
  assert.equal(relative.status, 2);
  assert.match(relative.stderr, /^ERROR PATH_REQUIRED:/);
  assertNoCheckpointSuccess(relative, [relativeCanary]);

  const filesystemRoot = parse(fixture.runtimeRoot).root;
  const root = await invokeCli([
    'audit', 'checkpoint', '--config', fixture.configPath, '--to', filesystemRoot,
  ]);
  assert.equal(root.status, 2);
  assert.match(root.stderr, /^ERROR PATH_UNSAFE:/);
  assertNoCheckpointSuccess(root, [filesystemRoot]);

  const existingPath = join(fixture.backupDirectory, 'existing-path-canary.json');
  const existingBytes = Buffer.from('existing-file-content-canary\n');
  await writeFile(existingPath, existingBytes);
  const existing = await invokeCli([
    'audit', 'checkpoint', '--config', fixture.configPath, '--to', existingPath,
  ]);
  assert.equal(existing.status, 1);
  assert.equal(existing.stderr, 'ERROR AUDIT_CHECKPOINT_FAILED: Audit checkpoint failed.\n');
  assertNoCheckpointSuccess(existing, [existingPath, 'existing-file-content-canary']);
  assert.deepEqual(await readFile(existingPath), existingBytes);

  const blockedParent = join(fixture.backupDirectory, 'unwritable-parent-canary');
  const blockedBytes = Buffer.from('parent-is-a-file-canary\n');
  await writeFile(blockedParent, blockedBytes);
  const blockedDestination = join(blockedParent, 'checkpoint.json');
  const blocked = await invokeCli([
    'audit', 'checkpoint', '--config', fixture.configPath, '--to', blockedDestination,
  ]);
  assert.equal(blocked.status, 1);
  assert.equal(blocked.stderr, 'ERROR DESTINATION_PARENT_UNSAFE: The destination parent chain must contain only regular directories.\n');
  assertNoCheckpointSuccess(blocked, [blockedDestination, 'parent-is-a-file-canary']);
  assert.deepEqual(await readFile(blockedParent), blockedBytes);
  assert.equal(checkpointState(fixture.databasePath).rows.length, 0);
});

test('checkpoint destination rejects symlinked intermediate directories', async (t) => {
  const fixture=await runtimeFixture(t,'system-plus-checkpoint-symlink-parent-');
  const outside=join(fixture.runtimeRoot,'outside-checkpoint-directory');
  const parent=join(fixture.backupDirectory,'operator-parent');
  await mkdir(outside,{mode:0o700});
  await mkdir(parent,{mode:0o700});
  const redirect=join(parent,'redirect');
  try{
    await symlink(outside,redirect,process.platform==='win32'?'junction':'dir');
  }catch(error){
    if(error?.code==='EPERM'||error?.code==='EACCES'){
      t.skip('directory links are unavailable for this runtime user');
      return;
    }
    throw error;
  }
  const destination=join(redirect,'checkpoint.json');
  const result=await invokeCli(['audit','checkpoint','--config',fixture.configPath,'--to',destination]);
  assert.equal(result.status,1);
  assertNoCheckpointSuccess(result,[destination,outside]);
  await assert.rejects(lstat(join(outside,'checkpoint.json')),{code:'ENOENT'});
  assert.equal(checkpointState(fixture.databasePath).rows.length,0);
});

test('checkpoint path replacement during database insertion cannot report success or remove the replacement', async (t) => {
  const fixture=await runtimeFixture(t,'system-plus-checkpoint-path-replacement-');
  const destination=join(fixture.backupDirectory,'replacement-race-checkpoint.json');
  const replacement=Buffer.from('operator-replacement-must-survive\n');
  const originalTransaction=Store.prototype.transaction;
  let replaced=false;
  Store.prototype.transaction=function guardedReplacement(transaction){
    if(!replaced&&existsSync(destination)){
      rmSync(destination);
      writeFileSync(destination,replacement,{flag:'wx',mode:0o600});
      replaced=true;
    }
    return originalTransaction.call(this,transaction);
  };
  let result;
  try{
    result=await invokeCli(['audit','checkpoint','--config',fixture.configPath,'--to',destination]);
  }finally{
    Store.prototype.transaction=originalTransaction;
  }
  assert.equal(replaced,true);
  assert.equal(result.status,1);
  assert.equal(
    result.stderr,
    'ERROR AUDIT_CHECKPOINT_CLEANUP_UNCONFIRMED: Audit checkpoint database insertion failed; artifact cleanup could not be confirmed.\n',
  );
  assertNoCheckpointSuccess(result,['operator-replacement-must-survive',destination]);
  assert.deepEqual(await readFile(destination),replacement);
  assert.equal(checkpointState(fixture.databasePath).rows.length,0);
  assert.equal((await readdir(fixture.backupDirectory)).some((name)=>name.includes('.remove-')),false);
});

test('audit checkpoint rejects a POSIX-unwritable destination without residue', {
  skip: process.platform === 'win32' || process.getuid?.() === 0,
}, async (t) => {
  const fixture = await runtimeFixture(t, 'system-plus-checkpoint-permission-');
  const lockedDirectory = join(fixture.runtimeRoot, 'locked-checkpoint-directory');
  await mkdir(lockedDirectory, { mode: 0o700 });
  await chmod(lockedDirectory, 0o500);
  const destination = join(lockedDirectory, 'operator-path-canary.json');

  let result;
  try {
    result = await invokeCli([
      'audit', 'checkpoint', '--config', fixture.configPath, '--to', destination,
    ]);
  } finally {
    await chmod(lockedDirectory, 0o700);
  }
  assert.equal(result.status, 1);
  assertNoCheckpointSuccess(result, [destination]);
  assert.deepEqual(await readdir(lockedDirectory), []);
  assert.equal(checkpointState(fixture.databasePath).rows.length, 0);
});

test('concurrent checkpoint writers rely on exclusive create and exactly one succeeds', async (t) => {
  const fixture = await runtimeFixture(t, 'system-plus-checkpoint-race-');
  const artifactPath = join(fixture.backupDirectory, 'race-checkpoint.json');
  const argv = ['audit', 'checkpoint', '--config', fixture.configPath, '--to', artifactPath];
  const results = await Promise.all([invokeCli(argv), invokeCli(argv)]);

  assert.deepEqual(results.map((result) => result.status).sort(), [0, 1]);
  const success = results.find((result) => result.status === 0);
  const failure = results.find((result) => result.status === 1);
  assert.equal(
    success.stdout,
    'Signed audit checkpoint artifact created and matching database checkpoint stored.\n',
  );
  assert.equal(success.stderr, '');
  assert.equal(failure.stdout, '');
  assert.equal(failure.stderr, 'ERROR AUDIT_CHECKPOINT_FAILED: Audit checkpoint failed.\n');
  await assertCheckpointArtifact(fixture, artifactPath);
});

test('checkpoint write failure removes its partial file and emits only static failure copy', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-checkpoint-write-failure-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const destination = join(root, 'operator-path-canary.json');
  const arbitraryErrorCanary = 'arbitrary-write-error-canary';
  const ports = {
    config: { check: async () => ({}) },
    audit: {
      checkpoint: async ({ destination: outputPath }) => {
        await writePrivateFile(outputPath, Symbol(arbitraryErrorCanary));
      },
    },
  };

  const result = await invokeCli([
    'audit', 'checkpoint', '--config', join(root, 'config.json'), '--to', destination,
  ], ports);
  assert.equal(result.status, 1);
  assert.equal(result.stderr, 'ERROR AUDIT_CHECKPOINT_FAILED: Audit checkpoint failed.\n');
  assertNoCheckpointSuccess(result, [destination, arbitraryErrorCanary]);
  await assert.rejects(lstat(destination), { code: 'ENOENT' });
});

test('database insertion failures remove only the artifact created by that invocation', async (t) => {
  const fixture = await runtimeFixture(t, 'system-plus-checkpoint-db-failure-');
  const databaseErrorCanary = 'arbitrary-database-error-canary';
  const store = new Store(fixture.databasePath);
  store.db.exec(`
    CREATE TRIGGER reject_checkpoint_insert
    BEFORE INSERT ON audit_checkpoints
    BEGIN
      SELECT RAISE(ABORT, '${databaseErrorCanary}');
    END;
  `);
  store.close();
  const artifactPath = join(fixture.backupDirectory, 'db-failure-path-canary.json');

  const result = await invokeCli([
    'audit', 'checkpoint', '--config', fixture.configPath, '--to', artifactPath,
  ]);
  assert.equal(result.status, 1);
  assert.equal(
    result.stderr,
    'ERROR AUDIT_CHECKPOINT_DATABASE_FAILED: Audit checkpoint database insertion failed; the newly created artifact was removed.\n',
  );
  assertNoCheckpointSuccess(result, [artifactPath, databaseErrorCanary]);
  await assert.rejects(lstat(artifactPath), { code: 'ENOENT' });
  assert.equal(checkpointState(fixture.databasePath).rows.length, 0);

  const ignoringStore = new Store(fixture.databasePath);
  ignoringStore.db.exec(`
    DROP TRIGGER reject_checkpoint_insert;
    CREATE TRIGGER ignore_checkpoint_insert
    BEFORE INSERT ON audit_checkpoints
    BEGIN
      SELECT RAISE(IGNORE);
    END;
  `);
  ignoringStore.close();
  const ignoredArtifactPath = join(fixture.backupDirectory, 'ignored-db-insert-canary.json');
  const ignored = await invokeCli([
    'audit', 'checkpoint', '--config', fixture.configPath, '--to', ignoredArtifactPath,
  ]);
  assert.equal(ignored.status, 1);
  assert.equal(
    ignored.stderr,
    'ERROR AUDIT_CHECKPOINT_DATABASE_FAILED: Audit checkpoint database insertion failed; the newly created artifact was removed.\n',
  );
  assertNoCheckpointSuccess(ignored, [ignoredArtifactPath]);
  await assert.rejects(lstat(ignoredArtifactPath), { code: 'ENOENT' });
  assert.equal(checkpointState(fixture.databasePath).rows.length, 0);
});

test('unconfirmed checkpoint cleanup preserves a replacement and reports the boundary', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-checkpoint-cleanup-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const destination = join(root, 'cleanup-path-canary.json');
  const replacement = Buffer.from('replacement-file-must-survive\n');
  const ports = {
    config: { check: async () => ({}) },
    audit: {
      checkpoint: async ({ destination: outputPath }) => {
        const token = await writePrivateJson(outputPath, {
          document: { version: 1, sequence: 0, hash: 'GENESIS' },
          signature: 'test-only-failure-envelope',
        });
        await rm(outputPath);
        await writeFile(outputPath, replacement, { flag: 'wx' });
        try {
          await removeCreatedFile(token);
        } catch {
          return {
            ok: false,
            databaseInserted: false,
            artifactCreated: true,
            artifactRemoved: false,
          };
        }
        throw new Error('cleanup unexpectedly removed a replacement');
      },
    },
  };

  const result = await invokeCli([
    'audit', 'checkpoint', '--config', join(root, 'config.json'), '--to', destination,
  ], ports);
  assert.equal(result.status, 1);
  assert.equal(
    result.stderr,
    'ERROR AUDIT_CHECKPOINT_CLEANUP_UNCONFIRMED: Audit checkpoint database insertion failed; artifact cleanup could not be confirmed.\n',
  );
  assertNoCheckpointSuccess(result, [destination, 'replacement-file-must-survive']);
  assert.deepEqual(await readFile(destination), replacement);
});

test('a checkpoint port cannot report artifact success without proving both persistence results', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-checkpoint-result-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const destination = join(root, 'ignored-destination-canary.json');
  const ports = {
    config: { check: async () => ({}) },
    audit: { checkpoint: async () => ({ ok: true }) },
  };

  const result = await invokeCli([
    'audit', 'checkpoint', '--config', join(root, 'config.json'), '--to', destination,
  ], ports);
  assert.equal(result.status, 1);
  assert.equal(
    result.stderr,
    'ERROR AUDIT_CHECKPOINT_FAILED: Audit checkpoint did not complete.\n',
  );
  assertNoCheckpointSuccess(result, [destination]);
  await assert.rejects(lstat(destination), { code: 'ENOENT' });
});

test('FREEZING and FROZEN reject CLI identity and schema writes without changing business state', async (t) => {
  const fixture=await runtimeFixture(t,'system-plus-cli-frozen-writes-');
  const seeded=Store.openForInspection(fixture.databasePath);
  const userId=seeded.db.prepare('SELECT id FROM users ORDER BY created_at LIMIT 1').get().id;
  seeded.close();
  const businessSnapshot=()=>{
    const store=Store.openForInspection(fixture.databasePath);
    try{return {
      users:store.db.prepare('SELECT id,roles_json,disabled_at,version FROM users ORDER BY id').all(),
      sessions:store.db.prepare('SELECT token_hash,revoked_at FROM sessions ORDER BY token_hash').all(),
      migrations:store.db.prepare('SELECT version,checksum FROM migrations ORDER BY version').all(),
      audit:store.db.prepare('SELECT COUNT(*) AS count FROM audit_events').get().count,
    };}finally{store.close();}
  };

  for(const mode of ['FREEZING','FROZEN']){
    const control=new Store(fixture.databasePath,{migrate:false});
    control.db.prepare('UPDATE operational_control SET mode=?').run(mode);
    control.close();
    const before=businessSnapshot();
    const enrollmentPath=join(fixture.backupDirectory,`blocked-${mode.toLowerCase()}-enrollment.json`);
    const commands=[
      ['user','add','--config',fixture.configPath,'--username',`blocked-${mode.toLowerCase()}`,'--roles','AUDITOR','--enrollment-file',enrollmentPath],
      ['user','disable','--config',fixture.configPath,'--user-id',userId],
      ['user','roles','--config',fixture.configPath,'--user-id',userId,'--roles','ADMIN'],
      ['migrate','--config',fixture.configPath],
    ];
    for(const argv of commands){
      const result=await invokeCli(argv);
      assert.equal(result.status,1,`${argv.slice(0,2).join(' ')} unexpectedly succeeded in ${mode}`);
      assert.equal(result.stdout,'');
    }
    await assert.rejects(lstat(enrollmentPath),{code:'ENOENT'});
    assert.deepEqual(businessSnapshot(),before);
  }
});

test('restore verification checks and restores signed backups with only public material and no target construction', async (t) => {
  const fixture=await runtimeFixture(t,'system-plus-cli-public-recovery-');
  const backupPath=join(fixture.backupDirectory,'recovery-source.sqlite');
  const restoredPath=join(fixture.backupDirectory,'recovery-restored.sqlite');
  const blockedBackup=join(fixture.backupDirectory,'restore-mode-backup-must-not-exist.sqlite');
  const source=new Store(fixture.databasePath,{migrate:false});
  const actor=source.db.prepare("SELECT id FROM users WHERE roles_json LIKE '%OPERATOR%' ORDER BY created_at LIMIT 1").get();
  assert.ok(actor);
  const frozen=source.freezeWriter({actorId:actor.id,reasonCode:'RECOVERY_PUBLIC_VERIFY'});
  source.close();

  const created=await invokeCli([
    'backup','create','--config',fixture.configPath,'--to',backupPath,
    '--actor-id',actor.id,'--retention-class','quarterly',
  ]);
  assert.equal(created.status,0,created.stderr);

  const runtime=await updateRuntimeConfig(fixture,async(config)=>{
    config.executionMode='restore-verify';
    config.writerEpoch=frozen.writerEpoch;
  });
  await writeFile(runtime.targetConfigPath,`${JSON.stringify({
    version:1,
    targets:[{
      id:'must-not-construct-target',alias:'recovery-target',adminTokenFile:'missing-admin.token',adminUserId:'1',
      addressPolicy:{baseUrl:'http://127.0.0.1:9',testMode:true,allowHttpInTest:true,allowNonPublicInTest:false,allowedAddresses:['127.0.0.1'],allowedCidrs:[]},
      profile:testCapabilityProfile(),clientLimits:{timeoutMs:250},
    }],
  },null,2)}\n`);
  await rm(runtime.secretDirectory,{recursive:true,force:true});

  const checked=await invokeCli(['config','check','--config',fixture.configPath]);
  assert.deepEqual(checked,{status:0,stdout:'Configuration is valid.\n',stderr:''});
  const verified=await invokeCli(['backup','verify','--config',fixture.configPath,'--backup',backupPath]);
  assert.equal(verified.status,0,verified.stderr);
  const restored=await invokeCli(['restore','--config',fixture.configPath,'--backup',backupPath,'--to',restoredPath]);
  assert.equal(restored.status,0,restored.stderr);
  const restoredStore=Store.openForInspection(restoredPath);
  try{
    assert.equal(restoredStore.verifyMigrationChecksums().version,Store.supportedSchemaRange().maximum);
    assert.equal(restoredStore.operationalState().mode,'FROZEN');
  }finally{restoredStore.close();}

  const checkpointCount=Store.openForInspection(fixture.databasePath);
  const beforeCheckpoints=checkpointCount.db.prepare('SELECT COUNT(*) AS count FROM audit_checkpoints').get().count;
  checkpointCount.close();
  for(const argv of [
    ['migrate','--config',fixture.configPath],
    ['backup','create','--config',fixture.configPath,'--to',blockedBackup,'--actor-id',actor.id,'--retention-class','quarterly'],
    ['audit','checkpoint','--config',fixture.configPath],
  ]){
    const result=await invokeCli(argv);
    assert.equal(result.status,1);
    assert.equal(result.stdout,'');
  }
  const afterCheckpoints=Store.openForInspection(fixture.databasePath);
  try{assert.equal(afterCheckpoints.db.prepare('SELECT COUNT(*) AS count FROM audit_checkpoints').get().count,beforeCheckpoints);}
  finally{afterCheckpoints.close();}
  await assert.rejects(lstat(blockedBackup),{code:'ENOENT'});
  await assert.rejects(lstat(runtime.secretDirectory),{code:'ENOENT'});
  await assert.rejects(lstat(join(runtime.secretDirectory,'missing-admin.token')),{code:'ENOENT'});
});

test('doctor preserves healthy, warning, unhealthy, and normalized injected findings', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-doctor-output-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const configPath = join(root, 'config.json');
  const allOk = DOCTOR_FINDING_CODES.map((code) => ({ code, status: 'ok' }));

  const healthy = await invokeCli(['doctor', '--config', configPath], {
    doctor: { run: async () => ({ ok: true, findings: allOk }) },
  });
  assert.equal(healthy.status, 0);
  assert.equal(healthy.stderr, '');
  assert.equal(healthy.stdout.startsWith('Doctor checks passed.\n'), true);
  assertDoctorFindingOrder(healthy);

  const warningFindings = allOk.map((finding) => finding.code === 'TARGET_REACHABILITY'
    ? { ...finding, status: 'warn' }
    : finding);
  const warning = await invokeCli(['doctor', '--config', configPath], {
    doctor: { run: async () => ({ ok: true, findings: warningFindings }) },
  });
  assert.equal(warning.status, 0);
  assert.equal(findingStatus(warning, 'TARGET_REACHABILITY'), 'warn');

  const unhealthyFindings = allOk.map((finding) => finding.code === 'WRITE_LOCK'
    ? { ...finding, status: 'error' }
    : finding);
  const unhealthy = await invokeCli(['doctor', '--config', configPath], {
    doctor: { run: async () => ({ ok: true, findings: unhealthyFindings }) },
  });
  assert.equal(unhealthy.status, 1);
  assertDoctorFindingOrder(unhealthy);
  assert.equal(findingStatus(unhealthy, 'WRITE_LOCK'), 'error');
  assert.equal(unhealthy.stderr, 'ERROR DOCTOR_UNHEALTHY: Doctor found one or more unsafe runtime conditions.\n');

  const getterCanary = 'getter-exception-canary';
  const malformed = await invokeCli(['doctor', '--config', configPath], {
    doctor: { run: async () => ({
      ok: true,
      findings: [
        { code: 'CONFIG_SCHEMA', status: 'ok', detail: 'ignored-secret-canary' },
        { code: 'BAD\nINJECTED', status: 'ok' },
        { get code() { throw new Error(getterCanary); }, status: 'ok' },
        { code: 'TARGET_BINDING', status: 'unsafe' },
      ],
    }) },
  });
  assert.equal(malformed.status, 1);
  assertDoctorFindingOrder(malformed);
  assert.equal(doctorFindings(malformed.stdout).every((finding) => finding.status === 'error'), true);
  assertDiagnosticCanariesAbsent(malformed, [getterCanary, 'ignored-secret-canary', 'BAD\nINJECTED']);

  const exceptionCanary = 'arbitrary-doctor-exception-canary';
  const crashed = await invokeCli(['doctor', '--config', configPath], {
    doctor: { run: async () => { throw new Error(exceptionCanary); } },
  });
  assert.deepEqual(crashed, {
    status: 1,
    stdout: '',
    stderr: 'ERROR DOCTOR_FAILED: Runtime diagnostics failed.\n',
  });
  assertDiagnosticCanariesAbsent(crashed, [exceptionCanary]);
});

test('current-runtime doctor is ordered, warning-safe, and does not mutate database state', async (t) => {
  const fixture = await doctorFixture(t, 'system-plus-doctor-warning-');
  const beforeStore = Store.openForInspection(fixture.databasePath);
  const before = {
    audit: beforeStore.db.prepare('SELECT COUNT(*) AS count FROM audit_events').get().count,
    users: beforeStore.db.prepare('SELECT COUNT(*) AS count FROM users').get().count,
    migrations: beforeStore.db.prepare('SELECT version,checksum FROM migrations ORDER BY version').all(),
  };
  beforeStore.close();
  const beforeFiles = (await readdir(join(fixture.runtimeRoot, 'data'))).sort();

  const result = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, '');
  assertDoctorFindingOrder(result);
  assert.equal(findingStatus(result, 'SECRET_SOURCE'), process.platform === 'win32' ? 'warn' : 'ok');
  assert.equal(findingStatus(result, 'TARGET_REACHABILITY'), 'warn');
  assert.equal(findingStatus(result, 'TARGET_CAPABILITY'), 'warn');
  assert.equal(findingStatus(result, 'TARGET_BINDING'), 'warn');
  assert.equal(findingStatus(result, 'WRITE_LOCK'), 'warn');
  assert.equal(findingStatus(result, 'BACKUP_FRESHNESS'), 'warn');
  assert.equal(findingStatus(result, 'RECOVERY_DRILL'), 'warn');
  assert.equal(findingStatus(result, 'RELEASE_METADATA'), 'warn');
  assert.equal(findingStatus(result, 'SBOM_PROVENANCE'), 'warn');
  assert.equal(doctorFindings(result.stdout).some((finding) => finding.status === 'error'), false);

  const afterStore = Store.openForInspection(fixture.databasePath);
  const after = {
    audit: afterStore.db.prepare('SELECT COUNT(*) AS count FROM audit_events').get().count,
    users: afterStore.db.prepare('SELECT COUNT(*) AS count FROM users').get().count,
    migrations: afterStore.db.prepare('SELECT version,checksum FROM migrations ORDER BY version').all(),
  };
  afterStore.close();
  assert.deepEqual(after, before);
  assert.deepEqual((await readdir(join(fixture.runtimeRoot, 'data'))).sort(), beforeFiles);
});

test('doctor uses bounded typed target status and fresh write-lock snapshots', async (t) => {
  const fixture = await doctorFixture(t, 'system-plus-doctor-targets-');
  const mock = await startMockNewApi();
  t.after(() => mock.close());
  const canaries = await configureDoctorTarget(fixture, mock);

  const success = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(success.status, 0, success.stderr);
  assertDoctorFindingOrder(success);
  assert.equal(findingStatus(success, 'TARGET_REACHABILITY'), 'ok');
  assert.equal(findingStatus(success, 'TARGET_CAPABILITY'), 'ok');
  assert.equal(findingStatus(success, 'TARGET_BINDING'), 'ok');
  assert.equal(findingStatus(success, 'WRITE_LOCK'), 'ok');
  assert.equal(mock.state.statusCalls, 1);
  assertDiagnosticCanariesAbsent(success, [canaries.token, canaries.alias, mock.baseUrl]);

  mock.state.statusControl = { status: 401, body: { secret: 'target-auth-body-canary' } };
  const auth = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(auth.status, 1);
  assert.equal(findingStatus(auth, 'TARGET_REACHABILITY'), 'error');
  assert.equal(findingStatus(auth, 'TARGET_CAPABILITY'), 'error');
  assert.equal(findingStatus(auth, 'WRITE_LOCK'), 'error');
  assertDiagnosticCanariesAbsent(auth, ['target-auth-body-canary', canaries.token, canaries.alias, mock.baseUrl]);

  mock.state.statusControl = { body: { version: 'incompatible-version-canary' } };
  const incompatible = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(incompatible.status, 1);
  assert.equal(findingStatus(incompatible, 'TARGET_REACHABILITY'), 'error');
  assert.equal(findingStatus(incompatible, 'TARGET_CAPABILITY'), 'error');
  assert.equal(findingStatus(incompatible, 'WRITE_LOCK'), 'error');
  assertDiagnosticCanariesAbsent(incompatible, ['incompatible-version-canary', canaries.token, canaries.alias]);

  mock.state.statusControl = { delayMs: 750 };
  const unavailableStartedAt = Date.now();
  const unavailable = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(unavailable.status, 1);
  assert.equal(Date.now() - unavailableStartedAt < 1_500, true);
  assert.equal(findingStatus(unavailable, 'TARGET_REACHABILITY'), 'error');
  assert.equal(findingStatus(unavailable, 'TARGET_CAPABILITY'), 'error');
  assert.equal(findingStatus(unavailable, 'WRITE_LOCK'), 'error');

  mock.state.statusControl = null;
  const readOnlyProfile = { ...testCapabilityProfile(), writesEnabled: false };
  await configureDoctorTarget(fixture, mock, { profile: readOnlyProfile, token: canaries.token, alias: canaries.alias });
  const writeLocked = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(writeLocked.status, 1);
  assert.equal(findingStatus(writeLocked, 'TARGET_REACHABILITY'), 'ok');
  assert.equal(findingStatus(writeLocked, 'TARGET_CAPABILITY'), 'ok');
  assert.equal(findingStatus(writeLocked, 'WRITE_LOCK'), 'error');
});

test('doctor bounds all target probes under one deadline instead of serial target timeouts', async (t) => {
  const fixture = await doctorFixture(t, 'system-plus-doctor-target-deadline-');
  const mock = await startMockNewApi();
  t.after(() => mock.close());
  const canaries = await configureDoctorTarget(fixture, mock, {
    token: 'deadline-admin-token-canary',
    alias: 'deadline-target-alias-canary',
  });
  const targetPath = join(fixture.runtimeRoot, 'config', 'targets.json');
  const document = JSON.parse(await readFile(targetPath, 'utf8'));
  const first = { ...document.targets[0], clientLimits: { timeoutMs: 300_000 } };
  document.targets = [
    first,
    { ...first, id: 'doctor-target-second', alias: 'deadline-target-second-alias-canary' },
  ];
  await writeFile(targetPath, `${JSON.stringify(document, null, 2)}\n`);
  mock.state.statusControl = { delayMs: 1_250 };

  const startedAt = Date.now();
  const result = await invokeCli(['doctor', '--config', fixture.configPath]);
  const elapsed = Date.now() - startedAt;
  assert.equal(result.status, 1);
  assert.equal(elapsed < 1_500, true, `doctor target probes exceeded their global deadline: ${elapsed}ms`);
  assert.equal(mock.state.statusCalls, 2);
  assert.equal(findingStatus(result, 'TARGET_REACHABILITY'), 'error');
  assert.equal(findingStatus(result, 'TARGET_CAPABILITY'), 'error');
  assert.equal(findingStatus(result, 'WRITE_LOCK'), 'error');
  assertDiagnosticCanariesAbsent(result, [canaries.token, canaries.alias, 'deadline-target-second-alias-canary', mock.baseUrl]);
});

test('occupied runtime port is retained as a sanitized unhealthy doctor finding', async (t) => {
  const fixture = await doctorFixture(t, 'system-plus-doctor-port-');
  const mock = await startMockNewApi();
  t.after(() => mock.close());
  const canaries = await configureDoctorTarget(fixture, mock, {
    token: 'occupied-port-admin-canary',
    alias: 'occupied-port-alias-canary',
  });
  const occupiedPort = Number(new URL(mock.baseUrl).port);
  await updateRuntimeConfig(fixture, async (config) => {
    config.port = occupiedPort;
    config.origin = `http://127.0.0.1:${occupiedPort}`;
  });

  const result = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(result.status, 1);
  assertDoctorFindingOrder(result);
  assert.equal(findingStatus(result, 'TARGET_BINDING'), 'error');
  assert.equal(findingStatus(result, 'TARGET_REACHABILITY'), 'ok');
  assert.equal(result.stderr, 'ERROR DOCTOR_UNHEALTHY: Doctor found one or more unsafe runtime conditions.\n');
  assertDiagnosticCanariesAbsent(result, [canaries.token, canaries.alias, mock.baseUrl]);
});

test('held database writer lock is detected without collapsing read-only findings', async (t) => {
  const fixture = await doctorFixture(t, 'system-plus-doctor-db-lock-');
  const lock = new Store(fixture.databasePath);
  lock.db.exec('BEGIN IMMEDIATE');
  try {
    const result = await invokeCli(['doctor', '--config', fixture.configPath]);
    assert.equal(result.status, 1);
    assertDoctorFindingOrder(result);
    assert.equal(findingStatus(result, 'DATABASE'), 'ok');
    assert.equal(findingStatus(result, 'WRITE_LOCK'), 'error');
    assert.equal(findingStatus(result, 'MIGRATION'), 'ok');
    assert.equal(findingStatus(result, 'AUDIT_CHAIN'), 'ok');
    assertDiagnosticCanariesAbsent(result, [fixture.databasePath, 'database is locked', 'SQLITE_BUSY']);
  } finally {
    lock.db.exec('ROLLBACK');
    lock.close();
  }
});

test('doctor maps runtime execution modes to persisted operational states and rejects FREEZING', async (t) => {
  const fixture = await doctorFixture(t, 'system-plus-doctor-operational-mode-');
  const writable = new Store(fixture.databasePath);
  writable.db.prepare("UPDATE operational_control SET mode='FROZEN'").run();
  writable.close();

  await updateRuntimeConfig(fixture, async (config) => {
    config.executionMode = 'frozen';
  });
  const frozen = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(frozen.status, 0, frozen.stderr);
  assert.equal(findingStatus(frozen, 'WRITE_LOCK'), 'warn');

  await updateRuntimeConfig(fixture, async (config) => {
    config.executionMode = 'restore-verify';
  });
  const restoreVerify = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(restoreVerify.status, 0, restoreVerify.stderr);
  assert.equal(findingStatus(restoreVerify, 'WRITE_LOCK'), 'warn');

  const freezingStore = new Store(fixture.databasePath, { migrate: false });
  freezingStore.db.prepare("UPDATE operational_control SET mode='FREEZING'").run();
  freezingStore.close();
  await updateRuntimeConfig(fixture, async (config) => {
    config.executionMode = 'active';
  });
  const freezing = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(freezing.status, 1);
  assert.equal(findingStatus(freezing, 'WRITE_LOCK'), 'error');
});

test('doctor reports pending migration without applying it', async (t) => {
  const fixture = await doctorFixture(t, 'system-plus-doctor-migration-');
  const maximum = Store.supportedSchemaRange().maximum;
  const writable = new Store(fixture.databasePath);
  writable.db.prepare('DELETE FROM migrations WHERE version=?').run(maximum);
  writable.close();

  const result = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(result.status, 1);
  assert.equal(findingStatus(result, 'MIGRATION'), 'error');
  const inspected = Store.openForInspection(fixture.databasePath);
  assert.equal(inspected.schemaVersion(), maximum - 1);
  inspected.close();
});

test('doctor release metadata fails closed when schema version cannot be observed', async (t) => {
  const fixture = await doctorFixture(t, 'system-plus-doctor-schema-unobserved-');
  const writable = new Store(fixture.databasePath);
  writable.db.exec('DROP TABLE migrations');
  writable.close();

  const result = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(result.status, 1);
  assert.equal(findingStatus(result, 'MIGRATION'), 'error');
  assert.equal(findingStatus(result, 'RELEASE_METADATA'), 'error');
  const inspected = Store.openForInspection(fixture.databasePath);
  assert.equal(inspected.db.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type='table' AND name='migrations'").get().count, 0);
  inspected.close();
});

test('doctor converts malformed config and secrets into findings without creating runtime state', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'system-plus-doctor-config-failure-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const missingConfig = join(root, 'absent-parent-canary', 'runtime-config-canary.json');
  const missing = await invokeCli(['doctor', '--config', missingConfig]);
  assert.equal(missing.status, 1);
  assertDoctorFindingOrder(missing);
  assert.equal(doctorFindings(missing.stdout)
    .filter((finding) => !['BACKUP_FRESHNESS', 'RECOVERY_DRILL', 'SBOM_PROVENANCE'].includes(finding.code))
    .every((finding) => finding.status === 'error'), true);
  assert.equal(findingStatus(missing, 'BACKUP_FRESHNESS'), 'warn');
  assert.equal(findingStatus(missing, 'RECOVERY_DRILL'), 'warn');
  assert.equal(findingStatus(missing, 'SBOM_PROVENANCE'), 'warn');
  await assert.rejects(lstat(join(root, 'absent-parent-canary')), { code: 'ENOENT' });

  const fixture = await doctorFixture(t, 'system-plus-doctor-secret-failure-');
  const secretCanary = 'runtime-secret-value-canary';
  await writeFile(join(fixture.runtimeRoot, 'secrets', 'auth-root.key'), secretCanary);
  const invalidSecret = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(invalidSecret.status, 1);
  assertDoctorFindingOrder(invalidSecret);
  assert.equal(findingStatus(invalidSecret, 'CONFIG_SCHEMA'), 'ok');
  assert.equal(findingStatus(invalidSecret, 'SECRET_SOURCE'), 'error');
  assert.equal(findingStatus(invalidSecret, 'DATABASE'), 'ok');
  assertDiagnosticCanariesAbsent(invalidSecret, [secretCanary, fixture.configPath, fixture.databasePath]);
});

test('restore verification rejects mode-unsafe target secrets without probing upstream', async (t) => {
  const fixture = await doctorFixture(t, 'system-plus-doctor-restore-secret-');
  const mock = await startMockNewApi();
  t.after(() => mock.close());
  const canaries = await configureDoctorTarget(fixture, mock, {
    token: 'restore-mode-admin-secret-canary',
    alias: 'restore-mode-target-alias-canary',
  });
  await updateRuntimeConfig(fixture, async (config) => {
    config.executionMode = 'restore-verify';
  });

  const result = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(result.status, 1);
  assert.equal(findingStatus(result, 'SECRET_SOURCE'), 'error');
  assert.equal(findingStatus(result, 'TARGET_REACHABILITY'), 'warn');
  assert.equal(findingStatus(result, 'TARGET_CAPABILITY'), 'ok');
  assert.equal(findingStatus(result, 'WRITE_LOCK'), 'error');
  assert.equal(mock.state.statusCalls, 0);
  assertDiagnosticCanariesAbsent(result, [canaries.token, canaries.alias, mock.baseUrl]);
});

test('doctor rejects POSIX private and public permission violations', {
  skip: process.platform === 'win32',
}, async (t) => {
  const fixture = await doctorFixture(t, 'system-plus-doctor-permissions-');
  const secretPath = join(fixture.runtimeRoot, 'secrets', 'auth-root.key');
  await chmod(secretPath, 0o644);
  const privateResult = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(findingStatus(privateResult, 'SECRET_SOURCE'), 'error');
  assertDiagnosticCanariesAbsent(privateResult, [secretPath]);

  await chmod(secretPath, 0o600);
  await chmod(fixture.configPath, 0o666);
  const publicResult = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(findingStatus(publicResult, 'CONFIG_SCHEMA'), 'ok');
  assert.equal(findingStatus(publicResult, 'SECRET_SOURCE'), 'error');
  assertDiagnosticCanariesAbsent(publicResult, [fixture.configPath]);
});

test('doctor detects audit event and signed-checkpoint tampering without exposing evidence bytes', async (t) => {
  const auditFixture = await doctorFixture(t, 'system-plus-doctor-audit-tamper-');
  const auditCanary = 'a'.repeat(64);
  const auditStore = new Store(auditFixture.databasePath);
  auditStore.db.exec('DROP TRIGGER audit_events_no_update');
  auditStore.db.prepare('UPDATE audit_events SET entry_hash=? WHERE seq=(SELECT MIN(seq) FROM audit_events)').run(auditCanary);
  auditStore.close();
  const auditResult = await invokeCli(['doctor', '--config', auditFixture.configPath]);
  assert.equal(auditResult.status, 1);
  assert.equal(findingStatus(auditResult, 'AUDIT_CHAIN'), 'error');
  assert.equal(findingStatus(auditResult, 'SECRET_SOURCE'), process.platform === 'win32' ? 'warn' : 'ok');
  assertDiagnosticCanariesAbsent(auditResult, [auditCanary, auditFixture.databasePath]);

  const checkpointFixture = await doctorFixture(t, 'system-plus-doctor-checkpoint-tamper-');
  const checkpoint = await invokeCli(['audit', 'checkpoint', '--config', checkpointFixture.configPath]);
  assert.equal(checkpoint.status, 0, checkpoint.stderr);
  const checkpointCanary = 'checkpoint-signature-canary';
  const checkpointStore = new Store(checkpointFixture.databasePath);
  checkpointStore.db.prepare('UPDATE audit_checkpoints SET signature=?').run(checkpointCanary);
  checkpointStore.close();
  const checkpointResult = await invokeCli(['doctor', '--config', checkpointFixture.configPath]);
  assert.equal(checkpointResult.status, 1);
  assert.equal(findingStatus(checkpointResult, 'AUDIT_CHAIN'), 'error');
  assertDiagnosticCanariesAbsent(checkpointResult, [checkpointCanary, checkpointFixture.databasePath]);
});

test('doctor detects mismatched audit signing key pairs in memory', async (t) => {
  const fixture = await doctorFixture(t, 'system-plus-doctor-signing-');
  const config = JSON.parse(await readFile(fixture.configPath, 'utf8'));
  const replacement = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' });
  await writeFile(config.auditPublicKeyPath, replacement);

  const result = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(result.status, 1);
  assert.equal(findingStatus(result, 'AUDIT_CHAIN'), 'ok');
  assert.equal(findingStatus(result, 'SECRET_SOURCE'), 'error');
  assertDiagnosticCanariesAbsent(result, [config.auditPrivateKeyPath, config.auditPublicKeyPath, replacement.toString('utf8')]);
});

test('doctor uses canonical loopback policy and preserves require-loopback failures', async (t) => {
  const loopbackFixture = await doctorFixture(t, 'system-plus-doctor-loopback-range-');
  const loopbackPort = await freePort();
  await updateRuntimeConfig(loopbackFixture, async (config) => {
    config.host = '127.0.0.2';
    config.port = loopbackPort;
    config.origin = `http://127.0.0.2:${loopbackPort}`;
  });
  const loopback = await invokeCli(['doctor', '--config', loopbackFixture.configPath, '--require-loopback']);
  assert.equal(loopback.status, 0, loopback.stderr);
  assert.equal(findingStatus(loopback, 'CONFIG_SCHEMA'), 'ok');

  const publicFixture = await doctorFixture(t, 'system-plus-doctor-public-bind-');
  const publicPort = await freePort();
  const originCanary = 'https://doctor-public-origin-canary.example';
  await updateRuntimeConfig(publicFixture, async (config) => {
    config.host = '0.0.0.0';
    config.port = publicPort;
    config.origin = originCanary;
    config.production = true;
    config.tlsTermination = 'trusted-reverse-proxy';
    config.sessionCookieSecure = true;
  });
  const allowed = await invokeCli(['doctor', '--config', publicFixture.configPath]);
  assert.equal(findingStatus(allowed, 'CONFIG_SCHEMA'), 'warn');
  const required = await invokeCli(['doctor', '--config', publicFixture.configPath, '--require-loopback']);
  assert.equal(required.status, 1);
  assert.equal(findingStatus(required, 'CONFIG_SCHEMA'), 'error');
  assertDiagnosticCanariesAbsent(required, [originCanary, publicFixture.configPath]);
});

test('invalid target configuration remains sanitized and emits no fabricated platform findings', async (t) => {
  const fixture = await doctorFixture(t, 'system-plus-doctor-target-config-');
  const aliasCanary = 'target-alias-never-print-canary';
  const pathCanary = 'target-secret-path-never-print-canary';
  await writeFile(join(fixture.runtimeRoot, 'config', 'targets.json'), JSON.stringify({
    version: 1,
    targets: [{ alias: aliasCanary, adminTokenFile: pathCanary, unsupported: true }],
  }));
  const result = await invokeCli(['doctor', '--config', fixture.configPath]);
  assert.equal(result.status, 1);
  assert.equal(findingStatus(result, 'TARGET_BINDING'), 'error');
  assert.equal(findingStatus(result, 'TARGET_REACHABILITY'), 'error');
  assert.equal(findingStatus(result, 'TARGET_CAPABILITY'), 'error');
  assert.equal(findingStatus(result, 'WRITE_LOCK'), 'error');
  assertDoctorFindingOrder(result);
  for (const absent of ['D1', 'QUEUE', 'R2', 'SECRETS', 'CRON']) {
    assert.equal(doctorFindings(result.stdout).some((finding) => finding.code === absent), false);
  }
  assertDiagnosticCanariesAbsent(result, [aliasCanary, pathCanary, fixture.configPath]);
});
