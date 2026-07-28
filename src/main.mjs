#!/usr/bin/env node
import { lstat, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
import { assembleRuntimeConfig, loadRuntimeConfig, validateExpectedReleaseIdentity } from './config/runtime.mjs';
import { Store } from './db/store.mjs';
import { SystemService } from './services/system.mjs';
import { startServer } from './server/app.mjs';
import { createTargetRegistry, TargetRegistry } from './newapi/runtime.mjs';
import { OperationExecutor } from './worker/executor.mjs';
import { SafeError } from './shared/core.mjs';
import { SqliteLoginAttemptLimiter } from './security/login-limiter.mjs';
import { createReleaseMetadata, DEVELOPMENT_SOURCE_SHA, readReleaseMetadata, releaseHealthProjection } from './shared/release-metadata.mjs';

const RELEASE_METADATA_URL = new URL('../release.json', import.meta.url);
const PACKAGE_VERSION = createRequire(import.meta.url)('../package.json').version;

function invalidReleaseMetadata() {
  return new SafeError('RELEASE_METADATA_INVALID', 'Release metadata is invalid.', 503);
}

function expectedReleaseSource(config) {
  return validateExpectedReleaseIdentity(config.releaseMetadata, {
    production:config.production === true,
  })?.sourceSha;
}

export async function readRuntimeReleaseHealth(config, migrationVersion, options = {}) {
  const expectedSourceSha=expectedReleaseSource(config);
  const metadataPath=options.metadataPath??RELEASE_METADATA_URL;
  const packageVersion=options.packageVersion??PACKAGE_VERSION;
  const migrationRange=Store.supportedSchemaRange();
  let metadata;
  try {
    await lstat(metadataPath);
    metadata=await readReleaseMetadata(metadataPath,{
      production:config.production===true,
      expectedPackageVersion:packageVersion,
      expectedSourceSha,
      expectedMigrationRange:migrationRange,
    });
  } catch (error) {
    if(error?.code!=='ENOENT'||config.production===true||(expectedSourceSha!==undefined&&expectedSourceSha!==DEVELOPMENT_SOURCE_SHA))throw error?.code==='RELEASE_METADATA_INVALID'?error:invalidReleaseMetadata();
    metadata=createReleaseMetadata({
      packageVersion,
      sourceSha:DEVELOPMENT_SOURCE_SHA,
      sourceEpoch:0,
      migrations:{...migrationRange,current:migrationVersion},
    });
  }
  if(metadata.migrations.current!==migrationVersion)throw invalidReleaseMetadata();
  return releaseHealthProjection(metadata,{migrationVersion,executionMode:config.executionMode});
}

export async function startSystem(configOverride) {
  const config = configOverride === undefined
    ? await loadRuntimeConfig()
    : assembleRuntimeConfig(configOverride, { source:'test' });
  let store;
  let targets;
  let service;
  let executor;
  try {
    const restoreVerify=config.executionMode==='restore-verify';
    if(!restoreVerify)await mkdir(dirname(config.databasePath), { recursive: true });
    store = restoreVerify
      ? Store.openForInspection(config.databasePath)
      : new Store(config.databasePath,{migrate:config.executionMode==='active'});
    const migration=store.verifyMigrationChecksums();
    if(migration.version!==Store.supportedSchemaRange().maximum){
      throw new SafeError('MIGRATION_VERSION_UNSUPPORTED','Runtime requires the current supported database schema.',503);
    }
    const health=await readRuntimeReleaseHealth(config,migration.version);
    const persisted=store.operationalState();
    const runtimeFenceMatches=config.executionMode==='active'&&persisted.writerEpoch===config.writerEpoch;
    const mutationDispatchEnabled=runtimeFenceMatches&&persisted.mode==='ACTIVE';
    targets = restoreVerify ? new TargetRegistry([],[]) : await createTargetRegistry(config,{
      mutationGuard:({writerEpoch})=>store.assertMutationAllowed({executionMode:config.executionMode,writerEpoch:config.writerEpoch,intentWriterEpoch:writerEpoch}),
    });
    if(mutationDispatchEnabled){
      store.transaction(()=>{
        store.assertMutationAllowed({executionMode:config.executionMode,writerEpoch:config.writerEpoch,intentWriterEpoch:config.writerEpoch});
        for (const target of targets.values()) store.upsertInstance(target);
      });
    }
    const clock=config.clock&&typeof config.clock.now==='function'?config.clock:Date;
    const loginLimiter=restoreVerify?null:new SqliteLoginAttemptLimiter({store});
    executor = restoreVerify ? null : new OperationExecutor({
      store,
      targets,
      clock,
      leaseMs: config.workerLeaseMs,
      reconciliationDelayMs: config.reconciliationDelayMs,
      executionMode:config.executionMode,
      writerEpoch:config.writerEpoch,
      faultInjector:config.adapters?.executionFaultInjector??null,
    });
    if(mutationDispatchEnabled){
      executor.recoverExpiredLeases();
      executor.recoverPendingOperations();
    }
    service = new SystemService({
      store,
      authRoot: config.authRoot,
      fingerprintKey: config.fingerprintKey,
      loginRateLimitKey:restoreVerify?null:config.loginRateLimitKey,
      loginLimiter,
      executor,
      config,
      clock,
    });
    const server = await startServer({ service, config, health });
    const workerIntervalMs = config.workerIntervalMs;
    let tick = Promise.resolve(null);
    const runTick = () => {
      if(!runtimeFenceMatches||executor===null)return;
      tick = tick.then(async()=>{
        const state=store.operationalState();
        if(state.writerEpoch!==config.writerEpoch)return null;
        executor.recoverExpiredLeases();
        if(state.mode!=='ACTIVE')return null;
        return executor.drainOnce();
      });
      tick.catch((error) => process.nextTick(() => { throw error; }));
    };
    const timer = runtimeFenceMatches&&executor!==null ? setInterval(runTick, workerIntervalMs) : null;
    timer?.unref?.();
    if(runtimeFenceMatches&&executor!==null)runTick();
    let stopped = false;
    const stop = async () => {
      if (stopped) return;
      stopped = true;
      clearInterval(timer);
      try {
        await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
        await tick;
      } finally {
        targets?.close();
        service.close();
        store.close();
        config.authRoot.fill(0);
        config.fingerprintKey.fill(0);
        config.loginRateLimitKey.fill(0);
      }
    };
    return Object.freeze({ server, store, service, executor, targets, stop, config, health, mutationDispatchEnabled, runtimeKind:'local-node' });
  } catch (error) {
    targets?.close();
    service?.close();
    store?.close();
    config.authRoot.fill(0);
    config.fingerprintKey.fill(0);
    config.loginRateLimitKey.fill(0);
    throw error;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const system = await startSystem();
  process.once('SIGINT', system.stop); process.once('SIGTERM', system.stop);
  console.log(`System Plus listening for ${system.config.origin} on ${system.config.host}:${system.config.port}`);
}
