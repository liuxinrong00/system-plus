#!/usr/bin/env node
import { mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';
import { pathToFileURL } from 'node:url';
import { loadRuntimeConfig, withValidatedTransport } from './config/runtime.mjs';
import { Store } from './db/store.mjs';
import { SystemService } from './services/system.mjs';
import { startServer } from './server/app.mjs';
import { createTargetRegistry } from './newapi/runtime.mjs';
import { OperationExecutor } from './worker/executor.mjs';

export async function startSystem(configOverride) {
  const config = withValidatedTransport(configOverride ?? await loadRuntimeConfig());
  await mkdir(dirname(config.databasePath), { recursive: true });
  const store = new Store(config.databasePath);
  let targets;
  let service;
  try {
    targets = await createTargetRegistry(config);
    for (const target of targets.values()) {
      store.upsertInstance(target);
    }
    const clock=config.clock&&typeof config.clock.now==='function'?config.clock:Date;
    const executor = new OperationExecutor({
      store,
      targets,
      clock,
      reconciliationDelayMs: Number.isInteger(config.reconciliationDelayMs) ? config.reconciliationDelayMs : 1_000,
    });
    executor.recoverExpiredLeases();
    executor.recoverPendingOperations();
    service = new SystemService({ store, authRoot: config.authRoot, fingerprintKey: config.fingerprintKey, executor, config, clock });
    const server = await startServer({ service, config });
    const workerIntervalMs = Number.isInteger(config.workerIntervalMs) && config.workerIntervalMs >= 50 && config.workerIntervalMs <= 60_000 ? config.workerIntervalMs : 250;
    let tick = Promise.resolve(null);
    const runTick = () => {
      tick = tick.then(() => executor.drainOnce());
      tick.catch((error) => process.nextTick(() => { throw error; }));
    };
    const timer = setInterval(runTick, workerIntervalMs);
    timer.unref?.();
    runTick();
    let stopped = false;
    const stop = async () => {
      if (stopped) return;
      stopped = true;
      clearInterval(timer);
      try {
        await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
        await tick;
      } finally {
        targets.close(); service.close(); store.close(); config.authRoot.fill(0); config.fingerprintKey.fill(0);
      }
    };
    return Object.freeze({ server, store, service, executor, targets, stop, config });
  } catch (error) {
    targets?.close(); service?.close(); store.close(); config.authRoot.fill(0); config.fingerprintKey.fill(0);
    throw error;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const system = await startSystem();
  process.once('SIGINT', system.stop); process.once('SIGTERM', system.stop);
  console.log(`System Plus listening for ${system.config.origin} on ${system.config.host}:${system.config.port}`);
}
