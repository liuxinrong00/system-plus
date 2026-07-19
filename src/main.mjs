#!/usr/bin/env node
import { mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';
import { pathToFileURL } from 'node:url';
import { loadRuntimeConfig, withValidatedTransport } from './config/runtime.mjs';
import { Store } from './db/store.mjs';
import { SystemService } from './services/system.mjs';
import { startServer } from './server/app.mjs';

export async function startSystem(configOverride) {
  const config = withValidatedTransport(configOverride ?? await loadRuntimeConfig());
  await mkdir(dirname(config.databasePath), { recursive: true });
  const store = new Store(config.databasePath);
  const service = new SystemService({ store, authRoot: config.authRoot, fingerprintKey: config.fingerprintKey, config });
  const server = await startServer({ service, config });
  const stop = () => server.close(() => { store.close(); config.authRoot.fill(0); config.fingerprintKey.fill(0); });
  return Object.freeze({ server, store, service, stop, config });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const system = await startSystem();
  process.once('SIGINT', system.stop); process.once('SIGTERM', system.stop);
  console.log(`System Plus listening for ${system.config.origin} on ${system.config.host}:${system.config.port}`);
}
