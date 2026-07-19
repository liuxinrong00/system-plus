import { rm, mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
const runtime=await mkdtemp(join(tmpdir(),'system-plus-clean-'));
await rm(runtime,{recursive:true,force:true});
try {
  const init=spawnSync(process.execPath,['src/cli/main.mjs','init-runtime','--root',runtime],{encoding:'utf8'});
  if(init.status!==0)throw new Error(init.stderr);
  const config=join(runtime,'config','system-plus.json');
  const backup=join(runtime,'backups','clean-test.sqlite');
  const restored=join(runtime,'data','restored.sqlite');
  for(const args of [
    ['config','check','--config',config,'--require-loopback'],
    ['audit','checkpoint','--config',config],
    ['audit','verify','--config',config],
    ['backup','create','--config',config,'--to',backup],
    ['backup','verify','--config',config,'--backup',backup],
    ['restore','--config',config,'--backup',backup,'--to',restored],
  ]) {
    const run=spawnSync(process.execPath,['src/cli/main.mjs',...args],{encoding:'utf8'});
    if(run.status!==0)throw new Error(run.stderr||run.stdout);
  }
} finally {
  await rm(runtime,{recursive:true,force:true});
}
console.log('Clean runtime verification passed.');
