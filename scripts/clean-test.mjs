import { readFile, rm, mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
const runtime=await mkdtemp(join(tmpdir(),'system-plus-clean-'));
await rm(runtime,{recursive:true,force:true});
try {
  const init=spawnSync(process.execPath,['src/cli/main.mjs','init-runtime','--root',runtime],{encoding:'utf8'});
  if(init.status!==0)throw new Error(init.stderr);
  const config=join(runtime,'config','system-plus.json');
  const backup=join(runtime,'backups','clean-test.sqlite');
  const checkpoint=join(runtime,'backups','clean-test.checkpoint.json');
  const enrollment=join(runtime,'clean-test.enrollment.json');
  const restored=join(runtime,'data','restored.sqlite');
  const runCli=(args)=>{
    const run=spawnSync(process.execPath,['src/cli/main.mjs',...args],{encoding:'utf8'});
    if(run.status!==0)throw new Error(`${args.join(' ')}: ${run.stderr||run.stdout}`);
  };
  runCli(['config','check','--config',config,'--require-loopback']);
  runCli(['user','add','--config',config,'--username','clean-test','--roles','ADMIN','--enrollment-file',enrollment]);
  const databasePath=JSON.parse(await readFile(config,'utf8')).databasePath;
  const database=new DatabaseSync(databasePath,{readOnly:true});
  let actorId;
  try { actorId=database.prepare('SELECT id FROM users WHERE username=?').get('clean-test').id; }
  finally { database.close(); }
  runCli(['audit','checkpoint','--config',config,'--to',checkpoint]);
  runCli(['audit','verify','--config',config]);
  runCli(['maintenance','freeze','--config',config,'--actor-id',actorId,'--reason','CLEAN_TEST']);
  runCli(['backup','create','--config',config,'--to',backup,'--actor-id',actorId,'--retention-class','operational']);
  runCli(['backup','verify','--config',config,'--backup',backup]);
  runCli(['restore','--config',config,'--backup',backup,'--to',restored]);
} finally {
  await rm(runtime,{recursive:true,force:true});
}
console.log('Clean runtime verification passed.');
