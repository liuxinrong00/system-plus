import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const root=await mkdtemp(join(tmpdir(),'system-plus-production-'));await rm(root,{recursive:true,force:true});const config=join(root,'config','system-plus.json');
function run(args){return new Promise((resolve,reject)=>{const c=spawn(process.execPath,args,{cwd:process.cwd(),stdio:['ignore','pipe','pipe']});let out='',err='';c.stdout.on('data',d=>out+=d);c.stderr.on('data',d=>err+=d);c.on('exit',code=>code===0?resolve(out):reject(new Error(err||out)));});}
try{await run(['src/cli/main.mjs','init-runtime','--root',root]);await run(['scripts/clean-test.mjs']);console.log('Production-mode prerequisites passed.');}finally{await rm(root,{recursive:true,force:true});}
