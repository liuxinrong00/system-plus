import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer as createNetServer } from 'node:net';
import { request as httpRequest } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { EXPECTED_RELEASE_SOURCE_SHA_ENV, validateExpectedReleaseIdentity } from '../src/config/runtime.mjs';

const PROJECT_ROOT = resolve(import.meta.dirname, '..');
const DIST = join(PROJECT_ROOT, 'dist');
const DIST_CLI = join(DIST, 'src', 'cli', 'main.mjs');
const DIST_SERVER = join(DIST, 'src', 'main.mjs');
const MAX_CAPTURE = 256 * 1024;

function expectedProductionSourceSha(environment = process.env) {
  const deploymentValue = environment[EXPECTED_RELEASE_SOURCE_SHA_ENV];
  const ciValue = environment.GITHUB_SHA;
  if (deploymentValue !== undefined && ciValue !== undefined) {
    assert.equal(deploymentValue, ciValue, 'Deployment and CI source identities must agree.');
  }
  const value = deploymentValue ?? ciValue;
  assert.ok(value !== undefined, `Production smoke requires ${EXPECTED_RELEASE_SOURCE_SHA_ENV} or trusted CI GITHUB_SHA.`);
  return validateExpectedReleaseIdentity({version:1,sourceSha:value},{production:true}).sourceSha;
}

function capture(stream, state, key) {
  stream.on('data', (chunk) => {
    if (state[key].length < MAX_CAPTURE) state[key] += chunk.toString('utf8').slice(0, MAX_CAPTURE - state[key].length);
  });
}

function runNode(args, options = {}) {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn(process.execPath, args, {
      cwd:options.cwd ?? PROJECT_ROOT,
      env:options.env ?? process.env,
      stdio:['ignore','pipe','pipe'],
    });
    const output = {stdout:'',stderr:''};
    capture(child.stdout,output,'stdout');
    capture(child.stderr,output,'stderr');
    child.once('error',rejectRun);
    child.once('exit',(code,signal) => {
      if(code===0)resolveRun(output);
      else rejectRun(new Error(`Node command failed (${code ?? signal}): ${output.stderr || output.stdout}`));
    });
  });
}

async function freePort() {
  const server=createNetServer();
  await new Promise((resolveListen,rejectListen)=>{server.once('error',rejectListen);server.listen(0,'127.0.0.1',resolveListen);});
  const {port}=server.address();
  await new Promise((resolveClose)=>server.close(resolveClose));
  return port;
}

function launchServer(configPath, expectedSourceSha) {
  const child=spawn(process.execPath,[DIST_SERVER],{
    cwd:DIST,
    env:{...process.env,SYSTEM_PLUS_CONFIG:configPath,[EXPECTED_RELEASE_SOURCE_SHA_ENV]:expectedSourceSha},
    stdio:['ignore','pipe','pipe'],
  });
  const output={stdout:'',stderr:''};
  capture(child.stdout,output,'stdout');
  capture(child.stderr,output,'stderr');
  return {child,output};
}

async function waitForLive(url, launched) {
  for(let attempt=0;attempt<100;attempt+=1){
    if(launched.child.exitCode!==null)throw new Error(`Built server exited early: ${launched.output.stderr || launched.output.stdout}`);
    try{
      const response=await fetch(`${url}/health/live`,{signal:AbortSignal.timeout(500),cache:'no-store'});
      if(response.status===200)return;
    }catch{}
    await new Promise((resolveWait)=>setTimeout(resolveWait,50));
  }
  throw new Error(`Built server did not become live: ${launched.output.stderr || launched.output.stdout}`);
}

async function stopServer(launched) {
  if(launched.child.exitCode!==null)return;
  launched.child.kill('SIGTERM');
  const exited=once(launched.child,'exit');
  const timeout=new Promise((_,rejectTimeout)=>setTimeout(()=>rejectTimeout(new Error('Built server did not stop')),5000));
  try{await Promise.race([exited,timeout]);}
  finally{if(launched.child.exitCode===null)launched.child.kill('SIGKILL');}
}

const runtime=await mkdtemp(join(tmpdir(),'system-plus-production-'));
let launched;
try{
  const expectedSourceSha=expectedProductionSourceSha();
  await runNode([join(PROJECT_ROOT,'scripts','verify-build.mjs')]);
  await runNode([DIST_CLI,'init-runtime','--root',runtime,'--force'],{cwd:DIST});
  const configPath=join(runtime,'config','system-plus.json');
  const enrollmentPath=join(runtime,'secrets','bootstrap-enrollment.json');
  const config=JSON.parse(await readFile(configPath,'utf8'));
  const port=await freePort();
  Object.assign(config,{
    host:'127.0.0.1',port,production:true,
    tlsTermination:'trusted-reverse-proxy',trustProxyHeaders:false,
    sessionCookieSecure:true,origin:'https://system-plus.test',
  });
  await writeFile(configPath,`${JSON.stringify(config,null,2)}\n`);
  const enrollment=JSON.parse(await readFile(enrollmentPath,'utf8')).users[0];
  const url=`http://127.0.0.1:${port}`;

  launched=launchServer(configPath,expectedSourceSha);
  await waitForLive(url,launched);
  const asset=await fetch(`${url}/`,{cache:'no-store'});
  assert.equal(asset.status,200);
  assert.match(await asset.text(),/System Plus/);

  const loginBody=JSON.stringify({username:enrollment.username,password:enrollment.password,totp:enrollment.currentCode});
  const login=await new Promise((resolveLogin,rejectLogin)=>{
    const request=httpRequest(`${url}/api/v1/auth/login`,{
      method:'POST',
      headers:{
        'content-type':'application/json',
        'content-length':Buffer.byteLength(loginBody),
        origin:config.origin,
        host:new URL(config.origin).host,
      },
    },(response)=>{
      response.resume();
      response.once('error',rejectLogin);
      response.once('end',()=>resolveLogin({
        status:response.statusCode,
        setCookie:Array.isArray(response.headers['set-cookie'])?response.headers['set-cookie'][0]:response.headers['set-cookie'],
      }));
    });
    request.once('error',rejectLogin);
    request.end(loginBody);
  });
  assert.equal(login.status,200);
  const setCookie=login.setCookie;
  assert.match(setCookie,/; Secure;/);
  assert.match(setCookie,/; HttpOnly;/);
  assert.match(setCookie,/; SameSite=Strict$/);
  const cookie=setCookie.split(';',1)[0];
  const dashboard=await fetch(`${url}/api/v1/dashboard`,{headers:{cookie},cache:'no-store'});
  const dashboardPayload=await dashboard.json();
  assert.equal(dashboard.status,200,JSON.stringify({code:dashboardPayload.code,detail:dashboardPayload.detail}));
  assert.equal(dashboardPayload.data.audit.valid,true);
  const effectiveDeadline=dashboard.headers.get('x-system-plus-session-expires-at');
  const absoluteDeadline=dashboard.headers.get('x-system-plus-session-absolute-expires-at');
  assert.match(effectiveDeadline,/^(0|[1-9][0-9]{0,15})$/);
  assert.match(absoluteDeadline,/^(0|[1-9][0-9]{0,15})$/);
  assert.ok(Number(effectiveDeadline)<=Number(absoluteDeadline));
  assert.equal(Object.hasOwn(dashboardPayload.data,'expiresAt'),false);
  assert.equal(Object.hasOwn(dashboardPayload.data,'absoluteExpiresAt'),false);
  const forbidden=await fetch(`${url}/api/v1/proxy`,{headers:{cookie},cache:'no-store'});
  assert.equal(forbidden.status,404);

  await stopServer(launched);
  launched=launchServer(configPath,expectedSourceSha);
  await waitForLive(url,launched);
  const persisted=await fetch(`${url}/api/v1/dashboard`,{headers:{cookie},cache:'no-store'});
  const persistedPayload=await persisted.json();
  assert.equal(persisted.status,200,JSON.stringify({code:persistedPayload.code,detail:persistedPayload.detail}));
  assert.equal(persistedPayload.data.audit.valid,true);
  console.log('Built production artifact passed asset, authentication, authorization, audit, and restart smoke checks.');
}finally{
  if(launched)await stopServer(launched).catch(()=>{});
  await rm(runtime,{recursive:true,force:true});
}
