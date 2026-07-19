import { randomBytes, randomUUID, generateKeyPairSync, sign } from 'node:crypto';
import { readFile, writeFile, copyFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { Store, createBackup, verifyBackup } from '../db/store.mjs';
import { hashPassword } from '../security/password.mjs';
import { deriveTotpSecret, generateTotp } from '../security/totp.mjs';
import { canonicalJson } from '../shared/core.mjs';
import { validateRuntimeTransport } from '../config/runtime.mjs';

const ROLES=new Set(['REQUESTER','APPROVER','OPERATOR','AUDITOR','ADMIN']);
const generatedPassword=()=>randomBytes(24).toString('base64url');
async function loadConfig(path){const value=JSON.parse(await readFile(path,'utf8'));if(!value.databasePath||!value.secretDirectory)throw new Error('Invalid runtime configuration');return Object.freeze({...value,...validateRuntimeTransport(value)});}
function makeIdentity(authRootKey,index,username=`operator${index+1}`,displayName=`Operator ${index+1}`,roles=['REQUESTER','APPROVER','OPERATOR','AUDITOR']){const id=randomUUID();const password=generatedPassword();return hashPassword(password).then((passwordRecord)=>{const secret=deriveTotpSecret(authRootKey,id);try{return {userRecord:{id,username,displayName,passwordRecord,roles},enrollment:{username,password,totpSecret:secret.toString('base64'),currentCode:generateTotp(secret)}};}finally{secret.fill(0);}});}
export async function createDefaultCliPorts(){return {
 config:{createInitial:async({paths})=>({runtimeConfig:{host:'127.0.0.1',port:3100,databasePath:paths.databasePath,secretDirectory:paths.secretDirectory,dataDirectory:dirname(paths.databasePath),targetConfigPath:paths.targetConfigPath,origin:'http://127.0.0.1:3100',production:false,tlsTermination:'none',trustProxyHeaders:false,sessionCookieSecure:false},targetConfig:{version:1,targets:[]}}),check:async({configPath,requireLoopback})=>{const config=await loadConfig(configPath);if(requireLoopback&&config.host!=='127.0.0.1'&&config.host!=='::1')throw new Error('Loopback is required');return config;}},
 database:{migrate:async({databasePath,config})=>{const db=new Store(databasePath??config.databasePath);db.close();}},
 roles:{validate:async({roles})=>{if(!Array.isArray(roles)||roles.length===0||roles.some(r=>!ROLES.has(r)))throw new Error('Invalid roles');return [...new Set(roles)].sort();}},
 identity:{createBootstrapUser:async({authRootKey,index})=>makeIdentity(authRootKey,index),createUser:async({config,username,displayName,roles})=>{const root=await readFile(resolve(config.secretDirectory,'auth-root.key'));try{return await makeIdentity(root,0,username,displayName,roles);}finally{root.fill(0);}}},
 users:{insert:async({databasePath,config,userRecord})=>{const db=new Store(databasePath??config.databasePath);try{db.createUser(userRecord);}finally{db.close();}},disable:async({config,userId})=>{const db=new Store(config.databasePath);try{db.db.prepare('UPDATE users SET disabled_at=?,version=version+1 WHERE id=?').run(Date.now(),userId);}finally{db.close();}},setRoles:async({config,userId,roles})=>{const db=new Store(config.databasePath);try{db.db.prepare('UPDATE users SET roles_json=?,version=version+1 WHERE id=?').run(canonicalJson(roles),userId);}finally{db.close();}}},
 backup:{create:async({config,destination})=>createBackup(config.databasePath,destination),verify:async({backupPath})=>{await verifyBackup(backupPath);return {ok:true};},restore:async({backupPath,destination})=>copyFile(backupPath,destination)},
 audit:{verify:async({config})=>{const db=new Store(config.databasePath);try{return {ok:db.verifyAudit().valid};}finally{db.close();}},export:async({config,destination})=>{const db=new Store(config.databasePath);try{await writeFile(destination,`${JSON.stringify({audit:db.listAudit(10000),verification:db.verifyAudit()})}\n`,{mode:0o600});return {ok:true};}finally{db.close();}},checkpoint:async({config})=>{const db=new Store(config.databasePath);try{const check=db.verifyAudit();db.db.prepare('INSERT OR REPLACE INTO audit_checkpoints(seq,entry_hash,signature,created_at) VALUES(?,?,?,?)').run(check.sequence,check.hash,'local-unanchored',Date.now());return {ok:true};}finally{db.close();}}},
 doctor:{run:async({config,requireLoopback})=>{const db=new Store(config.databasePath);try{return {ok:(!requireLoopback||config.host==='127.0.0.1'||config.host==='::1')&&db.verifyAudit().valid,findings:[{code:'DATABASE',status:'ok'},{code:'AUDIT_CHAIN',status:db.verifyAudit().valid?'ok':'error'}]};}finally{db.close();}}}
};}
