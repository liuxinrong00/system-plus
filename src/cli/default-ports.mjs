import { createHash, randomBytes, randomUUID, generateKeyPairSync } from 'node:crypto';
import { constants as fsConstants, createReadStream } from 'node:fs';
import { chmod, copyFile, lstat, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { Store, createBackup, verifyBackup } from '../db/store.mjs';
import { hashPassword } from '../security/password.mjs';
import { deriveTotpSecret, generateTotp } from '../security/totp.mjs';
import { canonicalJson } from '../shared/core.mjs';
import { loadRuntimeConfig } from '../config/runtime.mjs';
import { readSecretFile } from '../config/secret-file.mjs';
import { createTargetRegistry } from '../newapi/runtime.mjs';
import { signAuditDocument, verifyAuditDocument } from '../security/audit-signing.mjs';

const ROLES=new Set(['REQUESTER','APPROVER','OPERATOR','AUDITOR','ADMIN']);
const generatedPassword=()=>randomBytes(24).toString('base64url');
async function loadConfig(path) {
  const runtime = await loadRuntimeConfig(path);
  let targets;
  try {
    targets = await createTargetRegistry(runtime);
    const { authRoot, fingerprintKey, ...config } = runtime;
    return Object.freeze(config);
  } finally {
    targets?.close();
    runtime.authRoot.fill(0);
    runtime.fingerprintKey.fill(0);
  }
}
function makeIdentity(authRootKey,index,username=`operator${index+1}`,displayName=`Operator ${index+1}`,roles=['REQUESTER','APPROVER','OPERATOR','AUDITOR']){const id=randomUUID();const password=generatedPassword();return hashPassword(password).then((passwordRecord)=>{const secret=deriveTotpSecret(authRootKey,id);try{return {userRecord:{id,username,displayName,passwordRecord,roles},enrollment:{username,password,totpSecret:secret.toString('base64'),currentCode:generateTotp(secret)}};}finally{secret.fill(0);}});}
async function sha256File(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

async function readBackupManifest(path) {
  const info = await lstat(path);
  if (!info.isFile() || info.isSymbolicLink() || info.size < 2 || info.size > 64 * 1024) {
    throw new Error('Invalid backup manifest');
  }
  return JSON.parse(await readFile(path, 'utf8'));
}

function checkpointDocument(sequence, hash) {
  return Object.freeze({version:1,sequence,hash});
}

async function verifySignedCheckpoints(config, db, chain = db.verifyAudit()) {
  if (!chain.valid) return false;
  const rows = db.db.prepare('SELECT seq,entry_hash,signature FROM audit_checkpoints ORDER BY seq').all();
  for (const row of rows) {
    const event = row.seq === 0 ? {entry_hash:'GENESIS'} : db.db.prepare('SELECT entry_hash FROM audit_events WHERE seq=?').get(row.seq);
    if (!event || event.entry_hash !== row.entry_hash) return false;
    if (!await verifyAuditDocument(config, 'checkpoint', checkpointDocument(row.seq,row.entry_hash), row.signature)) return false;
  }
  return true;
}

async function createSignedCheckpoint(config, db) {
  const chain = db.verifyAudit();
  if (!chain.valid) throw new Error('Audit chain is invalid');
  const document = checkpointDocument(chain.sequence, chain.hash);
  const signature = await signAuditDocument(config, 'checkpoint', document);
  db.db.prepare('INSERT OR REPLACE INTO audit_checkpoints(seq,entry_hash,signature,created_at) VALUES(?,?,?,?)').run(chain.sequence,chain.hash,signature,Date.now());
  return {ok:true};
}

async function createSignedBackup(config, destination) {
  const manifestPath = `${destination}.manifest.json`;
  let manifestCreated = false;
  try {
    const backup = await createBackup(config.databasePath,destination);
    const verification = await verifyBackup(destination);
    const document = Object.freeze({
      version:1,
      database:Object.freeze({sha256:backup.sha256,bytes:backup.bytes}),
      audit:verification.audit,
    });
    const signature = await signAuditDocument(config, 'backup-manifest', document);
    await writeFile(manifestPath, `${JSON.stringify({document,signature})}\n`, {flag:'wx',mode:0o600});
    manifestCreated = true;
    await chmod(manifestPath,0o600);
    return {ok:true};
  } catch (error) {
    await rm(destination,{force:true}).catch(()=>{});
    if (manifestCreated) await rm(manifestPath,{force:true}).catch(()=>{});
    throw error;
  }
}

async function verifySignedBackup(config, backupPath) {
  const verification = await verifyBackup(backupPath);
  const manifest = await readBackupManifest(`${backupPath}.manifest.json`);
  const document = manifest?.document;
  const info = await lstat(backupPath);
  if (!document || document.version !== 1 || document.database?.bytes !== info.size
      || document.database?.sha256 !== await sha256File(backupPath)
      || document.audit?.valid !== true
      || document.audit.sequence !== verification.audit.sequence
      || document.audit.hash !== verification.audit.hash
      || !await verifyAuditDocument(config,'backup-manifest',document,manifest.signature)) {
    throw new Error('Backup signature or manifest is invalid');
  }
  return {ok:true};
}

async function restoreVerifiedBackup(backupPath, destination) {
  await copyFile(backupPath,destination,fsConstants.COPYFILE_EXCL);
  await chmod(destination,0o600);
  return {ok:true};
}

export async function createDefaultCliPorts() {
  return {
    config:{
      createInitial:async({paths})=>({
        runtimeConfig:{
          host:'127.0.0.1',port:3100,databasePath:paths.databasePath,
          secretDirectory:paths.secretDirectory,dataDirectory:dirname(paths.databasePath),
          targetConfigPath:paths.targetConfigPath,
          auditPrivateKeyPath:paths.auditPrivateKeyPath,auditPublicKeyPath:paths.auditPublicKeyPath,
          origin:'http://127.0.0.1:3100',production:false,tlsTermination:'none',
          trustProxyHeaders:false,sessionCookieSecure:false,
        },
        targetConfig:{version:1,targets:[]},
      }),
      check:async({configPath,requireLoopback})=>{
        const config=await loadConfig(configPath);
        if(requireLoopback&&config.host!=='127.0.0.1'&&config.host!=='::1')throw new Error('Loopback is required');
        return config;
      },
    },
    database:{migrate:async({databasePath,config})=>{const db=new Store(databasePath??config.databasePath);db.close();}},
    roles:{validate:async({roles})=>{if(!Array.isArray(roles)||roles.length===0||roles.some(r=>!ROLES.has(r)))throw new Error('Invalid roles');return [...new Set(roles)].sort();}},
    identity:{
      createBootstrapUser:async({authRootKey,index})=>makeIdentity(authRootKey,index),
      createUser:async({config,username,displayName,roles})=>{
        const root=await readSecretFile(resolve(config.secretDirectory,'auth-root.key'),{
          minBytes:32,maxBytes:32,errorCode:'RUNTIME_SECRET_INVALID',
          errorMessage:'Runtime authentication root is invalid.',
        });
        try{return await makeIdentity(root,0,username,displayName,roles);}finally{root.fill(0);}
      },
    },
    users:{
      insert:async({databasePath,config,userRecord})=>{const db=new Store(databasePath??config.databasePath);try{return db.createUser(userRecord);}finally{db.close();}},
      disable:async({config,userId})=>{const db=new Store(config.databasePath);try{return db.disableUser(userId);}finally{db.close();}},
      setRoles:async({config,userId,roles})=>{const db=new Store(config.databasePath);try{return db.setUserRoles(userId,roles);}finally{db.close();}},
    },
    backup:{
      create:async({config,destination})=>createSignedBackup(config,destination),
      verify:async({config,backupPath})=>verifySignedBackup(config,backupPath),
      restore:async({backupPath,destination})=>restoreVerifiedBackup(backupPath,destination),
    },
    audit:{
      verify:async({config})=>{
        const db=new Store(config.databasePath);
        try{const chain=db.verifyAudit();return {ok:chain.valid&&await verifySignedCheckpoints(config,db,chain)};}finally{db.close();}
      },
      export:async({config,destination})=>{
        const db=new Store(config.databasePath);
        try{
          const verification=db.verifyAudit();
          if(!verification.valid||!await verifySignedCheckpoints(config,db,verification))throw new Error('Audit verification failed');
          const checkpoints=db.db.prepare('SELECT seq,entry_hash,signature,created_at FROM audit_checkpoints ORDER BY seq').all();
          const document=Object.freeze({version:1,audit:db.listAudit(Math.max(verification.sequence,1)),verification,checkpoints});
          const signature=await signAuditDocument(config,'audit-export',document);
          await writeFile(destination,`${JSON.stringify({document,signature})}\n`,{flag:'wx',mode:0o600});
          await chmod(destination,0o600);
          return {ok:true};
        }finally{db.close();}
      },
      checkpoint:async({config})=>{const db=new Store(config.databasePath);try{return await createSignedCheckpoint(config,db);}finally{db.close();}},
    },
    doctor:{
      run:async({config,requireLoopback})=>{
        const db=new Store(config.databasePath);
        try{
          const chain=db.verifyAudit();
          const auditOk=chain.valid&&await verifySignedCheckpoints(config,db,chain);
          const loopbackOk=!requireLoopback||config.host==='127.0.0.1'||config.host==='::1';
          return {ok:loopbackOk&&auditOk,findings:[{code:'DATABASE',status:'ok'},{code:'AUDIT_CHAIN',status:auditOk?'ok':'error'}]};
        }finally{db.close();}
      },
    },
  };
}
