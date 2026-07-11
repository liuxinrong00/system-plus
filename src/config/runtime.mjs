import { mkdir, readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';

function asPort(value) { const port=Number(value); return Number.isInteger(port)&&port>0&&port<65536?port:3100; }
async function secret(path, fallback) { try { const value=await readFile(path); if(value.length>=32) return value; } catch {} return fallback(); }

export async function loadRuntimeConfig(path = process.env.SYSTEM_PLUS_CONFIG) {
  const root=resolve(process.cwd(),'.runtime');
  let configured={};
  if(path){ configured=JSON.parse(await readFile(resolve(path),'utf8')); }
  const dataDirectory=resolve(configured.dataDirectory??root);
  await mkdir(dataDirectory,{recursive:true});
  const secretDirectory=resolve(configured.secretDirectory??resolve(root,'secrets'));
  const authRoot=await secret(resolve(secretDirectory,'auth-root.key'),()=>randomBytes(32));
  const fingerprintKey=await secret(resolve(secretDirectory,'fingerprint.key'),()=>randomBytes(32));
  return Object.freeze({host:configured.host??'127.0.0.1',port:asPort(configured.port??process.env.PORT),databasePath:resolve(configured.databasePath??resolve(dataDirectory,'system-plus.sqlite')),webRoot:resolve(configured.webRoot??resolve(process.cwd(),'src','web')),authRoot,fingerprintKey,production:configured.production===true,origin:configured.origin??null});
}
