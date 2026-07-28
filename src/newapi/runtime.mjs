import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { compileTargetPolicy } from './address-policy.mjs';
import { createNewApiAdapter } from './adapter.mjs';
import { createNewApiHttpClient } from './client.mjs';
import { compileCapabilityProfile } from './profile.mjs';
import { isLoopbackHost } from '../config/runtime.mjs';
import { SafeError, sha256 } from '../shared/core.mjs';
import { readSecretFile } from '../config/secret-file.mjs';

const ROOT_KEYS = new Set(['version','targets']);
const TARGET_KEYS = new Set(['id','alias','adminTokenFile','adminUserId','addressPolicy','profile','clientLimits']);
const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const TARGET_ROUTING_IDENTITY_DOMAIN = 'system-plus/target-routing-identity/v1';

function targetRoutingKey({ id, adminUserId, addressInput, policy }) {
  const normalizedAddresses = [...new Set((addressInput.allowedAddresses ?? []).map((value) => value.toLowerCase()))].sort();
  const normalizedCidrs = [...new Set((addressInput.allowedCidrs ?? []).map((value) => value.toLowerCase()))].sort();
  return sha256({
    domain: TARGET_ROUTING_IDENTITY_DOMAIN,
    targetId: id,
    adminUserId: adminUserId ?? null,
    destination: {
      origin: policy.origin,
      protocol: policy.protocol,
      hostname: policy.hostname,
      port: policy.port,
      hostHeader: policy.hostHeader,
      tlsServerName: policy.tlsServerName ?? null,
    },
    routingPolicy: {
      testMode: policy.testMode,
      allowHttpInTest: addressInput.allowHttpInTest === true,
      allowNonPublicInTest: policy.allowNonPublicInTest,
      allowedAddresses: normalizedAddresses,
      allowedCidrs: normalizedCidrs,
    },
  });
}

function exactRecord(value, keys, name) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
      || (Object.getPrototypeOf(value)!==Object.prototype&&Object.getPrototypeOf(value)!==null)) throw new SafeError('TARGET_CONFIG_INVALID', `${name} is invalid.`, 503);
  const descriptors=Object.getOwnPropertyDescriptors(value);
  for (const key of Reflect.ownKeys(descriptors)) {
    if(typeof key!=='string'||!keys.has(key)||!Object.hasOwn(descriptors[key],'value'))throw new SafeError('TARGET_CONFIG_INVALID', `${name} contains an unsupported field.`, 503);
  }
  return value;
}

function boundedText(value, name, max=128) {
  if (typeof value !== 'string' || value.length < 1 || value.length > max) throw new SafeError('TARGET_CONFIG_INVALID', `${name} is invalid.`, 503);
  return value;
}

export class TargetRegistry {
  #entries;
  #secrets;
  #closed=false;

  constructor(entries, secrets) {
    this.#entries = new Map(entries.map((entry) => [entry.id, Object.freeze(entry)]));
    this.#secrets = secrets;
  }

  get(instanceId) { return this.#entries.get(instanceId) ?? null; }
  values() { return Object.freeze([...this.#entries.values()]); }

  close() {
    if (this.#closed) return;
    this.#closed=true;
    for (const entry of this.#entries.values()) entry.adapter.close();
    for (const secret of this.#secrets) secret.fill(0);
  }
}

export async function createTargetRegistry(config, options = {}) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)
      || Object.keys(options).some((key) => key !== 'mutationGuard' && key !== 'requestTimeoutCapMs')
      || (options.mutationGuard !== undefined && typeof options.mutationGuard !== 'function')
      || (options.requestTimeoutCapMs !== undefined
        && (!Number.isSafeInteger(options.requestTimeoutCapMs)
          || options.requestTimeoutCapMs < 50
          || options.requestTimeoutCapMs > 300_000))) {
    throw new TypeError('Target registry options are invalid');
  }
  if (config.targetConfigPath === undefined || config.targetConfigPath === null) return new TargetRegistry([],[]);
  const configPath=resolve(config.targetConfigPath);
  let root;
  try { root=exactRecord(JSON.parse(await readFile(configPath,'utf8')),ROOT_KEYS,'Target configuration'); }
  catch(cause){
    if(cause instanceof SafeError)throw cause;
    const error=new SafeError('TARGET_CONFIG_INVALID','Target configuration could not be loaded.',503);error.cause=cause;throw error;
  }
  if (root.version!==1 || !Array.isArray(root.targets) || root.targets.length>1000) throw new SafeError('TARGET_CONFIG_INVALID','Target configuration is invalid.',503);
  const ids=new Set(),aliases=new Set(),entries=[],secrets=[];
  try {
    for (const input of root.targets) {
      exactRecord(input,TARGET_KEYS,'Target');
      const id=boundedText(input.id,'Target id');
      const alias=boundedText(input.alias,'Target alias',160);
      if(!ID.test(id)||ids.has(id)||aliases.has(alias))throw new SafeError('TARGET_CONFIG_INVALID','Target identities must be unique.',503);
      ids.add(id);aliases.add(alias);
      if(typeof input.adminTokenFile!=='string'||input.adminTokenFile.length<1)throw new SafeError('TARGET_CONFIG_INVALID','Target administrator secret file is required.',503);
      const addressInput=exactRecord(input.addressPolicy,new Set(['baseUrl','allowHttpInTest','allowNonPublicInTest','testMode','allowedAddresses','allowedCidrs']),'Target address policy');
      if(addressInput.testMode===true&&(config.production===true||!isLoopbackHost(config.host)))throw new SafeError('TARGET_CONFIG_INVALID','Test target policy is limited to loopback development.',503);
      const adminToken=await readSecretFile(resolve(dirname(configPath),input.adminTokenFile),{
        minBytes:1,maxBytes:64*1024,errorCode:'TARGET_SECRET_INVALID',
        errorMessage:'Target administrator secret must be a bounded owner-only regular file.',
      });
      if(adminToken.includes(0x0a)||adminToken.includes(0x0d)){
        adminToken.fill(0);
        throw new SafeError('TARGET_SECRET_INVALID','Target administrator secret is invalid.',503);
      }
      secrets.push(adminToken);
      const policy=compileTargetPolicy(addressInput);
      const profile=compileCapabilityProfile(input.profile);
      const clientLimits = options.requestTimeoutCapMs === undefined
        ? input.clientLimits
        : {
          ...(input.clientLimits ?? {}),
          timeoutMs: Math.min(input.clientLimits?.timeoutMs ?? options.requestTimeoutCapMs, options.requestTimeoutCapMs),
        };
      const client=createNewApiHttpClient({policy,adminToken,adminUserId:input.adminUserId,limits:clientLimits});
      const adapter=createNewApiAdapter({client,profile,mutationGuard:options.mutationGuard});
      const snapshot=adapter.getCapabilitySnapshot();
      entries.push({id,alias,targetKey:targetRoutingKey({id,adminUserId:input.adminUserId,addressInput,policy}),adapter,capabilityHash:snapshot.capabilityHash,writesLockedReason:snapshot.writesLockedReason});
    }
    return new TargetRegistry(entries,secrets);
  } catch(error) {
    for(const entry of entries)entry.adapter.close();
    for(const secret of secrets)secret.fill(0);
    throw error;
  }
}
