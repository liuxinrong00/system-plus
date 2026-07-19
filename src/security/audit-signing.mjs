import { sign, verify } from 'node:crypto';
import { lstat, readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { canonicalJson, SafeError } from '../shared/core.mjs';
import { readSecretFile } from '../config/secret-file.mjs';

const SIGNING_DOMAIN = 'system-plus/audit-signature/v1';
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;

function privateKeyPath(config) {
  return resolve(config.auditPrivateKeyPath ?? resolve(config.secretDirectory, 'audit-signing-private.pem'));
}

function publicKeyPath(config) {
  return resolve(config.auditPublicKeyPath ?? resolve(dirname(config.secretDirectory), 'config', 'audit-signing-public.pem'));
}

function payload(purpose, value) {
  return Buffer.from(canonicalJson({domain:SIGNING_DOMAIN,purpose,value}), 'utf8');
}

async function readPublicKey(config) {
  const path = publicKeyPath(config);
  const info = await lstat(path);
  if (!info.isFile() || info.isSymbolicLink() || info.size < 64 || info.size > 16 * 1024) {
    throw new SafeError('AUDIT_PUBLIC_KEY_INVALID','Audit public key is invalid.',503);
  }
  return readFile(path);
}

export async function signAuditDocument(config, purpose, value) {
  const key = await readSecretFile(privateKeyPath(config), {
    minBytes:64,maxBytes:16*1024,
    errorCode:'AUDIT_PRIVATE_KEY_INVALID',
    errorMessage:'Audit private key must be an owner-only regular file.',
  });
  try {
    return sign(null, payload(purpose, value), key).toString('base64url');
  } catch (cause) {
    const error = new SafeError('AUDIT_PRIVATE_KEY_INVALID','Audit private key is invalid.',503);
    error.cause = cause;
    throw error;
  } finally {
    key.fill(0);
  }
}

export async function verifyAuditDocument(config, purpose, value, signature) {
  if (typeof signature !== 'string' || !SIGNATURE.test(signature)) return false;
  let key;
  try {
    key = await readPublicKey(config);
    return verify(null, payload(purpose, value), key, Buffer.from(signature, 'base64url'));
  } catch {
    return false;
  } finally {
    key?.fill(0);
  }
}
