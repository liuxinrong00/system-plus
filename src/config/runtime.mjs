import { mkdir, readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { resolve } from 'node:path';
import { SafeError } from '../shared/core.mjs';
import { loadOrCreateSecretFile, readSecretFile } from './secret-file.mjs';

const REVERSE_PROXY_TLS = 'trusted-reverse-proxy';

function invalidTransport(message) {
  throw new SafeError('INSECURE_TRANSPORT_CONFIG', message, 503);
}

function asPort(value) {
  if (value === undefined || value === null || value === '') return 3100;
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) invalidTransport('The listen port is invalid.');
  return port;
}

function normalizedHost(value) {
  const host = value ?? '127.0.0.1';
  if (typeof host !== 'string' || host.length === 0 || host.length > 253 || /[\s/\\]/.test(host)) {
    invalidTransport('The listen host is invalid.');
  }
  return host.toLowerCase();
}

export function isLoopbackHost(value) {
  const host = normalizedHost(value);
  if (host === '::1') return true;
  if (isIP(host) !== 4) return false;
  return Number(host.split('.')[0]) === 127;
}

function originHost(url) {
  return url.hostname.startsWith('[') && url.hostname.endsWith(']')
    ? url.hostname.slice(1, -1).toLowerCase()
    : url.hostname.toLowerCase();
}

function normalizeOrigin(value, host, port, loopback, production) {
  const input = value ?? (loopback ? `http://${host.includes(':') ? `[${host}]` : host}:${port}` : null);
  if (typeof input !== 'string') invalidTransport('A fixed trusted origin is required.');
  let url;
  try { url = new URL(input); } catch { invalidTransport('The trusted origin is invalid.'); }
  if (!['http:','https:'].includes(url.protocol) || url.username || url.password || url.pathname !== '/' || url.search || url.hash) {
    invalidTransport('The trusted origin must be an HTTP(S) origin without credentials, path, query, or fragment.');
  }
  if (loopback && !production && originHost(url) !== host) invalidTransport('A loopback development origin must match the listen host.');
  return url.origin;
}

export function validateRuntimeTransport(configured = {}) {
  if (configured === null || typeof configured !== 'object' || Array.isArray(configured)) invalidTransport('Runtime configuration is invalid.');
  const host = normalizedHost(configured.host);
  const port = asPort(configured.port ?? process.env.PORT);
  const loopback = isLoopbackHost(host);
  const production = configured.production === true;
  const tlsTermination = configured.tlsTermination ?? 'none';
  const trustProxyHeaders = configured.trustProxyHeaders === true;
  const sessionCookieSecure = configured.sessionCookieSecure ?? false;
  const origin = normalizeOrigin(configured.origin, host, port, loopback, production);
  const originProtocol = new URL(origin).protocol;

  if (trustProxyHeaders) invalidTransport('Proxy headers are not trusted; configure the fixed origin instead.');
  if (!loopback && !production) invalidTransport('Non-loopback listening requires production TLS termination.');
  if (production && tlsTermination !== REVERSE_PROXY_TLS) invalidTransport('Production requires trusted reverse-proxy TLS termination.');
  if (!production && tlsTermination !== 'none') invalidTransport('TLS termination may only be declared in production mode.');
  if (production && configured.sessionCookieSecure !== true) invalidTransport('Production requires an explicit Secure session-cookie policy.');
  if (production && originProtocol !== 'https:') invalidTransport('Production requires a fixed HTTPS origin.');

  return Object.freeze({ host, port, production, tlsTermination, trustProxyHeaders: false, sessionCookieSecure, origin });
}

export function withValidatedTransport(config) {
  return Object.freeze({ ...config, ...validateRuntimeTransport(config) });
}

async function secret(path, allowCreate) {
  const options = {
    minBytes:32, maxBytes:32,
    errorCode:'RUNTIME_SECRET_INVALID',
    errorMessage:'Runtime secret files must be 32-byte owner-only regular files.',
  };
  return allowCreate
    ? loadOrCreateSecretFile(path, options)
    : readSecretFile(path, options);
}

export async function loadRuntimeConfig(path = process.env.SYSTEM_PLUS_CONFIG) {
  const root = resolve(process.cwd(), '.runtime');
  const configuredRuntime = typeof path === 'string' && path.length > 0;
  let configured = {};
  if (configuredRuntime) configured = JSON.parse(await readFile(resolve(path), 'utf8'));
  const dataDirectory = resolve(configured.dataDirectory ?? root);
  await mkdir(dataDirectory, { recursive:true });
  const secretDirectory = resolve(configured.secretDirectory ?? resolve(root, 'secrets'));
  let authRoot;
  let fingerprintKey;
  try {
    authRoot = await secret(resolve(secretDirectory, 'auth-root.key'), !configuredRuntime);
    fingerprintKey = await secret(resolve(secretDirectory, 'fingerprint.key'), !configuredRuntime);
    return withValidatedTransport({
      ...configured,
      dataDirectory,
      secretDirectory,
      databasePath:resolve(configured.databasePath ?? resolve(dataDirectory, 'system-plus.sqlite')),
      webRoot:resolve(configured.webRoot ?? resolve(process.cwd(), 'src', 'web')),
      authRoot,
      fingerprintKey,
    });
  } catch (error) {
    authRoot?.fill(0);
    fingerprintKey?.fill(0);
    throw error;
  }
}
