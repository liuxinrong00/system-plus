import { createServer } from 'node:http';
import { readFile, realpath } from 'node:fs/promises';
import { extname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { randomUUID } from 'node:crypto';
import { SafeError, requireInteger, requireString } from '../shared/core.mjs';
import { trustedSocketNetworkCohort } from '../security/login-limiter.mjs';
import { assertExactObject, readApplyCredential, readJson } from './body.mjs';
import { clearCookie, parseCookies, serializeCookie } from './cookies.mjs';
import { createProblemDocument, problemFromError } from './problem.mjs';
import { readResourceForRoute } from './read-authorization.mjs';
import { requireExactMutationRequest } from './request-security.mjs';
import { encodeSessionDeadlineHeaders } from '../web/contracts.mjs';

const MIME=Object.freeze({'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.mjs':'text/javascript; charset=utf-8','.js':'text/javascript; charset=utf-8'});
function security(res,authenticated=false){res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');res.setHeader('Content-Security-Policy',"default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; connect-src 'self'; object-src 'none'; script-src 'self'; style-src 'self'");if(authenticated)res.setHeader('Cache-Control','no-store');}
function sendJson(res,status,data,requestId){security(res,true);res.statusCode=status;res.setHeader('Content-Type','application/json; charset=utf-8');res.end(JSON.stringify({ok:true,data,meta:{requestId}}));}
function sendProblem(res, error, requestId) {
  const problem = problemFromError(error);
  security(res, true);
  res.statusCode = problem.status;
  res.setHeader('Content-Type', 'application/problem+json; charset=utf-8');
  for (const [name, value] of Object.entries(problem.headers)) res.setHeader(name, value);
  res.end(JSON.stringify(createProblemDocument(problem, requestId)));
}
function auditLimit(value) { return value === null ? 100 : requireInteger(Number(value), 'limit', 1, 200); }
function etag(value){return `"${value}"`;}
function version(req){const raw=req.headers['if-match'];if(typeof raw!=='string'||!/^"?\d+"?$/.test(raw))throw new SafeError('PRECONDITION_REQUIRED','If-Match is required.',428);return Number(raw.replaceAll('"',''));}
function idempotency(req){const value=req.headers['idempotency-key'];if(typeof value!=='string'||!/^[0-9a-f-]{36}$/i.test(value))throw new SafeError('VALIDATION_ERROR','A UUID Idempotency-Key is required.');return value;}
function sessionTokenFrom(req) {
  return parseCookies(req.headers.cookie).sp_session;
}
function sessionFrom(req, service, { slide = true } = {}) {
  return service.authenticate(sessionTokenFrom(req), { slide });
}
function mutation(req, service) {
  const session = sessionFrom(req, service);
  service.requireMutation(session, req.headers['x-csrf-token']);
  return session;
}
function healthFields(health) {
  if (!health) return Object.freeze({});
  return Object.freeze({
    packageVersion: health.packageVersion,
    releaseSha: health.releaseSha,
    migrationVersion: health.migrationVersion,
    supportedMigrationVersions: health.supportedMigrationVersions,
    executionMode: health.executionMode,
  });
}
function route(path){return path.split('/').filter(Boolean);}
async function staticFile(res, path, webRoot) {
  const requested = path === '/' ? '/index.html' : path;
  const root = await realpath(webRoot);
  const requestedTarget = resolve(root, `.${requested}`);
  const contained = (target) => {
    const pathFromRoot = relative(root, target);
    return pathFromRoot !== ''
      && pathFromRoot !== '..'
      && !pathFromRoot.startsWith(`..${sep}`)
      && !isAbsolute(pathFromRoot);
  };
  if (!contained(requestedTarget)) throw new SafeError('NOT_FOUND', 'Not found.', 404);
  try {
    const target = await realpath(requestedTarget);
    if (!contained(target)) throw new SafeError('NOT_FOUND', 'Not found.', 404);
    const bytes = await readFile(target);
    security(res, false);
    res.statusCode = 200;
    res.setHeader('Content-Type', MIME[extname(target)] ?? 'application/octet-stream');
    res.setHeader('Cache-Control', 'no-store');
    res.end(bytes);
  } catch (error) {
    if (error instanceof SafeError) throw error;
    if (!requested.includes('.') && requested !== '/api') {
      const target = await realpath(join(root, 'index.html'));
      if (!contained(target)) throw new SafeError('NOT_FOUND', 'Not found.', 404);
      const bytes = await readFile(target);
      security(res, false);
      res.setHeader('Content-Type', MIME['.html']);
      res.setHeader('Cache-Control', 'no-store');
      res.end(bytes);
      return;
    }
    throw new SafeError('NOT_FOUND', 'Not found.', 404);
  }
}

export function createApp({ service, config, health = null }) {
  const releaseHealth = healthFields(health);
  return createServer(async (req, res) => {
    const requestId = randomUUID();
    try {
      if (req.method === 'POST') requireExactMutationRequest(req, config);
      const url = new URL(req.url, 'http://localhost');
      const parts = route(url.pathname);
      if (url.pathname === '/health/live') {
        sendJson(res, 200, { status:'live', ...releaseHealth }, requestId);
        return;
      }
      if (url.pathname === '/health/ready') {
        const ready = service.store.ready();
        sendJson(res, ready ? 200 : 503, {
          status:ready ? 'ready' : 'not-ready',
          setupRequired:service.setupRequired(),
          ...releaseHealth,
        }, requestId);
        return;
      }
      if (!url.pathname.startsWith('/api/v1/')) {
        await staticFile(res, url.pathname, config.webRoot);
        return;
      }

      const sub = `/${parts.slice(2).join('/')}`;

      if (req.method === 'POST' && sub === '/auth/login') {
        const networkCohort = trustedSocketNetworkCohort(req.socket);
        const data = assertExactObject(await readJson(req), ['username','password','totp'], ['username','password','totp']);
        const result = await service.login(data, networkCohort);
        res.setHeader('Set-Cookie', serializeCookie('sp_session', result.sessionToken, { secure:config.sessionCookieSecure === true }));
        sendJson(res, 200, {
          user:result.user,
          csrfToken:result.csrfToken,
          expiresAt:result.expiresAt,
          absoluteExpiresAt:result.absoluteExpiresAt,
        }, requestId);
        return;
      }

      if (req.method === 'POST' && sub === '/auth/logout') {
        service.logout(sessionTokenFrom(req), req.headers['x-csrf-token']);
        res.setHeader('Set-Cookie', clearCookie('sp_session', { secure:config.sessionCookieSecure === true }));
        sendJson(res, 200, { signedOut:true }, requestId);
        return;
      }

      let readSession = null;
      if (req.method === 'GET') {
        const resource = readResourceForRoute(sub);
        if (resource !== null) {
          const slide = sub !== '/auth/session';
          readSession = sessionFrom(req, service, { slide });
          if (slide) {
            for (const [name, value] of Object.entries(encodeSessionDeadlineHeaders(readSession))) {
              res.setHeader(name, value);
            }
          }
          service.requireRead(readSession.user, resource);
        }
      }

      if (req.method === 'GET' && sub === '/auth/session') {
        sendJson(res, 200, service.recoverSession(readSession), requestId);
        return;
      }
      if (req.method === 'GET' && sub === '/dashboard') {
        sendJson(res, 200, service.dashboard(), requestId);
        return;
      }
      if (req.method === 'GET' && sub === '/pools') {
        sendJson(res, 200, service.store.listPools(), requestId);
        return;
      }
      if (req.method === 'GET' && sub === '/members') {
        sendJson(res, 200, service.store.listMembers(), requestId);
        return;
      }
      if (req.method === 'GET' && sub === '/operations') {
        sendJson(res, 200, service.store.listOperations(), requestId);
        return;
      }
      if (req.method === 'GET' && sub === '/alerts') {
        sendJson(res, 200, service.store.listAlerts(), requestId);
        return;
      }
      if (req.method === 'GET' && sub === '/audit') {
        sendJson(res, 200, service.store.listAudit(auditLimit(url.searchParams.get('limit'))), requestId);
        return;
      }
      if (req.method === 'GET' && sub === '/audit/verify') {
        sendJson(res, 200, service.store.verifyAudit(), requestId);
        return;
      }
      if (req.method === 'GET' && sub === '/instances') {
        sendJson(res, 200, service.store.listInstances(), requestId);
        return;
      }
      if (req.method === 'GET' && sub === '/jobs') {
        sendJson(res, 200, service.store.listJobs(), requestId);
        return;
      }
      if (req.method === 'GET' && (sub === '/health' || sub === '/drift')) {
        throw new SafeError('CAPABILITY_UNAVAILABLE', `The ${sub.slice(1)} capability is not available.`, 501);
      }

      if (req.method === 'POST' && sub === '/operations') {
        const actor = mutation(req, service).user;
        const result = service.createOperation({
          user:actor,
          input:assertExactObject(await readJson(req), ['type','poolId','memberId','reason','policy'], ['type']),
          idempotencyKey:idempotency(req),
        });
        res.setHeader('ETag', etag(result.version));
        sendJson(res, 201, result, requestId);
        return;
      }

      const match = /^\/operations\/([^/]+)\/(submit|approve|reject|prepare|reauth|apply|reconcile)$/.exec(sub);
      if (req.method === 'POST' && match) {
        const [, id, action] = match;
        const active = mutation(req, service);
        const op = service.operation(id);
        const expected = version(req);
        if (action === 'submit') {
          const result = service.submit({ user:active.user, id, version:expected });
          res.setHeader('ETag', etag(result.version));
          sendJson(res, 200, result, requestId);
          return;
        }
        if (action === 'approve' || action === 'reject') {
          service.consumeTicket({ session:active, token:req.headers['x-reauth-ticket'], operation:op, action:'APPROVE' });
          const result = service.approve({ user:active.user, id, version:expected, decision:action === 'approve' ? 'APPROVED' : 'REJECTED' });
          res.setHeader('ETag', etag(result.version));
          sendJson(res, 200, result, requestId);
          return;
        }
        if (action === 'reauth') {
          const value = assertExactObject(await readJson(req), ['action','totp'], ['action','totp']);
          const result = await service.reauth({ session:active, operationId:id, action:requireString(value.action,'action',20), totp:value.totp });
          sendJson(res, 200, result, requestId);
          return;
        }
        if (action === 'prepare') {
          const plan = JSON.parse(op.plan_json);
          if (plan.credentialRequired !== true) {
            service.consumeTicket({ session:active, token:req.headers['x-reauth-ticket'], operation:op, action:'APPLY' });
          }
          const result = await service.beginApply({ user:active.user, id, version:expected });
          res.setHeader('ETag', etag(result.version));
          sendJson(res, 200, result, requestId);
          return;
        }
        if (action === 'apply') {
          const credential = await readApplyCredential(req, 8192);
          try {
            service.consumeTicket({ session:active, token:req.headers['x-reauth-ticket'], operation:op, action:'APPLY' });
            const result = await service.consumeCredential({ user:active.user, id, version:expected, credential });
            res.setHeader('ETag', etag(result.version));
            sendJson(res, 202, result, requestId);
            return;
          } finally {
            credential.fill(0);
          }
        }
        if (action === 'reconcile') {
          service.consumeTicket({ session:active, token:req.headers['x-reauth-ticket'], operation:op, action:'RECONCILE' });
          const result = service.requestReconciliation({ user:active.user, id, version:expected });
          res.setHeader('ETag', etag(result.version));
          sendJson(res, 202, result, requestId);
          return;
        }
      }

      if (req.method === 'GET' && readSession === null) sessionFrom(req, service);
      throw new SafeError('ROUTE_NOT_FOUND', 'Route not found.', 404);
    } catch (error) {
      sendProblem(res, error, requestId);
    }
  });
}
export function startServer(options){const app=createApp(options);return new Promise((resolve,reject)=>{app.once('error',reject);app.listen(options.config.port,options.config.host,()=>resolve(app));});}
