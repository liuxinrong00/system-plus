import { hashPassword, verifyPassword } from '../security/password.mjs';
import { deriveTotpSecret, generateTotp, verifyTotp, TOTP_VERIFICATION_STATUS } from '../security/totp.mjs';
import { issueOpaqueToken, hashOpaqueToken, verifyOpaqueTokenHash, OPAQUE_TOKEN_PURPOSE } from '../security/opaque-token.mjs';
import { canonicalJson, hmacSha256, newId, nowMs, requireBoolean, requireInteger, requireString, SafeError, sha256 } from '../shared/core.mjs';

const ROLES = new Set(['REQUESTER','APPROVER','OPERATOR','AUDITOR','ADMIN']);
const TYPES = new Set(['PROVISION_MEMBER','ROTATE_MEMBER','ENABLE_MEMBER','DISABLE_MEMBER','ROLLBACK_ROTATION','RETIRE_MAPPING']);
const MUTATING_STATES = new Set(['AWAITING_APPROVAL','APPROVED','AWAITING_SECRET','READY','DISPATCHING','VERIFYING','RECONCILING']);

function hasRole(user, role) { return user.roles.includes('ADMIN') || user.roles.includes(role); }
function requireRole(user, role) { if (!hasRole(user, role)) throw new SafeError('ROLE_REQUIRED','This action is not available for your current role.',403); }
function publicUser(user) { return Object.freeze({id:user.id,username:user.username,displayName:user.displayName,roles:[...user.roles]}); }
function serializeOperation(row) { return Object.freeze({ id:row.id,type:row.type,state:row.state,stage:row.stage,planHash:row.plan_hash,requesterId:row.requester_id,memberId:row.member_id??null,externalChannelId:row.external_channel_id??null,outcomeClass:row.outcome_class??null,expiresAt:row.expires_at,version:row.version,credentialRequired:JSON.parse(row.plan_json).credentialRequired === true, allowedActions:[] }); }

const PROVISION_POLICY_KEYS=new Set(['provider','weight','allowedModels','desiredEnabled','stableWindowMs']);
function provisionPolicy(value,type){if(!value||typeof value!=='object'||Array.isArray(value))throw new SafeError('VALIDATION_ERROR','Provisioning policy is required');for(const key of Object.keys(value))if(!PROVISION_POLICY_KEYS.has(key))throw new SafeError('VALIDATION_ERROR','Provisioning policy contains an unsupported field');const provider=requireString(value.provider,'provider',64);const weight=requireInteger(value.weight,'weight',1,1000);if(!Array.isArray(value.allowedModels)||value.allowedModels.length===0||value.allowedModels.length>100||value.allowedModels.some(model=>typeof model!=='string'||model.length===0||model.length>200))throw new SafeError('VALIDATION_ERROR','allowedModels is invalid');const desiredEnabled=requireBoolean(value.desiredEnabled,'desiredEnabled');const stableWindowMs=type==='ROTATE_MEMBER'?requireInteger(value.stableWindowMs??0,'stableWindowMs',0,30*24*60*60_000):0;return Object.freeze({provider,weight,allowedModels:[...new Set(value.allowedModels)].sort(),desiredEnabled,stableWindowMs});}

const LOGIN_FAILURE_LIMIT = 5;
const LOGIN_WINDOW_MS = 5 * 60_000;
const LOGIN_BLOCK_MS = 5 * 60_000;
const LOGIN_FAILURE_CAPACITY = 4096;
const INVALID_PASSWORD_RECORD = Object.freeze({
  salt: 'WlpaWlpaWlpaWlpaWlpaWg',
  hash: 'RsAOZnvfxSsgSPjmsfPds9qX3TuOFFE1qoZXrVn5xz0',
  params: Object.freeze({ N: 32768, r: 8, p: 1, keyLength: 32 }),
});

function assertLoginAllowed(failures, key, time) {
  const entry = failures.get(key);
  if (entry?.blockedUntil > time) {
    throw new SafeError('RATE_LIMITED', 'Too many authentication attempts. Try again later.', 429);
  }
  if (entry?.blockedUntil > 0 && entry.blockedUntil <= time) failures.delete(key);
}

function recordLoginFailure(failures, key, time) {
  const stored = failures.get(key);
  const previous = stored && time - stored.firstFailureAt < LOGIN_WINDOW_MS ? stored : null;
  const count = (previous?.count ?? 0) + 1;
  if (!previous && failures.size >= LOGIN_FAILURE_CAPACITY) {
    failures.delete(failures.keys().next().value);
  }
  failures.set(key, Object.freeze({
    count,
    firstFailureAt: previous?.firstFailureAt ?? time,
    blockedUntil: count >= LOGIN_FAILURE_LIMIT ? time + LOGIN_BLOCK_MS : 0,
  }));
}

export class SystemService {
  constructor({ store, authRoot, fingerprintKey, executor = null, clock = Date, config = {} }) {
    if (!store || !store.db) throw new TypeError('store is required');
    if (!(authRoot instanceof Uint8Array) || authRoot.length < 32) throw new TypeError('authRoot is required');
    if (!(fingerprintKey instanceof Uint8Array) || fingerprintKey.length < 32) throw new TypeError('fingerprintKey is required');
    this.store=store; this.authRoot=Buffer.from(authRoot); this.fingerprintKey=Buffer.from(fingerprintKey); this.executor=executor; this.clock=clock;
    this.loginFailures = new Map();
    this.config=Object.freeze({ sessionIdleMs:config.sessionIdleMs ?? 30*60_000, sessionAbsoluteMs:config.sessionAbsoluteMs ?? 8*60*60_000, reauthMs:config.reauthMs ?? 5*60_000, planMs:config.planMs ?? 60*60_000 });
  }

  close() {
    this.authRoot.fill(0);
    this.fingerprintKey.fill(0);
  }
  async createUser({ username, displayName, password, roles }) {
    requireString(username,'username',64); requireString(displayName,'displayName',100);
    if (!Array.isArray(roles)||roles.length===0||roles.some((role)=>!ROLES.has(role))) throw new SafeError('VALIDATION_ERROR','Roles are invalid');
    const id=newId(); const passwordRecord=await hashPassword(password);
    const user=this.store.createUser({id,username,displayName,passwordRecord,roles:[...new Set(roles)].sort()});
    return publicUser(user);
  }
  enrollment(userId) { const secret=deriveTotpSecret(this.authRoot,userId); try { return Object.freeze({userId,secret:secret.toString('base64'),currentCode:generateTotp(secret)}); } finally { secret.fill(0); } }
  async login({ username,password,totp }) {
    const normalizedUsername = requireString(username, 'username', 64);
    const time = nowMs(this.clock);
    const failureKey = sha256(`login:${normalizedUsername}`);
    assertLoginAllowed(this.loginFailures, failureKey, time);
    const user = this.store.userByUsername(normalizedUsername);
    let passwordValid = false;
    try {
      passwordValid = await verifyPassword(password, user?.passwordRecord ?? INVALID_PASSWORD_RECORD);
    } catch {
      passwordValid = false;
    }
    if (!user || user.disabledAt !== null || !passwordValid) {
      recordLoginFailure(this.loginFailures, failureKey, time);
      throw new SafeError('INVALID_CREDENTIALS','Invalid credentials',401);
    }
    let code;
    try { code = requireString(totp, 'totp', 8); }
    catch {
      recordLoginFailure(this.loginFailures, failureKey, time);
      throw new SafeError('INVALID_CREDENTIALS','Invalid credentials',401);
    }
    const secret=deriveTotpSecret(this.authRoot,user.id); let result;
    try { result=verifyTotp({secret,code,nowMs:time,lastAcceptedCounter:user.lastTotpCounter}); }
    finally { secret.fill(0); }
    if (result.status !== TOTP_VERIFICATION_STATUS.ACCEPTED || !this.store.advanceTotp(user.id,result.counter)) {
      recordLoginFailure(this.loginFailures, failureKey, time);
      throw new SafeError('INVALID_CREDENTIALS','Invalid credentials',401);
    }
    this.loginFailures.delete(failureKey);
    const session=issueOpaqueToken(OPAQUE_TOKEN_PURPOSE.SESSION); const csrf=issueOpaqueToken(OPAQUE_TOKEN_PURPOSE.CSRF);
    this.store.transaction(()=>{
      this.store.insertSession({tokenHash:session.tokenHash,userId:user.id,csrfHash:csrf.tokenHash,mfaAt:time,expiresAt:time+this.config.sessionIdleMs,absoluteExpiresAt:time+this.config.sessionAbsoluteMs});
      this.store.appendAudit({actorId:user.id,action:'LOGIN',resourceType:'session',resourceId:session.tokenHash,outcome:'SUCCEEDED',details:{}});
    });
    return Object.freeze({sessionToken:session.token,csrfToken:csrf.token,user:publicUser(user),expiresAt:time+this.config.sessionIdleMs});
  }
  session(token) {
    if (typeof token !== 'string') return null;
    try {
      const hash=hashOpaqueToken(token,OPAQUE_TOKEN_PURPOSE.SESSION);
      return this.store.session(hash,nowMs(this.clock));
    } catch {
      return null;
    }
  }
  authenticate(token) { const session=this.session(token); if (!session || session.user.disabledAt!==null) throw new SafeError('AUTHENTICATION_REQUIRED','Authentication is required.',401); return session; }
  recoverSession(session) { const csrf=issueOpaqueToken(OPAQUE_TOKEN_PURPOSE.CSRF); const time=nowMs(this.clock); if(!this.store.rotateSessionCsrf(session.tokenHash,session.csrfHash,csrf.tokenHash,time)) throw new SafeError('SESSION_CHANGED','The session changed during recovery.',409); return Object.freeze({user:publicUser(session.user),csrfToken:csrf.token,expiresAt:session.expiresAt}); }
  requireMutation(session, csrf, origin, expectedOrigin) { if (!verifyOpaqueTokenHash(csrf,session.csrfHash,OPAQUE_TOKEN_PURPOSE.CSRF)) throw new SafeError('FORBIDDEN','CSRF validation failed.',403); if (origin!==expectedOrigin) throw new SafeError('FORBIDDEN','Origin validation failed.',403); }
  async reauth({ session, operationId, action, totp }) { const operation=this.operation(operationId); const user=this.store.userById(session.userId); const secret=deriveTotpSecret(this.authRoot,user.id); let result; try { result=verifyTotp({secret,code:requireString(totp,'totp',8),nowMs:nowMs(this.clock),lastAcceptedCounter:user.lastTotpCounter}); } finally { secret.fill(0); }
    if (result.status!==TOTP_VERIFICATION_STATUS.ACCEPTED || !this.store.advanceTotp(user.id,result.counter)) throw new SafeError('REAUTH_INVALID','Reauthentication failed.',403);
    const ticket=issueOpaqueToken(OPAQUE_TOKEN_PURPOSE.REAUTH); const expiry=nowMs(this.clock)+this.config.reauthMs;
    this.store.db.prepare('CREATE TABLE IF NOT EXISTS reauth_tickets(token_hash TEXT PRIMARY KEY,session_hash TEXT NOT NULL,operation_id TEXT NOT NULL,action TEXT NOT NULL,plan_hash TEXT NOT NULL,version INTEGER NOT NULL,expires_at INTEGER NOT NULL,used_at INTEGER)').run();
    this.store.db.prepare('INSERT INTO reauth_tickets VALUES(?,?,?,?,?,?,?,NULL)').run(ticket.tokenHash,session.tokenHash,operation.id,action,operation.plan_hash,operation.version,expiry);
    return Object.freeze({ticket:ticket.token,expiresAt:expiry});
  }
  consumeTicket({session,token,operation,action}) { const hash=hashOpaqueToken(token,OPAQUE_TOKEN_PURPOSE.REAUTH); const time=nowMs(this.clock); const changed=this.store.db.prepare('UPDATE reauth_tickets SET used_at=? WHERE token_hash=? AND session_hash=? AND operation_id=? AND action=? AND plan_hash=? AND version=? AND expires_at>? AND used_at IS NULL').run(time,hash,session.tokenHash,operation.id,action,operation.plan_hash,operation.version,time).changes; if (changed!==1) throw new SafeError('REAUTH_INVALID','Fresh reauthentication is required.',403); }
  operation(id) { const row=this.store.db.prepare('SELECT * FROM operations WHERE id=?').get(id); if (!row) throw new SafeError('NOT_FOUND','Operation not found.',404); return row; }
  createOperation({ user,input,idempotencyKey }) {
    requireRole(user,'REQUESTER'); if (!input || typeof input!=='object'||Array.isArray(input)) throw new SafeError('VALIDATION_ERROR','Operation request is invalid');
    const type=requireString(input.type,'type',40); if(!TYPES.has(type)) throw new SafeError('VALIDATION_ERROR','Operation type is unsupported');
    const poolId=type==='PROVISION_MEMBER'?requireString(input.poolId,'poolId',64):null;
    const memberId=type==='PROVISION_MEMBER'?null:requireString(input.memberId,'memberId',64);
    const context=poolId?this.store.poolExecutionContext(poolId):this.store.memberExecutionContext(memberId);
    if(!context)throw new SafeError('NOT_FOUND','Operation target not found.',404);
    if(typeof context.capability_hash!=='string'||context.writes_locked_reason)throw new SafeError('CAPABILITY_UNAVAILABLE','The target is not write-ready.',503);
    const credentialRequired=type==='PROVISION_MEMBER'||type==='ROTATE_MEMBER';
    const desired=credentialRequired?provisionPolicy(input.policy,type):Object.freeze({provider:context.provider,weight:context.weight,allowedModels:JSON.parse(context.allowed_models_json),desiredEnabled:type==='ENABLE_MEMBER'||type==='ROLLBACK_ROTATION',stableWindowMs:0});
    const reason=input.reason===undefined?'':requireString(input.reason,'reason',240);
    const request={type,poolId,memberId,reason,desired}; const requestHash=sha256(request);
    const existing=this.store.db.prepare('SELECT * FROM operations WHERE requester_id=? AND idempotency_key=?').get(user.id,idempotencyKey);
    if(existing){if(existing.request_hash!==requestHash)throw new SafeError('IDEMPOTENCY_CONFLICT','Idempotency key conflicts with another request.',409);return serializeOperation(existing);}
    const time=nowMs(this.clock),id=newId(),targetId=memberId??poolId,deterministicName=`sp-${id}`;
    const preconditionHash=sha256({targetId,targetVersion:context.version,policyVersion:context.policy_version??null,capabilityHash:context.capability_hash});
    const plan={schema:1,type,poolId,memberId,targetId,targetGroup:context.target_group,deterministicName,desired,credentialRequired,failurePolicy:'LEAVE_DISABLED',createdAt:time,expiresAt:time+this.config.planMs,preconditionHash};
    const planHash=sha256(plan);
    this.store.transaction(()=>{this.store.db.prepare('INSERT INTO operations(id,type,member_id,pool_id,requester_id,state,stage,plan_json,plan_hash,precondition_hash,capability_hash,expires_at,idempotency_key,request_hash,version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').run(id,type,memberId,poolId,user.id,'PLANNED','PLAN',canonicalJson(plan),planHash,preconditionHash,context.capability_hash,plan.expiresAt,idempotencyKey,requestHash,1,time,time);this.store.appendAudit({actorId:user.id,action:'OPERATION_PLANNED',resourceType:'operation',resourceId:id,operationId:id,outcome:'SUCCEEDED',details:{type,planHash,capabilityHash:context.capability_hash}});});
    return serializeOperation(this.operation(id));
  }
  submit({user,id,version}) { const operation=this.operation(id); requireRole(user,'REQUESTER'); if(operation.requester_id!==user.id) throw new SafeError('FORBIDDEN','Only the requester can submit this plan.',403); return this.transition(operation,version,'PLANNED','AWAITING_APPROVAL','PLAN_SUBMITTED',user.id); }
  approve({user,id,version,decision}) { const operation=this.operation(id); requireRole(user,'APPROVER'); if(operation.requester_id===user.id) throw new SafeError('SELF_APPROVAL_FORBIDDEN','A requester cannot approve their own plan.',403); if(nowMs(this.clock)>=operation.expires_at) throw new SafeError('PLAN_EXPIRED','This plan has expired.',409); const desired=decision==='REJECTED'?'REJECTED':'APPROVED'; if(operation.state!=='AWAITING_APPROVAL') throw new SafeError('ILLEGAL_TRANSITION','Plan is not awaiting approval.',409); this.store.transaction(()=>{ const changed=this.store.db.prepare('UPDATE operations SET state=?,stage=?,version=version+1,updated_at=? WHERE id=? AND version=? AND state=?').run(desired,desired==='APPROVED'?'APPROVAL':'REJECTED',nowMs(this.clock),id,version,'AWAITING_APPROVAL').changes; if(changed!==1) throw new SafeError('VERSION_CONFLICT','Operation changed.',409); this.store.db.prepare('INSERT INTO approvals(id,operation_id,approver_id,plan_hash,decision,decided_at) VALUES(?,?,?,?,?,?)').run(newId(),id,user.id,operation.plan_hash,desired,nowMs(this.clock)); this.store.appendAudit({actorId:user.id,action:`OPERATION_${desired}`,resourceType:'operation',resourceId:id,operationId:id,outcome:'SUCCEEDED',details:{planHash:operation.plan_hash}}); }); return serializeOperation(this.operation(id)); }
  async beginApply({user,id,version}) { const op=this.operation(id); requireRole(user,'OPERATOR'); if(!this.executor)throw new SafeError('CAPABILITY_UNAVAILABLE','The operation executor is not configured.',503); if(op.state!=='APPROVED') throw new SafeError('ILLEGAL_TRANSITION','Operation cannot be applied.',409); if(nowMs(this.clock)>=op.expires_at) throw new SafeError('PLAN_EXPIRED','This plan has expired.',409); this.executor.assertExecutable(id); const plan=JSON.parse(op.plan_json); const next=plan.credentialRequired?'AWAITING_SECRET':'READY'; const result=this.transition(op,version,'APPROVED',next,'APPLY_RESERVED',user.id); if(next==='READY')this.executor.enqueueReady(id); return result; }
  async consumeCredential({user,id,version,credential}) { requireRole(user,'OPERATOR'); if(!Buffer.isBuffer(credential)||credential.length===0||credential.length>8192)throw new SafeError('VALIDATION_ERROR','Credential is invalid'); try{if(!this.executor)throw new SafeError('CAPABILITY_UNAVAILABLE','The operation executor is not configured.',503);const op=this.operation(id);if(op.state!=='AWAITING_SECRET')throw new SafeError('ILLEGAL_TRANSITION','Operation is not awaiting a credential.',409);const fingerprint=hmacSha256(this.fingerprintKey,credential);await this.executor.executeCredential({operationId:id,version,credential,fingerprint,actorId:user.id});return serializeOperation(this.operation(id));}finally{credential.fill(0);} }
  requestReconciliation({user,id,version}) {
    requireRole(user,'OPERATOR');
    if(!this.executor)throw new SafeError('CAPABILITY_UNAVAILABLE','The operation executor is not configured.',503);
    const operation=this.operation(id);
    if(operation.version!==version)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
    if(operation.state!=='OUTCOME_UNKNOWN')throw new SafeError('ILLEGAL_TRANSITION','Operation does not require reconciliation.',409);
    const time=nowMs(this.clock);
    this.executor.recoverPendingOperations(time);
    this.store.transaction(()=>{
      const changed=this.store.db.prepare("UPDATE jobs SET state='READY',run_at=?,lease_owner=NULL,leased_until=NULL,attempts=0,last_error_class=NULL,updated_at=? WHERE operation_id=? AND kind='RECONCILIATION' AND state IN ('READY','RETRY_WAIT','DEAD','CANCELLED')").run(time,time,id).changes;
      if(changed!==1)throw new SafeError('OPERATION_CONFLICT','Reconciliation is already running or unavailable.',409);
      this.store.appendAudit({actorId:user.id,action:'OPERATION_RECONCILIATION_REQUESTED',resourceType:'operation',resourceId:id,operationId:id,outcome:'SUCCEEDED',details:{}});
    });
    return serializeOperation(this.operation(id));
  }
  transition(operation,version,from,to,action,actorId) { this.store.transaction(()=>{ const changed=this.store.db.prepare('UPDATE operations SET state=?,stage=?,version=version+1,updated_at=? WHERE id=? AND version=? AND state=?').run(to,to,nowMs(this.clock),operation.id,version,from).changes; if(changed!==1) throw new SafeError('VERSION_CONFLICT','Operation changed.',409); this.store.appendAudit({actorId,action,resourceType:'operation',resourceId:operation.id,operationId:operation.id,outcome:'SUCCEEDED',details:{from,to,planHash:operation.plan_hash}}); }); return serializeOperation(this.operation(operation.id)); }
  dashboard() { const audit=this.store.verifyAudit(); return Object.freeze({ setupRequired:this.store.db.prepare('SELECT COUNT(*) AS count FROM users').get().count<2, audit, pools:this.store.listPools(),members:this.store.listMembers(),operations:this.store.listOperations(),alerts:this.store.listAlerts(),now:nowMs(this.clock) }); }
  publicOperation(id,user) { const op=serializeOperation(this.operation(id)); return Object.freeze({...op,allowedActions:this.allowedActions(op,user)}); }
  allowedActions(op,user) { const actions=[]; if(op.state==='AWAITING_APPROVAL') actions.push({kind:'approve',allowed:hasRole(user,'APPROVER')&&op.requesterId!==user.id,reason:op.requesterId===user.id?'Requester cannot approve this plan.':'',href:`/operations/${op.id}/approval`}); if(op.state==='APPROVED') actions.push({kind:'apply',allowed:hasRole(user,'OPERATOR'),reason:'',href:`/operations/${op.id}/apply`}); if(op.state==='OUTCOME_UNKNOWN') actions.push({kind:'reconcile',allowed:hasRole(user,'OPERATOR'),reason:'Retry is unavailable; reconcile observed state.',href:`/operations/${op.id}/reconciliation`}); return actions; }
}
