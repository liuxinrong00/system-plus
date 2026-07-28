import { hashPassword, verifyPassword } from '../security/password.mjs';
import { deriveTotpSecret, generateTotp, verifyTotp, TOTP_VERIFICATION_STATUS } from '../security/totp.mjs';
import { issueOpaqueToken, hashOpaqueToken, verifyOpaqueTokenHash, OPAQUE_TOKEN_PURPOSE } from '../security/opaque-token.mjs';
import { canReadResource } from '../security/read-policy.mjs';
import { deriveLoginLimitKeys, LOGIN_LIMIT_OUTCOME, LOGIN_LIMIT_VALIDATION, loginLimiterUnavailable, loginRateLimited } from '../security/login-limiter.mjs';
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

const INVALID_PASSWORD_RECORD = Object.freeze({
  salt: 'WlpaWlpaWlpaWlpaWlpaWg',
  hash: 'RsAOZnvfxSsgSPjmsfPds9qX3TuOFFE1qoZXrVn5xz0',
  params: Object.freeze({ N: 32768, r: 8, p: 1, keyLength: 32 }),
});

function checkedSessionDeadline(now, duration) {
  const deadline = now + duration;
  if (!Number.isSafeInteger(now) || now < 0 || !Number.isSafeInteger(deadline)) {
    throw new SafeError('SERVICE_UNAVAILABLE', 'Session timing is unavailable.', 503);
  }
  return deadline;
}

function normalizedLoginAccount(username) {
  return username.normalize('NFKC').toLowerCase();
}

function invalidCredentials() {
  return new SafeError('INVALID_CREDENTIALS', 'Invalid credentials', 401);
}

function isOperationalFenceError(error) {
  return error?.code === 'OPERATIONAL_MODE_BLOCKED' || error?.code === 'STALE_WRITER_EPOCH';
}

function withSessionDeadlines(session, deadlines) {
  return Object.freeze({
    ...session,
    expiresAt: deadlines.expiresAt,
    absoluteExpiresAt: deadlines.absoluteExpiresAt,
  });
}

export class SystemService {
  constructor({ store, authRoot, fingerprintKey, loginRateLimitKey = null, loginLimiter = null, executor = null, clock = Date, config = {} }) {
    if (!store || !store.db) throw new TypeError('store is required');
    if (!(authRoot instanceof Uint8Array) || authRoot.length < 32) throw new TypeError('authRoot is required');
    if (!(fingerprintKey instanceof Uint8Array) || fingerprintKey.length < 32) throw new TypeError('fingerprintKey is required');
    const hasLimiter = loginLimiter !== null;
    const hasLimiterKey = loginRateLimitKey !== null;
    if (hasLimiter !== hasLimiterKey) throw new TypeError('login limiter and key must be injected together');
    if (hasLimiter && (typeof loginLimiter.reserve !== 'function' || typeof loginLimiter.finish !== 'function')) throw new TypeError('login limiter is invalid');
    if (hasLimiterKey && (!(loginRateLimitKey instanceof Uint8Array) || loginRateLimitKey.length < 32)) throw new TypeError('loginRateLimitKey is invalid');
    this.store=store; this.authRoot=Buffer.from(authRoot); this.fingerprintKey=Buffer.from(fingerprintKey); this.loginRateLimitKey=hasLimiterKey?Buffer.from(loginRateLimitKey):null; this.loginLimiter=loginLimiter; this.executor=executor; this.clock=clock;
    this.config=Object.freeze({ sessionIdleMs:config.sessionIdleMs ?? 30*60_000, sessionAbsoluteMs:config.sessionAbsoluteMs ?? 8*60*60_000, reauthMs:config.reauthMs ?? 5*60_000, planMs:config.planMs ?? 60*60_000, executionMode:config.executionMode ?? 'active', writerEpoch:config.writerEpoch ?? 1 });
    this.mutationPolicy=Object.freeze({executionMode:this.config.executionMode,writerEpoch:this.config.writerEpoch});
  }

  close() {
    this.authRoot.fill(0);
    this.fingerprintKey.fill(0);
    this.loginRateLimitKey?.fill(0);
  }
  assertOperational(intentWriterEpoch=this.config.writerEpoch) { return this.store.assertMutationAllowed({executionMode:this.mutationPolicy.executionMode,writerEpoch:this.mutationPolicy.writerEpoch,intentWriterEpoch}); }
  async createUser({ username, displayName, password, roles }) {
    requireString(username,'username',64); requireString(displayName,'displayName',100);
    if (!Array.isArray(roles)||roles.length===0||roles.some((role)=>!ROLES.has(role))) throw new SafeError('VALIDATION_ERROR','Roles are invalid');
    this.assertOperational();
    const id=newId(); const passwordRecord=await hashPassword(password);
    const user=this.store.createUser({id,username,displayName,passwordRecord,roles:[...new Set(roles)].sort()},this.mutationPolicy);
    return publicUser(user);
  }
  enrollment(userId) { const secret=deriveTotpSecret(this.authRoot,userId); try { return Object.freeze({userId,secret:secret.toString('base64'),currentCode:generateTotp(secret,{nowMs:nowMs(this.clock)})}); } finally { secret.fill(0); } }
  async login({ username,password,totp }, networkCohort) {
    const lookupUsername = requireString(username, 'username', 64);
    const time = nowMs(this.clock);
    this.assertOperational();
    if (!this.loginLimiter || !this.loginRateLimitKey) throw loginLimiterUnavailable();

    let reservation;
    try {
      const keys = deriveLoginLimitKeys({
        secret:this.loginRateLimitKey,
        account:normalizedLoginAccount(lookupUsername),
        networkCohort,
      });
      reservation = await this.loginLimiter.reserve({ ...keys, now:time, mutationPolicy:this.mutationPolicy });
      const decisionKeys = reservation && typeof reservation === 'object' ? Object.keys(reservation) : [];
      if (decisionKeys.length !== 3 || !decisionKeys.includes('reservationId') || !decisionKeys.includes('allowed') || !decisionKeys.includes('retryAfterMs') || typeof reservation.allowed !== 'boolean') throw new TypeError('Limiter decision is invalid');
      if (reservation.allowed) {
        LOGIN_LIMIT_VALIDATION.reservationId(reservation.reservationId);
        if (reservation.retryAfterMs !== 0) throw new TypeError('Limiter allow decision is invalid');
      } else if (reservation.reservationId !== null || !Number.isSafeInteger(reservation.retryAfterMs) || reservation.retryAfterMs < 1) {
        throw new TypeError('Limiter deny decision is invalid');
      }
    } catch (error) {
      if (isOperationalFenceError(error)) throw error;
      throw loginLimiterUnavailable();
    }
    if (!reservation.allowed) throw loginRateLimited(reservation.retryAfterMs);

    let user = null;
    let authenticated = false;
    let authenticationError = null;
    try {
      user = this.store.userByUsername(lookupUsername);
      let passwordValid = false;
      try {
        passwordValid = await verifyPassword(password, user?.passwordRecord ?? INVALID_PASSWORD_RECORD);
      } catch {
        passwordValid = false;
      }
      if (user && user.disabledAt === null && passwordValid) {
        let code = null;
        try { code = requireString(totp, 'totp', 8); } catch {}
        if (code !== null) {
          const secret=deriveTotpSecret(this.authRoot,user.id);
          let result;
          try { result=verifyTotp({secret,code,nowMs:time,lastAcceptedCounter:user.lastTotpCounter}); }
          finally { secret.fill(0); }
          authenticated = result.status === TOTP_VERIFICATION_STATUS.ACCEPTED && this.store.advanceTotp(user.id,result.counter,this.mutationPolicy);
        }
      }
    } catch (error) {
      authenticationError = error;
    }
    if (isOperationalFenceError(authenticationError)) throw authenticationError;

    try {
      await this.loginLimiter.finish({
        reservationId:reservation.reservationId,
        outcome:authenticated ? LOGIN_LIMIT_OUTCOME.SUCCESS : LOGIN_LIMIT_OUTCOME.FAILURE,
        now:nowMs(this.clock),
        mutationPolicy:this.mutationPolicy,
      });
    } catch (error) {
      if (isOperationalFenceError(error)) throw error;
      throw loginLimiterUnavailable();
    }
    if (authenticationError) throw authenticationError;
    if (!authenticated) throw invalidCredentials();

    const absoluteExpiresAt=checkedSessionDeadline(time,this.config.sessionAbsoluteMs);
    const expiresAt=Math.min(checkedSessionDeadline(time,this.config.sessionIdleMs),absoluteExpiresAt);
    const session=issueOpaqueToken(OPAQUE_TOKEN_PURPOSE.SESSION);
    const csrf=issueOpaqueToken(OPAQUE_TOKEN_PURPOSE.CSRF);
    this.store.insertSession({tokenHash:session.tokenHash,userId:user.id,csrfHash:csrf.tokenHash,mfaAt:time,expiresAt,absoluteExpiresAt},this.mutationPolicy);
    return Object.freeze({sessionToken:session.token,csrfToken:csrf.token,user:publicUser(user),expiresAt,absoluteExpiresAt});
  }
  session(token, at=nowMs(this.clock)) {
    if (typeof token !== 'string') return null;
    try {
      const hash=hashOpaqueToken(token,OPAQUE_TOKEN_PURPOSE.SESSION);
      return this.store.session(hash,at);
    } catch {
      return null;
    }
  }
  authenticate(token, { slide = true } = {}) {
    const time=nowMs(this.clock);
    const session=this.session(token,time);
    if (!session || session.user.disabledAt!==null) throw new SafeError('AUTHENTICATION_REQUIRED','Authentication is required.',401);
    if (!slide) return session;
    let deadlines;
    try {
      deadlines=this.store.touchSession({tokenHash:session.tokenHash,previousExpiresAt:session.expiresAt,now:time,idleMs:this.config.sessionIdleMs},this.mutationPolicy);
    } catch (error) {
      if (isOperationalFenceError(error)) return session;
      throw error;
    }
    if (!deadlines) {
      const current=this.store.session(session.tokenHash,time);
      if (!current || current.user.disabledAt!==null) throw new SafeError('AUTHENTICATION_REQUIRED','Authentication is required.',401);
      throw new SafeError('SESSION_CHANGED','The session changed during authentication.',409);
    }
    return withSessionDeadlines(session,deadlines);
  }
  recoverSession(session) {
    const csrf=issueOpaqueToken(OPAQUE_TOKEN_PURPOSE.CSRF);
    const time=nowMs(this.clock);
    const deadlines=this.store.recoverSession({tokenHash:session.tokenHash,previousCsrfHash:session.csrfHash,nextCsrfHash:csrf.tokenHash,previousExpiresAt:session.expiresAt,now:time,idleMs:this.config.sessionIdleMs},this.mutationPolicy);
    if(!deadlines) throw new SafeError('SESSION_CHANGED','The session changed during recovery.',409);
    return Object.freeze({user:publicUser(session.user),csrfToken:csrf.token,expiresAt:deadlines.expiresAt,absoluteExpiresAt:deadlines.absoluteExpiresAt});
  }
  requireMutation(session, csrf) { if (!verifyOpaqueTokenHash(csrf,session.csrfHash,OPAQUE_TOKEN_PURPOSE.CSRF)) throw new SafeError('FORBIDDEN','CSRF validation failed.',403); }
  logout(token, csrf) {
    const time=nowMs(this.clock);
    const session=this.session(token,time);
    if (!session || session.user.disabledAt!==null) return Object.freeze({signedOut:true,revoked:false});
    this.requireMutation(session,csrf);
    const revoked=this.store.revokeSession({tokenHash:session.tokenHash,previousCsrfHash:session.csrfHash,previousExpiresAt:session.expiresAt,now:time},this.mutationPolicy);
    if (revoked) return Object.freeze({signedOut:true,revoked:true,revokedAt:revoked.revokedAt});
    const current=this.store.session(session.tokenHash,time);
    if (!current || current.user.disabledAt!==null) return Object.freeze({signedOut:true,revoked:false});
    throw new SafeError('FORBIDDEN','CSRF validation failed.',403);
  }
  requireRead(user, resource) { if (!canReadResource(user,resource)) throw new SafeError('AUTHORIZATION_DENIED','This resource is not available for the current role.',403); }
  async reauth({ session, operationId, action, totp }) {
    const operation=this.operation(operationId);
    const user=this.store.userById(session.userId);
    const time=nowMs(this.clock);
    const secret=deriveTotpSecret(this.authRoot,user.id);
    let result;
    try {
      result=verifyTotp({secret,code:requireString(totp,'totp',8),nowMs:time,lastAcceptedCounter:user.lastTotpCounter});
    } finally {
      secret.fill(0);
    }
    if (result.status!==TOTP_VERIFICATION_STATUS.ACCEPTED || !this.store.advanceTotp(user.id,result.counter,this.mutationPolicy)) {
      throw new SafeError('REAUTH_INVALID','Reauthentication failed.',403);
    }
    const ticket=issueOpaqueToken(OPAQUE_TOKEN_PURPOSE.REAUTH);
    const expiry=time+this.config.reauthMs;
    this.store.transaction(()=>{
      this.assertOperational();
      this.store.cleanupReauthTickets({at:time,limit:100});
      this.store.insertReauthTicket({tokenHash:ticket.tokenHash,sessionHash:session.tokenHash,operationId:operation.id,action,planHash:operation.plan_hash,version:operation.version,expiresAt:expiry});
    });
    return Object.freeze({ticket:ticket.token,expiresAt:expiry});
  }
  consumeTicket({session,token,operation,action}) {
    const time=nowMs(this.clock);
    const consumed=this.store.transaction(()=>{this.assertOperational();return this.store.consumeReauthTicket({tokenHash:hashOpaqueToken(token,OPAQUE_TOKEN_PURPOSE.REAUTH),sessionHash:session.tokenHash,operationId:operation.id,action,planHash:operation.plan_hash,version:operation.version,usedAt:time});});
    if (!consumed) throw new SafeError('REAUTH_INVALID','Fresh reauthentication is required.',403);
  }
  operation(id) { const row=this.store.db.prepare('SELECT * FROM operations WHERE id=?').get(id); if (!row) throw new SafeError('NOT_FOUND','Operation not found.',404); return row; }
  createOperation({ user,input,idempotencyKey }) {
    requireRole(user,'REQUESTER'); if (!input || typeof input!=='object'||Array.isArray(input)) throw new SafeError('VALIDATION_ERROR','Operation request is invalid');
    const type=requireString(input.type,'type',40); if(!TYPES.has(type)) throw new SafeError('VALIDATION_ERROR','Operation type is unsupported');
    const poolId=type==='PROVISION_MEMBER'?requireString(input.poolId,'poolId',64):null;
    const memberId=type==='PROVISION_MEMBER'?null:requireString(input.memberId,'memberId',64);
    const context=poolId?this.store.poolExecutionContext(poolId):this.store.memberExecutionContext(memberId);
    if(!context)throw new SafeError('NOT_FOUND','Operation target not found.',404);
    if(typeof context.target_key!=='string'||!/^[0-9a-f]{64}$/.test(context.target_key)||typeof context.capability_hash!=='string'||context.writes_locked_reason)throw new SafeError('CAPABILITY_UNAVAILABLE','The target is not write-ready.',503);
    const credentialRequired=type==='PROVISION_MEMBER'||type==='ROTATE_MEMBER';
    const desired=credentialRequired?provisionPolicy(input.policy,type):Object.freeze({provider:context.provider,weight:context.weight,allowedModels:JSON.parse(context.allowed_models_json),desiredEnabled:type==='ENABLE_MEMBER'||type==='ROLLBACK_ROTATION',stableWindowMs:0});
    const reason=input.reason===undefined?'':requireString(input.reason,'reason',240);
    const request={type,poolId,memberId,reason,desired}; const requestHash=sha256(request);
    const existing=this.store.db.prepare('SELECT * FROM operations WHERE requester_id=? AND idempotency_key=?').get(user.id,idempotencyKey);
    if(existing){if(existing.request_hash!==requestHash)throw new SafeError('IDEMPOTENCY_CONFLICT','Idempotency key conflicts with another request.',409);return serializeOperation(existing);}
    const control=this.assertOperational();
    const time=nowMs(this.clock),id=newId(),targetId=memberId??poolId,deterministicName=`sp-${id}`;
    const preconditionHash=sha256({targetId,targetKey:context.target_key,targetVersion:context.version,policyVersion:context.policy_version??null,capabilityHash:context.capability_hash,writerEpoch:control.writerEpoch});
    const plan={schema:1,type,poolId,memberId,targetId,targetKey:context.target_key,targetGroup:context.target_group,deterministicName,desired,credentialRequired,failurePolicy:'LEAVE_DISABLED',writerEpoch:control.writerEpoch,createdAt:time,expiresAt:time+this.config.planMs,preconditionHash};
    const planHash=sha256(plan);
    this.store.transaction(()=>{this.assertOperational(control.writerEpoch);this.store.db.prepare('INSERT INTO operations(id,type,member_id,pool_id,requester_id,state,stage,plan_json,plan_hash,precondition_hash,capability_hash,expires_at,idempotency_key,request_hash,writer_epoch,version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').run(id,type,memberId,poolId,user.id,'PLANNED','PLAN',canonicalJson(plan),planHash,preconditionHash,context.capability_hash,plan.expiresAt,idempotencyKey,requestHash,control.writerEpoch,1,time,time);this.store.appendAudit({actorId:user.id,action:'OPERATION_PLANNED',resourceType:'operation',resourceId:id,operationId:id,outcome:'SUCCEEDED',details:{type,planHash,targetKey:context.target_key,capabilityHash:context.capability_hash,writerEpoch:control.writerEpoch}});});
    return serializeOperation(this.operation(id));
  }
  submit({user,id,version}) {
    const operation=this.operation(id);
    requireRole(user,'REQUESTER');
    if(operation.requester_id!==user.id) throw new SafeError('FORBIDDEN','Only the requester can submit this plan.',403);
    return this.transition(operation,version,'PLANNED','AWAITING_APPROVAL','PLAN_SUBMITTED',user.id);
  }
  approve({user,id,version,decision}) {
    const operation=this.operation(id);
    requireRole(user,'APPROVER');
    if(operation.requester_id===user.id) throw new SafeError('SELF_APPROVAL_FORBIDDEN','A requester cannot approve their own plan.',403);
    if(nowMs(this.clock)>=operation.expires_at) throw new SafeError('PLAN_EXPIRED','This plan has expired.',409);
    const desired=decision==='REJECTED'?'REJECTED':'APPROVED';
    if(operation.state!=='AWAITING_APPROVAL') throw new SafeError('ILLEGAL_TRANSITION','Plan is not awaiting approval.',409);
    this.store.transaction(()=>{
      this.assertOperational(operation.writer_epoch);
      const changed=this.store.db.prepare('UPDATE operations SET state=?,stage=?,version=version+1,updated_at=? WHERE id=? AND version=? AND state=?').run(desired,desired==='APPROVED'?'APPROVAL':'REJECTED',nowMs(this.clock),id,version,'AWAITING_APPROVAL').changes;
      if(changed!==1) throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
      this.store.db.prepare('INSERT INTO approvals(id,operation_id,approver_id,plan_hash,decision,decided_at) VALUES(?,?,?,?,?,?)').run(newId(),id,user.id,operation.plan_hash,desired,nowMs(this.clock));
      this.store.appendAudit({actorId:user.id,action:`OPERATION_${desired}`,resourceType:'operation',resourceId:id,operationId:id,outcome:'SUCCEEDED',details:{planHash:operation.plan_hash}});
    });
    return serializeOperation(this.operation(id));
  }
  async beginApply({user,id,version}) {
    const op=this.operation(id);
    requireRole(user,'OPERATOR');
    if(!this.executor)throw new SafeError('CAPABILITY_UNAVAILABLE','The operation executor is not configured.',503);
    if(op.state!=='APPROVED')throw new SafeError('ILLEGAL_TRANSITION','Operation cannot be applied.',409);
    if(nowMs(this.clock)>=op.expires_at)throw new SafeError('PLAN_EXPIRED','This plan has expired.',409);
    const plan=JSON.parse(op.plan_json),next=plan.credentialRequired?'AWAITING_SECRET':'READY',time=nowMs(this.clock);
    this.store.transaction(()=>{
      this.executor.assertExecutable(id);
      const changed=this.store.db.prepare('UPDATE operations SET state=?,stage=?,version=version+1,updated_at=? WHERE id=? AND version=? AND state=\'APPROVED\'').run(next,next,time,id,version).changes;
      if(changed!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
      if(next==='READY')this.executor.enqueueReady(id);
      this.store.appendAudit({actorId:user.id,action:'APPLY_RESERVED',resourceType:'operation',resourceId:id,operationId:id,outcome:'SUCCEEDED',details:{from:'APPROVED',to:next,planHash:op.plan_hash,writerEpoch:op.writer_epoch}});
    });
    return serializeOperation(this.operation(id));
  }
  async consumeCredential({user,id,version,credential}) { requireRole(user,'OPERATOR'); if(!Buffer.isBuffer(credential)||credential.length===0||credential.length>8192)throw new SafeError('VALIDATION_ERROR','Credential is invalid'); try{if(!this.executor)throw new SafeError('CAPABILITY_UNAVAILABLE','The operation executor is not configured.',503);const op=this.operation(id);if(op.state!=='AWAITING_SECRET')throw new SafeError('ILLEGAL_TRANSITION','Operation is not awaiting a credential.',409);const fingerprint=hmacSha256(this.fingerprintKey,credential);await this.executor.executeCredential({operationId:id,version,credential,fingerprint,actorId:user.id});return serializeOperation(this.operation(id));}finally{credential.fill(0);} }
  requestReconciliation({user,id,version}) {
    requireRole(user,'OPERATOR');
    if(!this.executor)throw new SafeError('CAPABILITY_UNAVAILABLE','The operation executor is not configured.',503);
    const operation=this.operation(id);
    if(operation.version!==version)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
    if(operation.state!=='OUTCOME_UNKNOWN')throw new SafeError('ILLEGAL_TRANSITION','Operation does not require reconciliation.',409);
    this.assertOperational(operation.writer_epoch);
    const time=nowMs(this.clock);
    this.executor.recoverPendingOperations(time);
    this.store.transaction(()=>{
      this.assertOperational(operation.writer_epoch);
      const changed=this.store.db.prepare("UPDATE jobs SET state='READY',run_at=?,lease_owner=NULL,leased_until=NULL,attempts=0,last_error_class=NULL,updated_at=? WHERE operation_id=? AND kind='RECONCILIATION' AND state IN ('READY','RETRY_WAIT','DEAD','CANCELLED')").run(time,time,id).changes;
      if(changed!==1)throw new SafeError('OPERATION_CONFLICT','Reconciliation is already running or unavailable.',409);
      this.store.appendAudit({actorId:user.id,action:'OPERATION_RECONCILIATION_REQUESTED',resourceType:'operation',resourceId:id,operationId:id,outcome:'SUCCEEDED',details:{}});
    });
    return serializeOperation(this.operation(id));
  }
  transition(operation,version,from,to,action,actorId) {
    this.store.transaction(()=>{
      this.assertOperational(operation.writer_epoch);
      const changed=this.store.db.prepare('UPDATE operations SET state=?,stage=?,version=version+1,updated_at=? WHERE id=? AND version=? AND state=?').run(to,to,nowMs(this.clock),operation.id,version,from).changes;
      if(changed!==1) throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
      this.store.appendAudit({actorId,action,resourceType:'operation',resourceId:operation.id,operationId:operation.id,outcome:'SUCCEEDED',details:{from,to,planHash:operation.plan_hash}});
    });
    return serializeOperation(this.operation(operation.id));
  }
  setupRequired() { return this.store.db.prepare('SELECT COUNT(*) AS count FROM users').get().count<2; }
  dashboard() { const audit=this.store.verifyAudit(); return Object.freeze({ setupRequired:this.setupRequired(), audit, pools:this.store.listPools(),members:this.store.listMembers(),operations:this.store.listOperations(),alerts:this.store.listAlerts(),now:nowMs(this.clock) }); }
  publicOperation(id,user) { const op=serializeOperation(this.operation(id)); return Object.freeze({...op,allowedActions:this.allowedActions(op,user)}); }
  allowedActions(op,user) { const actions=[]; if(op.state==='AWAITING_APPROVAL') actions.push({kind:'approve',allowed:hasRole(user,'APPROVER')&&op.requesterId!==user.id,reason:op.requesterId===user.id?'Requester cannot approve this plan.':'',href:`/operations/${op.id}/approval`}); if(op.state==='APPROVED') actions.push({kind:'apply',allowed:hasRole(user,'OPERATOR'),reason:'',href:`/operations/${op.id}/apply`}); if(op.state==='OUTCOME_UNKNOWN') actions.push({kind:'reconcile',allowed:hasRole(user,'OPERATOR'),reason:'Retry is unavailable; reconcile observed state.',href:`/operations/${op.id}/reconciliation`}); return actions; }
}
