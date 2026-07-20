import { canonicalJson, newId, nowMs, SafeError, sha256 } from '../shared/core.mjs';
import { classifyFailure } from './failures.mjs';
import { createJobIntent, FAILURE_CLASSES, JOB_KINDS } from './contracts.mjs';

const CREDENTIAL_TYPES=new Set(['PROVISION_MEMBER','ROTATE_MEMBER']);
const READY_TYPES=new Set(['ENABLE_MEMBER','DISABLE_MEMBER','ROLLBACK_ROTATION','RETIRE_MAPPING']);

function planOf(operation) {
  try { return JSON.parse(operation.plan_json); }
  catch { throw new SafeError('OPERATION_INVALID','The operation plan is invalid.',409); }
}

function oneObserved(data) {
  if (Array.isArray(data)) return data.length===1&&data[0]&&typeof data[0]==='object'?data[0]:null;
  return data&&typeof data==='object'?data:null;
}

function projection(plan) {
  return Object.freeze({name:plan.deterministicName,provider:plan.desired.provider,weight:plan.desired.weight,models:plan.desired.allowedModels,group:plan.targetGroup});
}
function projectionMatches(observed,expected) { return canonicalJson({name:observed.name,provider:observed.provider,weight:observed.weight,models:observed.models,group:observed.group})===canonicalJson(expected); }

function adapterValues(plan, credential) {
  return Object.freeze({...projection(plan),key:credential});
}

function outcomeUnknown(error) {
  return error?.outcome==='OUTCOME_UNKNOWN'||(error?.outcome===undefined&&error?.requestBytesSent===true);
}

export class OperationExecutor {
  constructor({store,targets,clock=Date,workerId=`worker:${newId()}`,leaseMs=30_000,reconciliationDelayMs=1_000}) {
    if(!store?.db||typeof targets?.get!=='function')throw new TypeError('Operation executor dependencies are required');
    this.store=store;this.targets=targets;this.clock=clock;this.workerId=workerId;this.leaseMs=leaseMs;this.reconciliationDelayMs=reconciliationDelayMs;
  }

  target(context) {
    const target=this.targets.get(context.instance_id);
    if(!target)throw new SafeError('CAPABILITY_UNAVAILABLE','The operation target is not configured.',503);
    if(context.capability_hash&&context.capability_hash!==target.capabilityHash)throw new SafeError('CAPABILITY_CHANGED','The target capability changed after approval.',409);
    if(context.writes_locked_reason||target.writesLockedReason)throw new SafeError('CAPABILITY_UNAVAILABLE','The target capability profile is write-locked.',503);
    return target;
  }
  assertContext(context) { const target=this.target(context); const plan=planOf(context); const targetVersion=context.type==='PROVISION_MEMBER'?context.pool_version:context.member_version; const current=sha256({targetId:plan.targetId,targetVersion,policyVersion:context.policy_version??null,capabilityHash:target.capabilityHash}); if(current!==context.precondition_hash)throw new SafeError('PRECONDITION_CHANGED','The operation target changed after approval.',409); return target; }
  assertExecutable(operationId) { const context=this.store.operationExecutionContext(operationId); if(!context)throw new SafeError('NOT_FOUND','Operation not found.',404); this.assertContext(context); return context; }

  createExecutionMember(operation,context,plan,fingerprint) {
    const memberId=newId(),jobId=newId(),time=nowMs(this.clock),generation=1;
    const predecessor=operation.type==='ROTATE_MEMBER'?operation.member_id:null;
    const leaseOwner=`apply:${operation.id}`;
    this.store.transaction(()=>{
      this.store.db.prepare('INSERT INTO members(id,pool_id,predecessor_id,deterministic_name,provider,fingerprint,weight,allowed_models_json,lifecycle,desired_enabled,version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)').run(memberId,context.target_pool_id,predecessor,plan.deterministicName,plan.desired.provider,fingerprint,plan.desired.weight,canonicalJson(plan.desired.allowedModels),'PROVISIONING',plan.desired.desiredEnabled?1:0,1,time,time);
      const changed=this.store.db.prepare("UPDATE operations SET member_id=?,state='DISPATCHING',stage='EXTERNAL_DISPATCH',attempt=attempt+1,version=version+1,updated_at=? WHERE id=? AND version=? AND state='AWAITING_SECRET'").run(memberId,time,operation.id,operation.version).changes;
      if(changed!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
      this.store.db.prepare("INSERT INTO jobs(id,kind,operation_id,member_id,instance_id,dedupe_key,state,run_at,lease_owner,lease_generation,leased_until,attempts,max_attempts,created_at,updated_at) VALUES(?,?,?,?,?,?,'LEASED',?,?,?,?,1,1,?,?)").run(jobId,JOB_KINDS.OPERATION_EXECUTION,operation.id,memberId,context.instance_id,`operation:${operation.id}:attempt:${operation.attempt+1}`,time,leaseOwner,generation,time+this.leaseMs,time,time);
      this.store.appendAudit({actorId:operation.requester_id,action:'OPERATION_DISPATCH_INTENT',resourceType:'operation',resourceId:operation.id,operationId:operation.id,outcome:'SUCCEEDED',details:{type:operation.type,memberId,attempt:operation.attempt+1,capabilityHash:context.capability_hash}});
    });
    return Object.freeze({memberId,job:Object.freeze({id:jobId,lease_owner:leaseOwner,lease_generation:generation}),context:this.store.operationExecutionContext(operation.id)});
  }

  async executeCredential({operationId,version,credential,fingerprint,actorId}) {
    const operation=this.store.operationExecutionContext(operationId);
    if(!operation||operation.version!==version||operation.state!=='AWAITING_SECRET')throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
    if(!CREDENTIAL_TYPES.has(operation.type))throw new SafeError('ILLEGAL_TRANSITION','This operation does not accept a credential.',409);
    const plan=planOf(operation),target=this.assertContext(operation);
    const execution=this.createExecutionMember(operation,operation,plan,fingerprint);
    let created,observed;
    try {
      created=await target.adapter.createDisabledChannel({values:adapterValues(plan,credential),expectedProjection:projection(plan)});
      observed=created.observed;
      if(plan.desired.desiredEnabled){
        const enabled=await target.adapter.setChannelEnabled({channelId:created.channelId,enabled:true,values:{},expectedProjection:projection(plan)});
        observed=enabled.observed;
      }
    } catch(error) {
      this.finishFailure({operationId,memberId:execution.memberId,job:execution.job,error,actorId});
      return;
    }
    this.finishSuccess({operationId,memberId:execution.memberId,job:execution.job,channelId:created.channelId,observed,capabilityHash:created.capabilityHash,actorId,source:'newapi-write-verified'});
  }

  finishSuccess({operationId,memberId,job,channelId,observed,capabilityHash,actorId,source}) {
    const time=nowMs(this.clock),digest=sha256(observed);
    this.store.transaction(()=>{
      const operation=this.store.operationExecutionContext(operationId);
      const plan=planOf(operation);
      this.store.db.prepare('UPDATE members SET external_channel_id=?,lifecycle=?,observed_enabled=?,config_digest=?,version=version+1,updated_at=? WHERE id=?').run(channelId,plan.desired.desiredEnabled?'ACTIVE':'DISABLED',plan.desired.desiredEnabled?1:0,digest,time,memberId);
      if(operation.type==='ROTATE_MEMBER'&&operation.predecessor_id){
        this.store.db.prepare("UPDATE members SET lifecycle='DRAINING',drain_until=?,version=version+1,updated_at=? WHERE id=?").run(time+(plan.desired.stableWindowMs??0),time,operation.predecessor_id);
        this.store.enqueue(createJobIntent({kind:JOB_KINDS.ROTATION_OLD_DISABLE,instanceId:operation.instance_id,memberId:operation.predecessor_id,operationId,runAt:time+(plan.desired.stableWindowMs??0),dedupeKey:`rotation-disable:${operationId}`,maxAttempts:1}));
      }
      const changed=this.store.db.prepare("UPDATE operations SET state='SUCCEEDED',stage='VERIFIED',external_channel_id=?,outcome_class='SUCCEEDED',version=version+1,updated_at=? WHERE id=? AND member_id=? AND state IN ('DISPATCHING','VERIFYING','RECONCILING','OUTCOME_UNKNOWN')").run(channelId,time,operationId,memberId).changes;
      if(changed!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
      this.store.recordObservation({operationId,memberId,instanceId:operation.instance_id,channelId,source,safeProjection:observed,capabilityHash,observedAt:time});
      if(job&&!this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'SUCCEEDED',now:time}))throw new SafeError('JOB_LEASE_LOST','The execution lease was lost.',409);
      this.store.db.prepare("UPDATE alerts SET status='RESOLVED',recovered_at=?,last_seen_at=? WHERE rule_key=? AND status='OPEN'").run(time,time,`OPERATION_OUTCOME_UNKNOWN:${operationId}`);
      this.store.appendAudit({actorId,action:'OPERATION_EXTERNAL_VERIFIED',resourceType:'operation',resourceId:operationId,operationId,outcome:'SUCCEEDED',details:{memberId,channelId,capabilityHash,source}});
    });
  }

  finishFailure({operationId,memberId,job,error,actorId}) {
    const unknown=outcomeUnknown(error),time=nowMs(this.clock),failureClass=classifyFailure(error),outcomeClass=unknown?FAILURE_CLASSES.OUTCOME_UNKNOWN:failureClass;
    this.store.transaction(()=>{
      const operation=this.store.operationExecutionContext(operationId);
      const state=unknown?'OUTCOME_UNKNOWN':'FAILED_SAFE';
      const changed=this.store.db.prepare("UPDATE operations SET state=?,stage=?,outcome_class=?,version=version+1,updated_at=? WHERE id=? AND member_id=? AND state IN ('DISPATCHING','VERIFYING')").run(state,unknown?'RECONCILIATION_REQUIRED':'FAILED_SAFE',outcomeClass,time,operationId,memberId).changes;
      if(changed!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
      this.store.db.prepare("UPDATE members SET lifecycle='QUARANTINED',version=version+1,updated_at=? WHERE id=?").run(time,memberId);
      if(job&&!this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'DEAD',errorClass:failureClass,now:time}))throw new SafeError('JOB_LEASE_LOST','The execution lease was lost.',409);
      if(unknown){
        this.store.enqueue(createJobIntent({kind:JOB_KINDS.RECONCILIATION,instanceId:operation.instance_id,memberId,operationId,runAt:time+this.reconciliationDelayMs,dedupeKey:`reconcile:${operationId}`,maxAttempts:1}));
        this.store.db.prepare('INSERT OR IGNORE INTO alerts(id,member_id,instance_id,rule_key,severity,status,summary_code,safe_context_json,first_seen_at,last_seen_at) VALUES(?,?,?,?,\'CRITICAL\',\'OPEN\',?,?,?,?)').run(newId(),memberId,operation.instance_id,`OPERATION_OUTCOME_UNKNOWN:${operationId}`,'RECONCILIATION_REQUIRED',canonicalJson({operationId,failureClass}),time,time);
      }
      this.store.appendAudit({actorId,action:unknown?'OPERATION_OUTCOME_UNKNOWN':'OPERATION_FAILED_SAFE',resourceType:'operation',resourceId:operationId,operationId,outcome:state,details:{memberId,failureClass,requestBytesSent:error?.requestBytesSent===true}});
    });
  }

  enqueueReady(operationId) {
    const operation=this.store.operationExecutionContext(operationId);
    if(!operation||operation.state!=='READY'||!READY_TYPES.has(operation.type))throw new SafeError('ILLEGAL_TRANSITION','Operation is not ready for execution.',409);
    this.assertContext(operation);
    return this.store.enqueue(createJobIntent({kind:JOB_KINDS.OPERATION_EXECUTION,instanceId:operation.instance_id,memberId:operation.member_id,operationId,runAt:nowMs(this.clock),dedupeKey:`operation:${operation.id}:ready`,maxAttempts:2}));
  }

  async executeReadyJob(job) {
    const operation=this.store.operationExecutionContext(job.operation_id);
    if(!operation||operation.state!=='READY')return this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'CANCELLED'});
    const time=nowMs(this.clock),enabled=operation.type!=='DISABLE_MEMBER';
    if(operation.type==='RETIRE_MAPPING'){
      this.store.transaction(()=>{
        const memberChanged=this.store.db.prepare("UPDATE members SET lifecycle='RETIRED',version=version+1,updated_at=? WHERE id=? AND lifecycle='DISABLED'").run(time,operation.member_id).changes;
        const succeeded=memberChanged===1;
        const operationChanged=this.store.db.prepare("UPDATE operations SET state=?,stage=?,outcome_class=?,version=version+1,updated_at=? WHERE id=? AND state='READY'").run(succeeded?'SUCCEEDED':'FAILED_SAFE',succeeded?'LOCAL_MAPPING_RETIRED':'LOCAL_PRECONDITION_CHANGED',succeeded?'SUCCEEDED':FAILURE_CLASSES.DRIFT,time,operation.id).changes;
        if(operationChanged!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
        if(!this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:succeeded?'SUCCEEDED':'DEAD',errorClass:succeeded?null:FAILURE_CLASSES.DRIFT,now:time}))throw new SafeError('JOB_LEASE_LOST','The retirement lease was lost.',409);
        this.store.appendAudit({actorId:operation.requester_id,action:succeeded?'MAPPING_RETIRED':'MAPPING_RETIREMENT_REJECTED',resourceType:'operation',resourceId:operation.id,operationId:operation.id,outcome:succeeded?'SUCCEEDED':'FAILED_SAFE',details:{memberId:operation.member_id}});
      });
      return;
    }
    let target;
    try{target=this.assertContext(operation);}
    catch(error){
      const failureClass=classifyFailure(error);
      this.store.transaction(()=>{
        const operationChanged=this.store.db.prepare("UPDATE operations SET state='FAILED_SAFE',stage='PRECONDITION_REJECTED',outcome_class=?,version=version+1,updated_at=? WHERE id=? AND state='READY'").run(failureClass,time,operation.id).changes;
        if(operationChanged!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
        if(!this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'DEAD',errorClass:failureClass,now:time}))throw new SafeError('JOB_LEASE_LOST','The execution lease was lost.',409);
        this.store.appendAudit({actorId:operation.requester_id,action:'OPERATION_PRECONDITION_REJECTED',resourceType:'operation',resourceId:operation.id,operationId:operation.id,outcome:'FAILED_SAFE',details:{failureClass}});
      });
      return;
    }
    const changed=this.store.db.prepare("UPDATE operations SET state='DISPATCHING',stage='EXTERNAL_DISPATCH',version=version+1,updated_at=? WHERE id=? AND state='READY'").run(time,operation.id).changes;
    if(changed!==1){this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'CANCELLED'});return;}
    const expected={name:operation.member_name,provider:operation.provider,weight:operation.weight,models:JSON.parse(operation.allowed_models_json??'[]'),group:operation.target_group};
    let result;
    try{result=await target.adapter.setChannelEnabled({channelId:operation.member_channel_id,enabled,values:{},expectedProjection:expected});}
    catch(error){this.finishFailure({operationId:operation.id,memberId:operation.member_id,job,error,actorId:operation.requester_id});return;}
    this.finishSuccess({operationId:operation.id,memberId:operation.member_id,job,channelId:operation.member_channel_id,observed:result.observed,capabilityHash:result.capabilityHash,actorId:operation.requester_id,source:'newapi-state-verified'});
  }

  async reconcileJob(job) {
    const snapshot=this.store.operationExecutionContext(job.operation_id);
    if(!snapshot||!['OUTCOME_UNKNOWN','RECONCILING'].includes(snapshot.state)){
      this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'CANCELLED'});
      return;
    }
    const time=nowMs(this.clock);
    const changed=this.store.db.prepare("UPDATE operations SET state='RECONCILING',stage='OBSERVING_EXTERNAL_STATE',version=version+1,updated_at=? WHERE id=? AND state='OUTCOME_UNKNOWN'").run(time,snapshot.id).changes;
    if(snapshot.state==='OUTCOME_UNKNOWN'&&changed!==1){
      this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'CANCELLED'});
      return;
    }
    const operation=this.store.operationExecutionContext(snapshot.id);
    let target,plan;
    try { target=this.target(operation); plan=planOf(operation); }
    catch(error){
      if(error?.code==='OPERATION_INVALID')this.finishManualIntervention(operation,job,'OPERATION_INVALID',null);
      else this.deferReconciliation(operation,job,classifyFailure(error));
      return;
    }
    let channelId=operation.external_channel_id??operation.member_channel_id,observed=null;
    try{
      if(channelId){observed=oneObserved((await target.adapter.queryChannel({channelId})).data);}
      else{
        const listed=await target.adapter.listChannels();
        const rows=Array.isArray(listed.data)?listed.data:[];
        observed=rows.find((row)=>row&&row.name===plan.deterministicName)??null;
        if(observed)channelId=observed.id;
      }
      if(!observed){this.finishReconciledFailure(operation,job,'NO_EXTERNAL_EFFECT');return;}
      if(channelId===null||channelId===undefined){this.finishManualIntervention(operation,job,'OBSERVED_CHANNEL_ID_MISSING',observed);return;}
      if(!projectionMatches(observed,projection(plan))){this.finishManualIntervention(operation,job,'OBSERVED_PROJECTION_CONFLICT',observed);return;}
      if(plan.desired.desiredEnabled){
        const enabled=await target.adapter.setChannelEnabled({channelId,enabled:true,values:{},expectedProjection:projection(plan)});
        observed=enabled.observed;
      }
    }catch(error){
      const failureClass=classifyFailure(error);
      if(error?.code==='NEWAPI_INVALID_RESPONSE'||failureClass===FAILURE_CLASSES.DRIFT)this.finishManualIntervention(operation,job,failureClass,null);
      else this.deferReconciliation(operation,job,failureClass);
      return;
    }
    this.finishSuccess({operationId:operation.id,memberId:operation.member_id,job,channelId,observed,capabilityHash:target.capabilityHash,actorId:null,source:'newapi-reconciliation'});
  }

  finishReconciledFailure(operation,job,failureClass) {
    const time=nowMs(this.clock);
    this.store.transaction(()=>{
      const changed=this.store.db.prepare("UPDATE operations SET state='FAILED_SAFE',stage='RECONCILED_NO_SUCCESS',outcome_class=?,version=version+1,updated_at=? WHERE id=? AND state='RECONCILING'").run(failureClass,time,operation.id).changes;
      if(changed!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
      this.store.db.prepare("UPDATE members SET lifecycle='QUARANTINED',version=version+1,updated_at=? WHERE id=?").run(time,operation.member_id);
      if(!this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'SUCCEEDED',errorClass:failureClass,now:time}))throw new SafeError('JOB_LEASE_LOST','The reconciliation lease was lost.',409);
      this.store.appendAudit({action:'OPERATION_RECONCILED_FAILED_SAFE',resourceType:'operation',resourceId:operation.id,operationId:operation.id,outcome:'FAILED_SAFE',details:{failureClass}});
    });
  }

  deferReconciliation(operation,job,failureClass) {
    const time=nowMs(this.clock);
    this.store.transaction(()=>{
      const changed=this.store.db.prepare("UPDATE operations SET state='OUTCOME_UNKNOWN',stage='RECONCILIATION_REQUIRED',outcome_class=?,version=version+1,updated_at=? WHERE id=? AND state='RECONCILING'").run(FAILURE_CLASSES.OUTCOME_UNKNOWN,time,operation.id).changes;
      if(changed!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
      if(!this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'DEAD',errorClass:failureClass,now:time}))throw new SafeError('JOB_LEASE_LOST','The reconciliation lease was lost.',409);
      this.store.db.prepare("UPDATE alerts SET last_seen_at=?,safe_context_json=? WHERE rule_key=? AND status='OPEN'").run(time,canonicalJson({operationId:operation.id,failureClass}),`OPERATION_OUTCOME_UNKNOWN:${operation.id}`);
      this.store.appendAudit({action:'OPERATION_RECONCILIATION_DEFERRED',resourceType:'operation',resourceId:operation.id,operationId:operation.id,outcome:'OUTCOME_UNKNOWN',details:{failureClass}});
    });
  }
  finishManualIntervention(operation,job,reason,safeProjection) {
    const time=nowMs(this.clock),lockReason='OPERATION_RECONCILIATION_CONFLICT';
    this.store.transaction(()=>{
      const changed=this.store.db.prepare("UPDATE operations SET state='MANUAL_INTERVENTION',stage='RECONCILIATION_CONFLICT',outcome_class=?,version=version+1,updated_at=? WHERE id=? AND state='RECONCILING'").run(FAILURE_CLASSES.DRIFT,time,operation.id).changes;
      if(changed!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
      this.store.db.prepare("UPDATE members SET lifecycle='QUARANTINED',version=version+1,updated_at=? WHERE id=?").run(time,operation.member_id);
      this.store.db.prepare('UPDATE instances SET writes_locked_reason=?,updated_at=? WHERE id=?').run(lockReason,time,operation.instance_id);
      if(!this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'SUCCEEDED',errorClass:FAILURE_CLASSES.DRIFT,now:time}))throw new SafeError('JOB_LEASE_LOST','The reconciliation lease was lost.',409);
      this.store.db.prepare('INSERT OR IGNORE INTO alerts(id,member_id,instance_id,rule_key,severity,status,summary_code,safe_context_json,first_seen_at,last_seen_at) VALUES(?,?,?,?,\'CRITICAL\',\'OPEN\',?,?,?,?)').run(newId(),operation.member_id,operation.instance_id,`OPERATION_MANUAL_INTERVENTION:${operation.id}`,'RECONCILIATION_CONFLICT',canonicalJson({operationId:operation.id,reason,safeProjection}),time,time);
      this.store.appendAudit({action:'OPERATION_MANUAL_INTERVENTION',resourceType:'operation',resourceId:operation.id,operationId:operation.id,outcome:'MANUAL_INTERVENTION',details:{reason,lockReason}});
    });
  }


  async disableRotationPredecessor(job) {
    const context=this.store.memberExecutionContext(job.member_id),target=this.target({...context,capability_hash:context.capability_hash});
    const expected={name:context.deterministic_name,provider:context.provider,weight:context.weight,models:JSON.parse(context.allowed_models_json),group:context.target_group};
    try{await target.adapter.setChannelEnabled({channelId:context.external_channel_id,enabled:false,values:{},expectedProjection:expected});}
    catch(error){this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'DEAD',errorClass:classifyFailure(error)});return;}
    const time=nowMs(this.clock);
    this.store.transaction(()=>{this.store.db.prepare("UPDATE members SET lifecycle='DISABLED',observed_enabled=0,version=version+1,updated_at=? WHERE id=?").run(time,context.id);if(!this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'SUCCEEDED',now:time}))throw new SafeError('JOB_LEASE_LOST','The rotation lease was lost.',409);this.store.appendAudit({action:'ROTATION_PREDECESSOR_DISABLED',resourceType:'member',resourceId:context.id,operationId:job.operation_id,outcome:'SUCCEEDED',details:{channelId:context.external_channel_id}});});
  }

  recoverPendingOperations(now=nowMs(this.clock)) {
    for(const row of this.store.db.prepare("SELECT id,state FROM operations WHERE state IN ('READY','OUTCOME_UNKNOWN') ORDER BY created_at").all()){
      const operation=this.store.operationExecutionContext(row.id);
      if(!operation||!this.targets.get(operation.instance_id)||!operation.member_id)continue;
      if(row.state==='READY')this.enqueueReady(row.id);
      else this.store.enqueue(createJobIntent({kind:JOB_KINDS.RECONCILIATION,instanceId:operation.instance_id,memberId:operation.member_id,operationId:operation.id,runAt:now,dedupeKey:`reconcile:${operation.id}`,maxAttempts:1}));
    }
  }

  async drainOnce(now=nowMs(this.clock)) {
    const job=this.store.leaseNextJob({workerId:this.workerId,now,leaseMs:this.leaseMs});
    if(!job)return null;
    if(job.kind===JOB_KINDS.RECONCILIATION)await this.reconcileJob(job);
    else if(job.kind===JOB_KINDS.ROTATION_OLD_DISABLE)await this.disableRotationPredecessor(job);
    else if(job.kind===JOB_KINDS.OPERATION_EXECUTION)await this.executeReadyJob(job);
    else this.store.completeJob({id:job.id,workerId:job.lease_owner,generation:job.lease_generation,state:'CANCELLED'});
    return job.id;
  }

  recoverExpiredLeases(now=nowMs(this.clock)) {
    for(const job of this.store.expiredJobs(now)){
      const operation=job.operation_id?this.store.operationExecutionContext(job.operation_id):null;
      const credentialDispatch=job.kind===JOB_KINDS.OPERATION_EXECUTION&&operation&&CREDENTIAL_TYPES.has(operation.type)&&['DISPATCHING','VERIFYING'].includes(operation.state);
      if(credentialDispatch){
        this.store.transaction(()=>{
          const jobChanged=this.store.db.prepare("UPDATE jobs SET state='DEAD',lease_owner=NULL,leased_until=NULL,last_error_class=?,updated_at=? WHERE id=? AND state='LEASED' AND lease_generation=?").run(FAILURE_CLASSES.OUTCOME_UNKNOWN,now,job.id,job.lease_generation).changes;
          if(jobChanged!==1)throw new SafeError('JOB_LEASE_LOST','The execution lease changed.',409);
          const operationChanged=this.store.db.prepare("UPDATE operations SET state='OUTCOME_UNKNOWN',stage='RECONCILIATION_REQUIRED',outcome_class=?,version=version+1,updated_at=? WHERE id=? AND state IN ('DISPATCHING','VERIFYING')").run(FAILURE_CLASSES.OUTCOME_UNKNOWN,now,operation.id).changes;
          if(operationChanged!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
          this.store.enqueue(createJobIntent({kind:JOB_KINDS.RECONCILIATION,instanceId:operation.instance_id,memberId:operation.member_id,operationId:operation.id,runAt:now+this.reconciliationDelayMs,dedupeKey:`reconcile:${operation.id}`,maxAttempts:1}));
          this.store.appendAudit({action:'EXPIRED_DISPATCH_LEASE_REQUIRES_RECONCILIATION',resourceType:'operation',resourceId:operation.id,operationId:operation.id,outcome:'OUTCOME_UNKNOWN',details:{leaseGeneration:job.lease_generation}});
        });
        continue;
      }

      const readyExecution=job.kind===JOB_KINDS.OPERATION_EXECUTION&&operation&&READY_TYPES.has(operation.type)&&['READY','DISPATCHING'].includes(operation.state);
      if(readyExecution){
        const maxAttempts=Math.max(job.max_attempts,2);
        if(job.attempts<maxAttempts){
          this.store.transaction(()=>{
            const jobChanged=this.store.db.prepare("UPDATE jobs SET state='READY',max_attempts=?,lease_owner=NULL,leased_until=NULL,updated_at=? WHERE id=? AND state='LEASED' AND lease_generation=?").run(maxAttempts,now,job.id,job.lease_generation).changes;
            if(jobChanged!==1)throw new SafeError('JOB_LEASE_LOST','The execution lease changed.',409);
            if(operation.state==='DISPATCHING'){
              const operationChanged=this.store.db.prepare("UPDATE operations SET state='READY',stage='RECOVERED_RETRY',version=version+1,updated_at=? WHERE id=? AND state='DISPATCHING'").run(now,operation.id).changes;
              if(operationChanged!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
            }
            this.store.appendAudit({action:'CREDENTIAL_FREE_LEASE_RECOVERED',resourceType:'operation',resourceId:operation.id,operationId:operation.id,outcome:'RETRY_WAIT',details:{leaseGeneration:job.lease_generation}});
          });
        }else{
          this.store.transaction(()=>{
            const jobChanged=this.store.db.prepare("UPDATE jobs SET state='DEAD',lease_owner=NULL,leased_until=NULL,last_error_class=?,updated_at=? WHERE id=? AND state='LEASED' AND lease_generation=?").run(FAILURE_CLASSES.OUTCOME_UNKNOWN,now,job.id,job.lease_generation).changes;
            if(jobChanged!==1)throw new SafeError('JOB_LEASE_LOST','The execution lease changed.',409);
            const operationChanged=this.store.db.prepare("UPDATE operations SET state='OUTCOME_UNKNOWN',stage='RECONCILIATION_REQUIRED',outcome_class=?,version=version+1,updated_at=? WHERE id=? AND state IN ('READY','DISPATCHING')").run(FAILURE_CLASSES.OUTCOME_UNKNOWN,now,operation.id).changes;
            if(operationChanged!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
            this.store.enqueue(createJobIntent({kind:JOB_KINDS.RECONCILIATION,instanceId:operation.instance_id,memberId:operation.member_id,operationId:operation.id,runAt:now+this.reconciliationDelayMs,dedupeKey:`reconcile:${operation.id}`,maxAttempts:1}));
            this.store.appendAudit({action:'CREDENTIAL_FREE_RECOVERY_EXHAUSTED',resourceType:'operation',resourceId:operation.id,operationId:operation.id,outcome:'OUTCOME_UNKNOWN',details:{attempts:job.attempts}});
          });
        }
        continue;
      }

      if(job.kind===JOB_KINDS.RECONCILIATION&&operation?.state==='RECONCILING'){
        this.store.transaction(()=>{
          const jobChanged=this.store.db.prepare("UPDATE jobs SET state='DEAD',lease_owner=NULL,leased_until=NULL,last_error_class=?,updated_at=? WHERE id=? AND state='LEASED' AND lease_generation=?").run(FAILURE_CLASSES.OUTCOME_UNKNOWN,now,job.id,job.lease_generation).changes;
          if(jobChanged!==1)throw new SafeError('JOB_LEASE_LOST','The reconciliation lease changed.',409);
          const operationChanged=this.store.db.prepare("UPDATE operations SET state='OUTCOME_UNKNOWN',stage='RECONCILIATION_REQUIRED',outcome_class=?,version=version+1,updated_at=? WHERE id=? AND state='RECONCILING'").run(FAILURE_CLASSES.OUTCOME_UNKNOWN,now,operation.id).changes;
          if(operationChanged!==1)throw new SafeError('VERSION_CONFLICT','Operation changed.',409);
          this.store.appendAudit({action:'EXPIRED_RECONCILIATION_DEFERRED',resourceType:'operation',resourceId:operation.id,operationId:operation.id,outcome:'OUTCOME_UNKNOWN',details:{leaseGeneration:job.lease_generation}});
        });
        continue;
      }

      const nextState=job.attempts<job.max_attempts?'READY':'DEAD';
      this.store.db.prepare("UPDATE jobs SET state=?,lease_owner=NULL,leased_until=NULL,last_error_class=?,updated_at=? WHERE id=? AND state='LEASED' AND lease_generation=?").run(nextState,nextState==='DEAD'?FAILURE_CLASSES.OUTCOME_UNKNOWN:null,now,job.id,job.lease_generation);
    }
  }
}
