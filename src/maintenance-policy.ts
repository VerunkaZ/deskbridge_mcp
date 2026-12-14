import crypto from 'node:crypto';
export const MUTATING_PHASES = ['build','apply','model_activate','environment_rollback','model_rollback'] as const;
export type MutatingPhase = typeof MUTATING_PHASES[number];
export type Phase = 'stage'|MutatingPhase;
export type Operation = { phase: Phase; runId: string; planDigest: string; expiresAt: number; artifacts: unknown[];
  scopes: {environmentRoots:string[]; modelsRoot:string; outputRoot:string}; phaseId?:string;phaseDigest?:string;model?:string;installReviewDigest?:string;
  rights: { network: string|false; sourceMutation: false; packageInstall: boolean; modelActivation: boolean; publisherCodeExecution?:boolean; environmentRollback?:boolean;environmentWorkingCopy?:boolean;isolationLimitations?:string;stopPolicy?:string } };
export function operationDigest(op: Operation) { return crypto.createHash('sha256').update(JSON.stringify(op)).digest('hex'); }
const hex=(x:unknown)=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const uuid=(x:unknown)=>typeof x==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(x);
function preparedCheck(runId:string,p:any) {
  if(!uuid(runId)||!hex(p.planDigest)||!Number.isFinite(p.expiresAt)||!Array.isArray(p.artifacts)||!Array.isArray(p.environmentRoots)||!p.environmentRoots.every((x:unknown)=>typeof x==='string')||typeof p.modelsRoot!=='string'||typeof p.outputRoot!=='string')throw new Error('Invalid prepared plan');
}
function phaseRights(phase:MutatingPhase):Operation['rights'] {
  return {network:false,sourceMutation:false,packageInstall:phase==='apply',modelActivation:phase==='model_activate'||phase==='model_rollback',
    publisherCodeExecution:phase==='build'||phase==='apply',environmentRollback:phase==='environment_rollback',environmentWorkingCopy:phase==='build'||phase==='apply',
    isolationLimitations:'Permissions are application policy only, not OS filesystem/network isolation. Publisher code runs with account capabilities.',
    stopPolicy:'No force-kill during mutating phase; unexpected worker exit requires recovery review.'};
}
export function stageOperation(runId: string, prepared: any): Operation {
  preparedCheck(runId,prepared);
  return { phase: 'stage', runId, planDigest: prepared.planDigest, expiresAt: prepared.expiresAt, artifacts: prepared.artifacts,
    scopes:{environmentRoots:prepared.environmentRoots,modelsRoot:prepared.modelsRoot,outputRoot:prepared.outputRoot},
    rights: { network: 'HTTPS exact allowlist: pypi.org, files.pythonhosted.org, openaipublic.azureedge.net; stage only; no OS firewall isolation',
      sourceMutation: false, packageInstall: false, modelActivation: false } };
}
export function phaseOperation(runId:string,p:any):Operation {
  preparedCheck(runId,p);
  if(!MUTATING_PHASES.includes(p.phase)||!uuid(p.phaseId)||!hex(p.phaseDigest))throw new Error('Invalid phase receipt');
  const modelPhase=p.phase==='model_activate'||p.phase==='model_rollback';
  if(modelPhase?!['medium','large-v3','large-v3-turbo'].includes(p.model):p.model!=null)throw new Error('Model/phase mismatch');
  if(p.phase==='apply'&&!hex(p.installReviewDigest))throw new Error('Install review required');
  return {phase:p.phase,runId,planDigest:p.planDigest,expiresAt:p.expiresAt,artifacts:p.artifacts,
    scopes:{environmentRoots:p.environmentRoots,modelsRoot:p.modelsRoot,outputRoot:p.outputRoot},
    phaseId:p.phaseId,phaseDigest:p.phaseDigest,model:p.model??undefined,installReviewDigest:p.installReviewDigest??undefined,
    rights:phaseRights(p.phase)};
}
export function authorizeOperation(op: Operation, digest: string, consumed: boolean, now = Date.now() / 1000, mutationsEnabled=false) {
  if (consumed) throw new Error('Operation already consumed; create a fresh plan');
  if (operationDigest(op) !== digest) throw new Error('Exact operation digest required');
  if (!Number.isFinite(now) || !Number.isFinite(op.expiresAt) || now > op.expiresAt) throw new Error('Operation expired; prepare a new plan');
  if(op.phase==='stage') {
    if(op.rights.packageInstall!==false||op.rights.modelActivation!==false||op.rights.sourceMutation!==false)throw new Error('Mutation is not enabled by stage approval');
  } else {
    if(!mutationsEnabled||!MUTATING_PHASES.includes(op.phase))throw new Error('Mutating phases are not enabled');
    if(!uuid(op.phaseId)||!hex(op.phaseDigest)||JSON.stringify(op.rights)!==JSON.stringify(phaseRights(op.phase)))throw new Error('Phase rights/receipt mismatch');
    const modelPhase=op.phase==='model_activate'||op.phase==='model_rollback';
    if(modelPhase?!['medium','large-v3','large-v3-turbo'].includes(op.model!):op.model!==undefined)throw new Error('Model/phase mismatch');
    if(op.phase==='apply'&&!hex(op.installReviewDigest))throw new Error('Install review required');
  }
}

export function phaseFailureState(mutationAttempted:boolean,cancelled:boolean,error?:{recoveryRequired?:boolean}) {
  return mutationAttempted||error?.recoveryRequired===true?'recovery_required':cancelled?'cancelled':'failed';
}
export function assertForceStopAllowed(mutationAttempted:boolean,awaitingApproval:boolean) {
  if(mutationAttempted)throw new Error('No force-kill during mutating phase. Await worker/rollback completion; unexpected exit requires recovery review.');
  if(awaitingApproval)throw new Error('Choose No in the local approval dialog, or wait for its timeout; no unverified dialog PID is killed');
}
