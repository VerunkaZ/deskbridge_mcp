import { workerEnvironment } from './worker-environment.js';
import type { McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';
import * as fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, execFile, type ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { acquireRuntime, checkedPath } from './runtime-gate.js';
import { stageOperation, phaseOperation, operationDigest, authorizeOperation, phaseFailureState, assertForceStopAllowed, MUTATING_PHASES, type MutatingPhase, type Operation } from './maintenance-policy.js';
const OUTPUT = path.join(process.env.MCP_WORKSPACE_ROOT ?? '', 'files', 'transcripts');
const PYTHON = process.env.MCP_PYTHON_EXE ?? '';
const WORKER = fileURLToPath(new URL('./maintenance-runtime.py', import.meta.url));
const CORE = fileURLToPath(new URL('./maintenance_core.py', import.meta.url));
const PHASES_WORKER = fileURLToPath(new URL('./maintenance_phases.py', import.meta.url));
const RECOVERY = fileURLToPath(new URL('./maintenance_recovery.py', import.meta.url));
// Stage-only Windows pilot: no environment variable may release mutating phases yet.
const MUTATION_RELEASE_APPROVED=false;
const mutationsEnabled=()=>MUTATION_RELEASE_APPROVED&&process.env.MCP_ENABLE_MAINTENANCE_MUTATIONS==='1';
const LOG = path.join(process.env.MCP_WORKSPACE_ROOT ?? '', 'audit', 'workspace-audit.jsonl');
const SYSTEM = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32');
type State = 'preparing'|'awaiting_approval'|'running'|'completed'|'failed'|'cancelled'|'recovery_required';
type Job = {runId:string; dir:string; state:State; updatedAt:string; phase:'prepare'|'plan_phase'|'inspect'|Operation['phase'];mutationAttempted?:boolean;
  prepared?:any; operation?:Operation; consumed:boolean; child?:ChildProcess; creationTime?:string; cancelled:boolean; result?:unknown; error?:string};
const jobs = new Map<string,Job>();
const text = (v:unknown) => ({content:[{type:'text' as const,text:JSON.stringify(v,null,2)}]});
const fail = (e:unknown) => ({...text({error:String(e)}),isError:true});
const publicJob = (j:Job) => ({runId:j.runId,state:j.state,phase:j.phase,updatedAt:j.updatedAt,operation:j.operation,
  operationDigest:j.operation ? operationDigest(j.operation):undefined,result:j.result,error:j.error,
  pid:j.child?.pid,osCreationTime:j.creationTime,liveProcessVerified:!!j.child && !!j.creationTime && j.child.exitCode===null && j.child.signalCode===null,
  stopAllowed:!!j.child&&!!j.creationTime&&j.child.exitCode===null&&j.child.signalCode===null&&!j.mutationAttempted&&j.state!=='awaiting_approval'&&j.state!=='recovery_required',
  note:'Mutation release remains closed. Inspection creates no execution authority. Mutating phases require separately reviewed release and two fresh native approvals. No force-kill during mutation; unexpected exit requires recovery review.'});
async function context() {
  if(process.platform!=='win32' || process.env.MCP_ENABLE_MAINTENANCE!=='1') throw new Error('Windows maintenance explicitly enabled by operator required');
  if (![process.env.MCP_WORKSPACE_ROOT, PYTHON, process.env.MCP_WHISPER_MODELS].every(p => !!p && path.isAbsolute(p))) throw new Error('Configure absolute maintenance paths.');
  await Promise.all([checkedPath(OUTPUT,'dir'),checkedPath(PYTHON,'file'),checkedPath(WORKER,'file'),checkedPath(CORE,'file'),checkedPath(LOG,'file'),checkedPath(PHASES_WORKER,'file'),checkedPath(RECOVERY,'file')]);
}
async function save(j:Job,state:State) {
  j.state=state;j.updatedAt=new Date().toISOString();await checkedPath(j.dir,'dir');
  const file=path.join(j.dir,'state.json');
  try{await checkedPath(file,'file');}catch(e:any){if(e.code!=='ENOENT')throw e;}
  await fs.writeFile(file,JSON.stringify(publicJob(j),null,2));
}
async function audit(j:Job,status:string) {
  await checkedPath(LOG,'file');await fs.appendFile(LOG,JSON.stringify({timestamp:new Date().toISOString(),actor:'workspace-mcp',operationId:j.runId,
    action:'maintenance',kind:j.phase,state:j.state,status,phaseId:j.operation?.phaseId,phaseDigest:j.operation?.phaseDigest,installReviewDigest:j.operation?.installReviewDigest,operationDigest:j.operation ? operationDigest(j.operation):undefined})+'\n');
}
async function identity(child:ChildProcess) {
  if(!child.pid || child.exitCode!==null || child.signalCode!==null)throw new Error('Child is not live');
  const script=String.raw`$ErrorActionPreference='Stop';$n=[int][Console]::In.ReadToEnd();$p=Get-CimInstance Win32_Process -Filter ('ProcessId='+$n);if(-not $p){throw 'Missing process'};@{creationTime=$p.CreationDate.ToUniversalTime().ToString('o');executable=$p.ExecutablePath}|ConvertTo-Json -Compress`;
  return new Promise<string>((resolve,reject)=>{
    const q=execFile(path.join(SYSTEM,'WindowsPowerShell','v1.0','powershell.exe'),['-NoLogo','-NoProfile','-Command',script],{windowsHide:true,timeout:10000,maxBuffer:4096},(e,out)=>{
      if(e)return reject(e);try{const p=JSON.parse(out);if(p.executable?.toLowerCase()!==PYTHON.toLowerCase() || !p.creationTime || child.exitCode!==null || child.signalCode!==null)throw new Error('Python ownership not verified');resolve(p.creationTime);}catch(x){reject(x);}});
    q.stdin?.on('error',()=>{});q.stdin?.end(String(child.pid));
  });
}
async function approve(j:Job) {
  const approvalPayload=JSON.stringify({operation:j.operation,digest:operationDigest(j.operation!)});
  if(approvalPayload.length>24000)throw new Error('Approval text exceeds safe display bound; split the plan before requesting consent');
  const script=String.raw`$ErrorActionPreference='Stop';try{if(-not [Environment]::UserInteractive){throw 'Interactive Windows required'};[Console]::InputEncoding=[System.Text.UTF8Encoding]::new($false);Add-Type -AssemblyName System.Windows.Forms;$t=([Console]::In.ReadToEnd()|ConvertFrom-Json|ConvertTo-Json -Depth 20);$a=[System.Windows.Forms.MessageBox]::Show($t,'Udrzba: schvaleni planu','YesNo','Question','Button2');if($a -ne 'Yes'){exit 10};$b=[System.Windows.Forms.MessageBox]::Show($t,'Udrzba: potvrzeni provedeni','YesNo','Warning','Button2');if($b -ne 'Yes'){exit 11};[Console]::Out.Write('APPROVED')}catch{[Console]::Error.WriteLine($_.Exception.Message);exit 12}`;
  await new Promise<void>((resolve,reject)=>{
    const c=execFile(path.join(SYSTEM,'WindowsPowerShell','v1.0','powershell.exe'),['-NoLogo','-NoProfile','-STA','-Command',script],{windowsHide:true,timeout:120000,maxBuffer:8192},(e,out)=>{
      if(j.child===c)j.child=undefined;
      if(e || out.trim()!=='APPROVED')reject(new Error('Approval denied/expired/failed: '+(e?.code ?? 'missing token')));else resolve();
    });j.child=c;j.creationTime=undefined;c.stdin?.on('error',()=>{});c.stdin?.end(approvalPayload);
  });
}
async function worker(j:Job,request:unknown) {
  return new Promise<any>((resolve,reject)=>{
    const c=spawn(PYTHON,['-I','-B',WORKER],{shell:false,windowsHide:true,stdio:['pipe','pipe','pipe'],env:{...workerEnvironment(),PYTHONIOENCODING:'utf-8'}});
    j.child=c;j.creationTime=undefined;let out='',err='',overflow=false;
    c.stdout?.on('data',b=>{if(out.length+b.length>262144)overflow=true;else out+=b.toString('utf8');});
    c.stderr?.on('data',b=>{if(err.length<8192)err+=b.toString('utf8');});c.stdin?.on('error',()=>{});
    c.once('error',reject);c.once('close',code=>{if(j.child===c)j.child=undefined;
      if(j.cancelled)return reject(new Error('Cancelled; partial staged files retained'));
      if(overflow)return reject(new Error('Worker output exceeded bound'));
      try{const v=JSON.parse(out);if(code!==0 || v.failed)throw Object.assign(new Error(v.error || 'Worker failed: '+err),{recoveryRequired:v.recoveryRequired===true});
      if(j.mutationAttempted&&v.phaseCompleted!==j.phase)throw Object.assign(new Error('Mutation completion receipt not verified'),{recoveryRequired:true});resolve(v);}catch(e){reject(e);}});
    c.stdin?.end(JSON.stringify(request));
    void identity(c).then(t=>{if(j.child===c)j.creationTime=t;}).catch(()=>{});
  });
}
async function run(j:Job,request:unknown,release:()=>void,approval:boolean) {
  try {
    await audit(j,'started');
    if(approval){await save(j,'awaiting_approval');await approve(j);authorizeOperation(j.operation!,operationDigest(j.operation!),false,Date.now()/1000,mutationsEnabled());await audit(j,'approval_granted');}
    if(j.cancelled)throw new Error('Cancelled before execution');
    await context();
    if(j.operation&&j.phase!=='prepare'&&j.phase!=='plan_phase')authorizeOperation(j.operation,operationDigest(j.operation),false,Date.now()/1000,mutationsEnabled());
    j.mutationAttempted=MUTATING_PHASES.includes(j.phase as MutatingPhase);
    await save(j,'running');j.result=await worker(j,request);
    if(j.phase==='prepare'){j.prepared=j.result;j.operation=stageOperation(j.runId,j.prepared);}
    if(j.phase==='plan_phase'){j.operation=phaseOperation(j.runId,j.result);j.consumed=false;}
    await save(j,'completed');await audit(j,'success');
  }catch(e:any){j.error=String(e);const terminal=phaseFailureState(!!j.mutationAttempted,j.cancelled,e);await save(j,terminal);await audit(j,terminal==='recovery_required'?'recovery_required':'failed');}
  finally{release();}
}
function background(p:Promise<void>,j:Job) {void p.catch(e=>{j.error='State/audit failure: '+String(e);j.state=j.mutationAttempted?'recovery_required':'failed';});}
async function prepare(artifacts:unknown[]) {
  await context();const release=await acquireRuntime('maintenance:prepare',OUTPUT);
  try{
    const id=crypto.randomUUID(),dir=path.join(OUTPUT,id);await fs.mkdir(dir);
    const j:Job={runId:id,dir,state:'preparing',phase:'prepare',updatedAt:new Date().toISOString(),consumed:false,cancelled:false};
    jobs.set(id,j);await save(j,'preparing');background(run(j,{action:'prepare',runId:id,artifacts},release,false),j);return publicJob(j);
  }catch(e){release();throw e;}
}
async function preparePhase(id:string,phase:MutatingPhase,model?:string) {
  await context();if(!mutationsEnabled())throw new Error('Mutating phases explicitly disabled; candidate feature flag required');
  const j=jobs.get(id);
  if(!j||!j.prepared||!['completed','failed','cancelled'].includes(j.state))throw new Error('Terminal live-session source plan required; no recovery-required reuse');
  const release=await acquireRuntime('maintenance:plan_phase',OUTPUT);
  try {
    j.phase='plan_phase';j.operation=undefined;j.result=undefined;j.error=undefined;j.cancelled=false;j.mutationAttempted=false;j.consumed=true;
    await save(j,'preparing');background(run(j,{action:'prepare_phase',runId:id,phase,...(model?{model}:{})},release,false),j);return publicJob(j);
  }catch(e){release();throw e;}
}
async function inspectStage(sourceRunId:string) {
  await context();const release=await acquireRuntime('maintenance:inspect',OUTPUT);
  try{
    const id=crypto.randomUUID(),dir=path.join(OUTPUT,id);await fs.mkdir(dir);
    const j:Job={runId:id,dir,state:'preparing',phase:'inspect',updatedAt:new Date().toISOString(),consumed:true,cancelled:false};
    jobs.set(id,j);await save(j,'preparing');
    background(run(j,{action:'inspect',runId:id,sourceRunId},release,false),j);
    return publicJob(j);
  }catch(e){release();throw e;}
}
async function execute(id:string,digest:string) {
  await context();const j=jobs.get(id);
  if(!j||j.state!=='completed'||!['prepare','plan_phase'].includes(j.phase)||!j.operation)throw new Error('A freshly prepared live-session phase plan is required');
  authorizeOperation(j.operation,digest,j.consumed,Date.now()/1000,mutationsEnabled());
  const release=await acquireRuntime('maintenance:'+j.operation.phase,OUTPUT);
  try{
    authorizeOperation(j.operation,digest,j.consumed,Date.now()/1000,mutationsEnabled());
    j.consumed=true;j.phase=j.operation.phase;j.result=undefined;j.error=undefined;j.cancelled=false;j.mutationAttempted=false;
    await fs.writeFile(path.join(j.dir,'execution-attempt-'+(j.operation.phaseId??'stage')+'.json'),JSON.stringify({operationDigest:digest,at:new Date().toISOString()}),{flag:'wx'});
    const request=j.phase==='stage'?{action:'stage',runId:id,planDigest:j.operation.planDigest}:
      {action:'execute_phase',runId:id,phaseId:j.operation.phaseId,phaseDigest:j.operation.phaseDigest};
    await save(j,'awaiting_approval');background(run(j,request,release,true),j);return publicJob(j);
  }catch(e){release();throw e;}
}
async function status(id:string) {
  const j=jobs.get(id);if(j)return publicJob(j);await context();
  const file=path.join(OUTPUT,id,'state.json');await checkedPath(file,'file');if((await fs.stat(file)).size>1_000_000)throw new Error('Oversize state');
  const saved=JSON.parse(await fs.readFile(file,'utf8'));
  return {...saved,state:['preparing','awaiting_approval','running'].includes(saved.state)?'unknown_after_restart':saved.state,
    liveProcessVerified:false,executeAllowed:false,stopAllowed:false,note:'Historical only. No saved PID or approval is reused.'};
}
async function stop(id:string) {
  const j=jobs.get(id),c=j?.child;
  if(!j || !c || c.exitCode!==null || c.signalCode!==null)throw new Error('No owned live child; no stop attempted');
  assertForceStopAllowed(!!j.mutationAttempted,j.state==='awaiting_approval');
  if(!j.creationTime || await identity(c)!==j.creationTime || j.child!==c)throw new Error('Live Python identity not verified');
  await audit(j,'stop_requested');j.cancelled=true;
  await new Promise<void>((resolve,reject)=>execFile(path.join(SYSTEM,'taskkill.exe'),['/PID',String(c.pid),'/T','/F'],{windowsHide:true,timeout:10000},e=>e?reject(e):resolve()));
  return {runId:id,stopRequested:true,stoppedVerified:false,next:'Read status; cancelled is recorded only after child close. Partial files retained.'};
}
const artifact=z.object({kind:z.enum(['wheel','sdist','model']),name:z.string().min(1).max(100),version:z.string().min(1).max(80),filename:z.string().min(1).max(200),url:z.string().max(2000),sha256:z.string().regex(/^[a-f0-9]{64}$/),bytes:z.number().int().positive().max(8*1024**3)}).strict();
export function registerMaintenanceTools(server:McpServer) {
  server.registerTool('maintenance_prepare',{description:'Prepare bounded download plan, or separate gated phase plan for a live-session run. inspectRunId alone reads a completed wheel stage and current environment into a fresh diagnostic run; no execution authority, download or installation. Mutating phase planning remains gated.',inputSchema:z.object({artifacts:z.array(artifact).min(1).max(30).optional(),inspectRunId:z.string().uuid().optional(),runId:z.string().uuid().optional(),phase:z.enum(MUTATING_PHASES).optional(),model:z.enum(['medium','large-v3','large-v3-turbo']).optional()}).strict().superRefine((v,c)=>{if(v.inspectRunId){if(v.artifacts||v.runId||v.phase||v.model)c.addIssue({code:'custom',message:'inspectRunId must be the only argument'});}else{if(v.artifacts?!!v.runId||!!v.phase||!!v.model:!v.runId||!v.phase)c.addIssue({code:'custom',message:'Either artifacts only, inspectRunId only, or exact runId/phase with optional model'});if(v.phase&&((v.phase==='model_activate'||v.phase==='model_rollback')!==!!v.model))c.addIssue({code:'custom',message:'Model argument must match phase'});}})},async(input)=>{try{return text(input.inspectRunId?await inspectStage(input.inspectRunId):input.artifacts?await prepare(input.artifacts):await preparePhase(input.runId!,input.phase!,input.model));}catch(e){return fail(e);}});
  server.registerTool('maintenance_execute',{description:'Candidate: execute exact single-use phase digest after two fresh native approvals. Stage downloads only; build/apply/model activation/rollback require separate flag and phase receipt. Not deployed; recovery-required blocks new work.',inputSchema:z.object({runId:z.string().uuid(),operationDigest:z.string().regex(/^[a-f0-9]{64}$/)}).strict()},async({runId,operationDigest:d})=>{try{return text(await execute(runId,d));}catch(e){return fail(e);}});
  server.registerTool('maintenance_status',{description:'Read maintenance job; historical record never grants execution or stop.',inputSchema:z.object({runId:z.string().uuid()}).strict(),annotations:{readOnlyHint:true}},async({runId})=>{try{return text(await status(runId));}catch(e){return fail(e);}});
  server.registerTool('maintenance_stop',{description:'Request stop of own verified non-mutating Python prepare/stage child only. No force-kill during mutating phase or approval dialog. Unexpected mutation exit requires recovery review; read status to confirm close.',inputSchema:z.object({runId:z.string().uuid()}).strict()},async({runId})=>{try{return text(await stop(runId));}catch(e){return fail(e);}});
}
