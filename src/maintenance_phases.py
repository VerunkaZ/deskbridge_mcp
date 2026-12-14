"""Candidate phase receipts. Fixed host roots supplied by the adjacent worker, not MCP.
A valid digest is NOT consent. Native controller supplies two fresh approvals.
"""
import hashlib
import json
from pathlib import Path
import time
import uuid

PHASES=('build','apply','model_activate','environment_rollback','model_rollback')

def load(core,file):
    file=core.checked(file,'file')
    if file.stat().st_size>128*1024**2:raise core.Blocked('Phase evidence exceeds limit')
    return json.loads(file.read_text(encoding='utf-8'))

def digest(core,obj):return hashlib.sha256(core.canonical_json(obj)).hexdigest()

def scope(core,envelope,root,models,env):
    p=envelope['plan']
    if digest(core,p)!=envelope['digest']:raise core.Blocked('Source plan digest mismatch')
    if p['workspace']!=str(root) or p['modelsRoot']!=str(models) or [x['root'] for x in p['env']]!=[str(x) for x in env]:
        raise core.Blocked('Phase differs from fixed host configuration')
    for a in p['artifacts']:core.normalize_artifact(a)
    return p

def stage_evidence(core,run,original):
    proof=load(core,run/'stage-result.json');artifacts=original['plan']['artifacts']
    if proof.get('digest')!=original['digest'] or len(proof.get('artifacts',[]))!=len(artifacts):raise core.Blocked('Completed stage proof does not match source plan')
    for a,result in zip(artifacts,proof['artifacts']):
        if result.get('reusedLocal'):
            baseline=original['plan']['modelBaseline'].get(a['name'])
            if a['kind']!='model' or result.get('name')!=a['name'] or not baseline or baseline['sha256']!=a['sha256']:raise core.Blocked('Invalid reused model stage proof')
        elif result.get('file')!=str(run/'downloads'/a['filename']) or result.get('sha256')!=a['sha256'] or result.get('bytes')!=a['bytes']:
            raise core.Blocked('Stage artifact proof mismatch')
    return core.sha_file(run/'stage-result.json')

def staged(core,run,a):
    file=core.checked(run/'downloads'/a['filename'],'file')
    if file.stat().st_size!=a['bytes'] or core.sha_file(file)!=a['sha256']:raise core.Blocked('Staged artifact changed')
    return file

def wheels(core,run,p):
    out=[]
    for a in p['artifacts']:
        if a['kind']=='model':continue
        if a['kind']=='wheel':file=staged(core,run,a);sha=a['sha256']
        else:
            staged(core,run,a)
            built=load(core,run/'build-result.json');file=Path(built['file']);sha=built['sha256']
            if file.parent!=run/'built-wheels' or built['name']!=a['name'] or built['version']!=a['version'] or not built.get('recovery',{}).get('originalsRestored'):
                raise core.Blocked('Unverified build receipt')
        out.append({'file':str(file),'sha256':sha,'name':a['name'],'version':a['version']})
    if not out:raise core.Blocked('No package wheels in this plan')
    return out

def summary(payload,phase_digest):
    return {'phase':payload['phase'],'phaseId':payload['phaseId'],'phaseDigest':phase_digest,
        'expiresAt':payload['expiresAt'],'planDigest':payload['sourcePlanDigest'],
        'environmentRoots':payload['environmentRoots'],'modelsRoot':payload['modelsRoot'],
        'outputRoot':payload['outputRoot'],'artifacts':payload['artifacts'],'rights':payload['rights'],
        'installReviewDigest':payload.get('installReview',{}).get('digest'),'model':payload.get('model'),
        'note':'Candidate only. Fresh two-stage native consent required; digest alone grants no authority.'}

def prepare(core,run,phase,model,root,models,env):
    if phase not in PHASES:raise core.Blocked('Unknown maintenance phase')
    if (phase in ('model_activate','model_rollback')) != (model is not None):raise core.Blocked('Model argument must match phase')
    if model is not None and model not in core.MODEL_NAMES:raise core.Blocked('Unknown model')
    original=load(core,run/'maintenance-plan.json');p=scope(core,original,root,models,env)
    token=str(uuid.uuid4());now=time.time()
    payload={'schema':1,'phase':phase,'phaseId':token,'runId':run.name,'createdAt':now,'expiresAt':now+600,
        'sourcePlanDigest':original['digest'],'environmentRoots':[str(x) for x in env],
        'modelsRoot':str(models),'outputRoot':str(run),'artifacts':p['artifacts'],'evidenceHashes':{},
        'rights':{'network':False,'publisherCodeExecution':phase in ('build','apply'),
            'packageMutation':phase in ('build','apply','environment_rollback'),
            'modelActivation':phase in ('model_activate','model_rollback'),'sourceMutation':False,
            'stopPolicy':'No force-kill during mutating phase; unexpected worker exit requires recovery review.',
            'isolationLimitations':'Permissions are application policy only, not OS filesystem/network isolation. Publisher code runs with account capabilities.'}}
    if phase in ('build','apply','model_activate'):
        payload['evidenceHashes']['stage-result.json']=stage_evidence(core,run,original)
        fresh=core.plan(p['artifacts'],env,models,root,now=now);payload['envelope']=fresh
        if phase=='build':
            sources=[a for a in p['artifacts'] if a['kind']=='sdist']
            if len(sources)!=1 or sources[0]['name']!='openai-whisper':raise core.Blocked('One explicit Whisper source required')
            source=staged(core,run,sources[0]);review=core.inspect_sdist(source)
            # Build requirements must already be installed; no build isolation downloads.
            core.dependency_check(fresh['plan']['env'],[{'name':'mcp-build-review','version':'1','requires':review['requires']}])
            payload['sourceReview']=review
            if (run/'build-attempt.json').exists():raise core.Blocked('Build already attempted in this run')
        elif phase=='apply':
            selected=wheels(core,run,p);payload['wheels']=selected
            review_file=run/('install-review-'+token+'.json')
            payload['installReview']=core.prepare_install_review(fresh,run,selected,receipt_file=review_file)
            payload['installReviewFile']=str(review_file)
            if (run/'apply-attempt.json').exists():raise core.Blocked('Apply already attempted in this run')
        else:
            matching=[a for a in p['artifacts'] if a['kind']=='model' and a['name']==model]
            if len(matching)!=1:raise core.Blocked('Model not in source plan')
            a=matching[0];baseline=fresh['plan']['modelBaseline'][model]
            if not baseline or baseline['sha256']!=a['sha256']:staged(core,run,a)
            if (run/'model-apply-attempt.json').exists() or (run/'model-activation-context.json').exists():raise core.Blocked('Model activation already attempted')
            payload['model']=model
    elif phase=='environment_rollback':
        result=load(core,run/'apply-result.json');r=result.get('recovery',{})
        if r.get('method')!='retained-original-v1':raise core.Blocked('Retained-original apply receipt required')
        if [e['root'] for e in r['transaction']['entries']]!=[str(x) for x in env]:raise core.Blocked('Rollback roots differ from fixed host')
        recovery,security=core.retained_context(None,run);recovery.validate_receipt(r['transaction'],run)
        for i,e in enumerate(r['transaction']['entries']):
            if recovery.capture(Path(e['retainedOriginal']),security)!=e['baseline'] or recovery.capture(Path(e['root']),security)!=r['post'][i]['manifest']:
                raise core.Blocked('Rollback original/active drift')
        payload['evidenceHashes']['apply-result.json']=core.sha_file(run/'apply-result.json')
        if (run/'rollback-attempt.json').exists():raise core.Blocked('Environment rollback already attempted')
    else:
        context=load(core,run/'model-activation-context.json');scope(core,context['envelope'],root,models,env)
        if context['model']!=model:raise core.Blocked('Wrong activation context')
        result=load(core,run/'model-apply-result.json');target=models/(model+'.pt')
        if result['file']!=str(target) or core.sha_file(core.checked(target,'file'))!=result['sha256']:raise core.Blocked('Active model drift')
        baseline=context['envelope']['plan']['modelBaseline'][model]
        if baseline:
            retained=Path(result['retiredOriginal'])
            if retained.parent!=models or core.sha_file(core.checked(retained,'file'))!=baseline['sha256']:raise core.Blocked('Retained model drift')
        payload['model']=model
        for name in ('model-activation-context.json','model-apply-result.json'):payload['evidenceHashes'][name]=core.sha_file(run/name)
        if (run/'model-rollback-attempt.json').exists():raise core.Blocked('Model rollback already attempted')
    receipt={'payload':payload,'digest':digest(core,payload)}
    core.write_new(run/('phase-plan-'+token+'.json'),receipt)
    return summary(payload,receipt['digest'])

def execute(core,run,phase_id,expected_digest,root,models,env,mutations_enabled):
    if not mutations_enabled:raise core.Blocked('Mutating maintenance phases explicitly disabled')
    if str(uuid.UUID(phase_id))!=phase_id:raise core.Blocked('Canonical phase UUID required')
    receipt=load(core,run/('phase-plan-'+phase_id+'.json'));p=receipt['payload']
    if receipt['digest']!=expected_digest or digest(core,p)!=expected_digest:raise core.Blocked('Exact phase digest required')
    if p['phaseId']!=phase_id or p['runId']!=run.name or p['phase'] not in PHASES:raise core.Blocked('Unexpected phase identity')
    if (run/('phase-execution-'+phase_id+'.json')).exists():raise core.Blocked('Phase already consumed; no replay')
    if time.time()>p['expiresAt']:raise core.Blocked('Phase expired; prepare/reapprove fresh phase')
    if p['environmentRoots']!=[str(x) for x in env] or p['modelsRoot']!=str(models) or p['outputRoot']!=str(run):raise core.Blocked('Phase host scope changed')
    original=load(core,run/'maintenance-plan.json');scope(core,original,root,models,env)
    if original['digest']!=p['sourcePlanDigest']:raise core.Blocked('Source plan replaced')
    if 'envelope' in p:
        scope(core,p['envelope'],root,models,env);core.validate_plan(p['envelope'])
    for name,sha in p['evidenceHashes'].items():
        if name not in ('stage-result.json','apply-result.json','model-activation-context.json','model-apply-result.json') or core.sha_file(core.checked(run/name,'file'))!=sha:
            raise core.Blocked('Phase recovery evidence changed')
    # Durable single-use marker BEFORE any mutating primitive. No replay after restart.
    core.write_new(run/('phase-execution-'+phase_id+'.json'),{'phaseDigest':expected_digest,'phase':p['phase'],'at':time.time()})
    try:
        if p['phase']=='build':result=core.build_sdist(p['envelope'],run)
        elif p['phase']=='apply':result=core.apply_wheels(p['envelope'],run,p['wheels'],review_digest=p['installReview']['digest'],review_file=p['installReviewFile'])
        elif p['phase']=='model_activate':
            core.write_new(run/'model-activation-context.json',{'model':p['model'],'envelope':p['envelope']})
            result=core.activate_model(p['envelope'],run,p['model'])
        elif p['phase']=='environment_rollback':result=core.rollback_environment(run)
        else:
            context=load(core,run/'model-activation-context.json')
            result=core.rollback_model(context['envelope'],run,p['model'])
        core.write_new(run/('phase-result-'+phase_id+'.json'),{'phase':p['phase'],'completed':True,'result':result})
    except BaseException as error:
        # Conservative: no generic terminal failure may unlock ASR after a mutation attempt.
        raise core.RecoveryRequired('Mutating phase failed; review retained evidence before new work: '+str(error)) from error
    return {'phaseCompleted':p['phase'],'phaseId':phase_id,'phaseDigest':expected_digest,
        'resultReceipt':'phase-result-'+phase_id+'.json','recoveryRequired':False,
        'summary':{'phaseCompleted':True,'resultDetailsStoredLocally':True}}
