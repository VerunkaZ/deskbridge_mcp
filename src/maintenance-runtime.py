"""Scoped entrypoint. No arbitrary command/path accepted. Windows deployment NOT approved."""
import importlib.util
import json
import os
from pathlib import Path
import sys

ROOT = Path(os.environ.get('MCP_WORKSPACE_ROOT', ''))/'files'/'transcripts'
PYTHON = Path(os.environ.get('MCP_PYTHON_EXE', ''))
MODELS = Path(os.environ.get('MCP_WHISPER_MODELS', ''))
ENV = [PYTHON.parent/'Lib'/'site-packages', PYTHON.parent/'Scripts']
# Stage-only release gate. Flags alone cannot activate mutating Windows phases.
MUTATION_RELEASE_APPROVED = False


def inspect_stage(core, run, source_id, root, models, env):
    """Read a completed stage, inspect today's environment, create no phase receipt."""
    import uuid
    if not isinstance(source_id, str) or str(uuid.UUID(source_id)) != source_id:
        raise core.Blocked('Canonical source UUID required')
    if source_id == run.name:
        raise core.Blocked('Inspection requires a distinct completed source run')
    source_run = core.checked(root/source_id, 'dir')
    if source_run.parent != core.checked(root, 'dir'):
        raise core.Blocked('Source run outside fixed output root')
    source = core.checked(Path(__file__).with_name('maintenance_phases.py'), 'file')
    spec = importlib.util.spec_from_file_location('maintenance_inspect_phases', source)
    phases = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(phases)
    state = phases.load(core, source_run/'state.json')
    if (state.get('runId') != source_id or state.get('state') != 'completed'
            or state.get('phase') != 'stage'):
        raise core.Blocked('Completed stage source required; no historical execution authority')
    original = phases.load(core, source_run/'maintenance-plan.json')
    p = phases.scope(core, original, root, models, env)
    if state.get('operation', {}).get('planDigest') != original['digest']:
        raise core.Blocked('Source state and stage plan differ')
    if not p['artifacts'] or any(a['kind'] != 'wheel' for a in p['artifacts']):
        raise core.Blocked('Read-only inspection currently supports staged wheels only')
    stage_hash = phases.stage_evidence(core, source_run, original)
    selected = phases.wheels(core, source_run, p)
    # Refresh the baseline, not the source receipt. Old expiry/consent grants no authority.
    fresh = core.plan(p['artifacts'], env, models, root)
    scheme = core.validate_install_destination(fresh['plan']['env'])
    core.check_record_scope(fresh['plan']['env'])
    review = core.install_review(fresh, source_run, selected)
    changes = []
    for a in p['artifacts']:
        before = fresh['plan']['installed'].get(a['name'])
        changes.append({'name': a['name'], 'before': before, 'proposed': a['version'],
                        'effect': 'install' if before is None else
                        'reinstall' if before == a['version'] else 'version-change-review-required'})
    names = ('server.ts', 'whisper-tools.ts', 'runtime-gate.ts', 'maintenance-policy.ts',
             'maintenance-tools.ts', 'maintenance-runtime.py', 'maintenance_core.py',
             'maintenance_phases.py', 'maintenance_recovery.py')
    hashes = {name: core.sha_file(core.checked(Path(__file__).with_name(name), 'file'))
              for name in names}
    report = {'runId': run.name, 'sourceRunId': source_id, 'inspectionOnly': True,
              'sourcePlanDigest': original['digest'], 'stageEvidenceSha256': stage_hash,
              'sourceHashes': hashes, 'artifacts': selected, 'changes': changes,
              'baselineVersions': fresh['plan']['installed'], 'pipScheme': scheme,
              'installedRecordScopeChecked': True,
              'dependencies': review['operation']['dependencies'],
              'networkPerformed': False, 'pipSubprocessPerformed': False,
              'environmentMutationPerformed': False, 'modelActivationPerformed': False,
              'sourceRunModified': False, 'releaseGranted': False, 'executeAllowed': False,
              'note': 'Diagnostic only. No phase/install-review receipt or approval created. '
                      'Fresh planning, separately reviewed release and native consent still required.'}
    core.write_new(run/'readonly-inspection-report.json', report)
    return {key: report[key] for key in
            ('runId', 'sourceRunId', 'inspectionOnly', 'sourcePlanDigest', 'sourceHashes',
             'changes', 'installedRecordScopeChecked', 'networkPerformed',
             'pipSubprocessPerformed', 'environmentMutationPerformed',
             'modelActivationPerformed', 'sourceRunModified', 'releaseGranted',
             'executeAllowed', 'note')} | {'reportFile': str(run/'readonly-inspection-report.json')}


def dispatch(core, request, root=ROOT, models=MODELS, env=ENV, mutations_enabled=False):
    if set(request) - {'action', 'runId', 'artifacts', 'planDigest', 'phase', 'model', 'phaseId', 'phaseDigest', 'sourceRunId'}:
        raise core.Blocked('Unexpected request fields')
    fields={'prepare':{'action','runId','artifacts'},'stage':{'action','runId','planDigest'},
        'prepare_phase':{'action','runId','phase','model'},'execute_phase':{'action','runId','phaseId','phaseDigest'},
        'inspect':{'action','runId','sourceRunId'}}
    allowed=fields.get(request.get('action'))
    if allowed is not None and set(request)-allowed:raise core.Blocked('Unexpected fields for this phase action')
    import uuid
    rid = request['runId']
    if str(uuid.UUID(rid)) != rid:
        raise core.Blocked('Canonical UUID required')
    run = core.checked(root/rid, 'dir')
    if run.parent != core.checked(root, 'dir'):
        raise core.Blocked('Run outside fixed output root')
    if request['action'] == 'inspect':
        if set(request) != fields['inspect']:
            raise core.Blocked('Exact inspection request required')
        return inspect_stage(core, run, request['sourceRunId'], root, models, env)
    if request['action'] == 'prepare':
        envelope = core.plan(request['artifacts'], env, models, root)
        core.write_new(run/'maintenance-plan.json', envelope)
        return {'planDigest': envelope['digest'], 'artifacts': envelope['plan']['artifacts'],
                'expiresAt': envelope['plan']['expiresAt'], 'environmentRoots': [str(x) for x in env],
                'modelsRoot': str(models), 'outputRoot': str(root),
                'packageMutationEnabled': False, 'modelMutationEnabled': False}
    if request['action'] in ('prepare_phase','execute_phase'):
        if not mutations_enabled:raise core.Blocked('Mutating maintenance phases explicitly disabled')
        source=Path(__file__).with_name('maintenance_phases.py')
        core.checked(source,'file')
        spec=importlib.util.spec_from_file_location('maintenance_phases',source)
        phases=importlib.util.module_from_spec(spec);spec.loader.exec_module(phases)
        if request['action']=='prepare_phase':
            return phases.prepare(core,run,request['phase'],request.get('model'),root,models,env)
        return phases.execute(core,run,request['phaseId'],request['phaseDigest'],root,models,env,mutations_enabled)
    if request['action'] != 'stage':
        raise core.Blocked('Only prepare/stage enabled. Build/apply/rollback require verified Windows recovery first.')
    envelope = json.loads(core.checked(run/'maintenance-plan.json', 'file').read_text(encoding='utf-8'))
    if envelope['digest'] != request['planDigest']:
        raise core.Blocked('Controller/worker digest mismatch')
    p = envelope['plan']
    if p['workspace'] != str(root) or p['modelsRoot'] != str(models) or [x['root'] for x in p['env']] != [str(x) for x in env]:
        raise core.Blocked('Plan differs from fixed host configuration')
    return {'artifacts': core.stage(envelope, run), 'planDigest': envelope['digest'],
            'environmentMutationPerformed': False, 'modelActivationPerformed': False}


def main():
    if not all(Path(os.environ.get(k, '')).is_absolute() for k in ('MCP_WORKSPACE_ROOT','MCP_PYTHON_EXE','MCP_WHISPER_MODELS')):
        raise RuntimeError('Configure absolute maintenance paths')
    if os.name != 'nt' or Path(sys.executable).resolve() != PYTHON.resolve():
        raise RuntimeError('Fixed authorized Windows Python required')
    if os.environ.get('MCP_ENABLE_MAINTENANCE') != '1':
        raise RuntimeError('Maintenance disabled')
    source = Path(__file__).with_name('maintenance_core.py')
    spec = importlib.util.spec_from_file_location('maintenance_core', source)
    core = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(core)
    raw = sys.stdin.buffer.read(65537)
    if len(raw) > 65536:
        raise RuntimeError('Oversize request')
    print(json.dumps(dispatch(core, json.loads(raw), mutations_enabled=MUTATION_RELEASE_APPROVED and os.environ.get('MCP_ENABLE_MAINTENANCE_MUTATIONS')=='1'), ensure_ascii=True))


if __name__ == '__main__':
    try:
        main()
    except BaseException as e:
        print(json.dumps({'failed': True, 'error': str(e), 'recoveryRequired':bool(getattr(e,'recoveryRequired',False))}))
        sys.exit(1)
