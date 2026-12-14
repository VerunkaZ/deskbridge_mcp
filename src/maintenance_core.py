"""Candidate maintenance primitives. No CLI/executor or Windows authority is granted here.
Network only in stage(); package activation is offline and requires an external approval gate.
Uses full site-packages/Scripts snapshots, not pip freeze as rollback evidence.
"""
from __future__ import annotations
import hashlib
import importlib.metadata as metadata
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import uuid
import zipfile

ALLOWED_PACKAGES = frozenset({'openai-whisper', 'torch', 'numpy', 'numba', 'llvmlite',
 'tiktoken', 'more-itertools', 'tqdm', 'setuptools', 'wheel', 'packaging', 'sympy',
 'networkx', 'jinja2', 'markupsafe', 'filelock', 'fsspec', 'typing-extensions', 'mpmath',
 'regex', 'requests', 'charset-normalizer', 'idna', 'urllib3', 'certifi', 'colorama'})
MODEL_HASHES = {
 'medium':'345ae4da62f9b3d59415adc60127b97c714f32e89e936602e85993674d08dcb1',
 'large-v3':'e5b1a55b89c1367dacf97e3e19bfd829a01529dbfdeefa8caeb59b3f1b81dadb',
 'large-v3-turbo':'aff26ae408abcba5fbf8813c21e62b0941638c5f6eebfb145be0c9839262a19a'}
MODEL_NAMES = frozenset(MODEL_HASHES)
HOSTS = frozenset({'pypi.org', 'files.pythonhosted.org', 'openaipublic.azureedge.net'})
SHA = re.compile(r'^[a-f0-9]{64}$')
VERSION = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.!+_-]{0,79}$')
MAX_ARTIFACT = 8 * 1024**3
MAX_TOTAL = 24 * 1024**3

class Blocked(RuntimeError):
    pass

def canonical_name(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}', value):
        raise Blocked('Invalid package name')
    return re.sub(r'[-_.]+', '-', value).lower()

def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf8')

def sha_file(file):
    h = hashlib.sha256()
    with open(file, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()

def within(root, path):
    try:
        Path(path).absolute().relative_to(Path(root).absolute())
        return True
    except ValueError:
        return False

def checked(path, kind=None):
    """Check every existing component; no symlink/junction/alias/hardlinked leaf.
    Trusted local filesystem is assumed; this is not a race-proof OS sandbox.
    """
    p = Path(path).absolute()
    for item in [*reversed(p.parents), p]:
        st = item.lstat()
        if item.is_symlink() or getattr(item, 'is_junction', lambda: False)():
            raise Blocked('Link/junction rejected: ' + str(item))
        if item.resolve() != item.absolute():
            raise Blocked('Canonical alias rejected: ' + str(item))
        if item.is_file() and st.st_nlink != 1:
            raise Blocked('Hardlink rejected: ' + str(item))
    if kind == 'file' and not p.is_file() or kind == 'dir' and not p.is_dir():
        raise Blocked('Unexpected file type: ' + str(p))
    if not p.is_file() and not p.is_dir():
        raise Blocked('Special file rejected')
    return p

def new_dir(parent, name):
    checked(parent, 'dir')
    if not re.fullmatch(r'[A-Za-z0-9_-]+', name):
        raise Blocked('Unsafe directory name')
    out = Path(parent) / name
    out.mkdir(exist_ok=False)
    return checked(out, 'dir')

def write_new(file, obj):
    checked(Path(file).parent, 'dir')
    with open(file, 'xb') as f:
        f.write(canonical_json(obj))
        f.flush()
        os.fsync(f.fileno())

def safe_url(url, hosts=HOSTS):
    x = urllib.parse.urlsplit(url)
    if x.scheme != 'https' or x.hostname not in hosts or x.username or x.password or x.port not in (None,443) or x.fragment or x.query:
        raise Blocked('Only exact approved HTTPS hosts, no credentials/query/fragment')
    if any(c in url for c in '\r\n\\'):
        raise Blocked('Unsafe URL')
    return url

class CheckedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        safe_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def response(url):
    safe_url(url)
    # No inherited proxy credentials/config. HTTPS uses system trust verification.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), CheckedRedirect())
    return opener.open(urllib.request.Request(url, headers={'User-Agent': 'MCP-Whisper-Maintenance-Candidate/1'}), timeout=30)

def read_json_url(url):
    with response(url) as r:
        raw = r.read(2 * 1024**2 + 1)
    if len(raw) > 2 * 1024**2:
        raise Blocked('Metadata exceeds limit')
    return json.loads(raw)

def normalize_artifact(item):
    if not isinstance(item,dict) or set(item) != {'kind','name','version','filename','url','sha256','bytes'}:
        raise Blocked('Exact artifact schema required')
    a = dict(item)
    if a['kind'] not in ('wheel','sdist','model') or not isinstance(a['sha256'],str) or not SHA.fullmatch(a['sha256']):
        raise Blocked('Invalid kind/hash')
    if type(a['bytes']) is not int or not 0 < a['bytes'] <= MAX_ARTIFACT:
        raise Blocked('Explicit positive size required')
    if not isinstance(a['filename'],str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.+!-]{0,200}', a['filename']):
        raise Blocked('Unsafe filename')
    if not isinstance(a['version'],str) or not VERSION.fullmatch(a['version']):
        raise Blocked('Exact version required')
    safe_url(a['url'])
    if urllib.parse.unquote(urllib.parse.urlsplit(a['url']).path.split('/')[-1]) != a['filename']:
        raise Blocked('URL filename differs')
    if a['kind'] == 'model':
        if a['name'] not in MODEL_NAMES or a['filename'] != a['name']+'.pt' or urllib.parse.urlsplit(a['url']).hostname != 'openaipublic.azureedge.net':
            raise Blocked('Unknown model/source')
        if a['sha256'] != a['url'].split('/')[-2] or a['sha256'] != MODEL_HASHES[a['name']]:
            raise Blocked('Model hash not in official registry URL')
        if a['version'] != '20250625':
            raise Blocked('Model registry must match reviewed engine')
    else:
        a['name'] = canonical_name(a['name'])
        if a['name'] not in ALLOWED_PACKAGES or urllib.parse.urlsplit(a['url']).hostname != 'files.pythonhosted.org':
            raise Blocked('Package/source outside maintenance scope')
        if a['kind']=='wheel' and not a['filename'].endswith('.whl') or a['kind']=='sdist' and not a['filename'].endswith('.tar.gz'):
            raise Blocked('Wrong artifact extension')
        # Worker rejects other Whisper versions; do not silently remove its guard.
        if a['name']=='openai-whisper' and a['version']!='20250625':
            raise Blocked('Different Whisper engine needs compatibility review first')
    return a

def tree_manifest(root):
    root=checked(root,'dir'); records=[]
    for current, dirs, files in os.walk(root, followlinks=False):
        for name in dirs:
            checked(Path(current)/name,'dir')
        for name in files:
            p=checked(Path(current)/name,'file')
            records.append({'path':p.relative_to(root).as_posix(),'bytes':p.stat().st_size,'sha256':sha_file(p)})
    records.sort(key=lambda x:x['path'])
    return {'files':records,'bytes':sum(x['bytes'] for x in records),'sha256':hashlib.sha256(canonical_json(records)).hexdigest()}

def inventory(roots):
    names={}
    for root in roots:
        root=checked(root,'dir')
        for d in metadata.distributions(path=[str(root)]):
            name=canonical_name(d.metadata['Name'])
            if name in names:
                raise Blocked('Duplicate installed distribution: '+name)
            names[name]=d.version
    return names

def packaging_api():
    # Existing packaging only; never install a missing validator implicitly.
    try:
        import packaging
        from packaging.tags import sys_tags
        from packaging.utils import parse_wheel_filename
        from packaging.version import Version
        from packaging.specifiers import SpecifierSet
        from packaging.requirements import Requirement
        from packaging.markers import default_environment
    except ImportError as error:
        raise Blocked('Existing packaging validator required; no automatic installation') from error
    return packaging,sys_tags,parse_wheel_filename,Version,SpecifierSet,Requirement,default_environment

def runtime_profile():
    packaging,tags,_,_,_,_,environment=packaging_api()
    supported=sorted(str(t) for t in tags())
    return {'interpreter':str(Path(sys.executable).resolve()),'python':sys.version,
        'packaging':packaging.__version__,'installPrefix':str(Path(sys.prefix).resolve()),'markerEnvironment':environment(),
        'supportedTagsSha256':hashlib.sha256(canonical_json(supported)).hexdigest()}

def dependency_check(env, wheel_infos):
    """Offline closure against installed base metadata plus exact approved wheel overlay.
    No resolver/download, and no inference that installed optional extras were requested.
    """
    _,_,_,Version,Specifiers,Requirement,environment=packaging_api()
    future={}
    for e in env:
        for d in metadata.distributions(path=[e['root']]):
            name=canonical_name(d.metadata['Name'])
            if name in future:raise Blocked('Duplicate dependency metadata: '+name)
            future[name]={'name':name,'version':d.version,'requires':d.requires or [],
                'requiresPython':d.metadata.get('Requires-Python'),'providesExtras':d.metadata.get_all('Provides-Extra',[])}
    for info in wheel_infos:future[info['name']]=info
    extras={name:set() for name in future};checks=[]
    try:
        # Extras can activate further edges, so compute a bounded monotone closure.
        for iteration in range(101):
            changed=False;checks=[]
            for name,info in sorted(future.items()):
                Version(info['version'])
                if info.get('requiresPython') and not Specifiers(info['requiresPython']).contains(environment()['python_full_version'],prereleases=True):
                    raise Blocked('Dependency Requires-Python incompatible: '+name)
                for raw in info['requires']:
                    req=Requirement(raw)
                    active=not req.marker or any(req.marker.evaluate({**environment(),'extra':extra}) for extra in ['',*sorted(extras[name])])
                    if not active:continue
                    if req.url:raise Blocked('Direct URL dependency requires separate review: '+name)
                    dep=canonical_name(req.name)
                    if dep not in future:raise Blocked('Missing explicit dependency artifact or installed package: '+name+' -> '+str(req))
                    if req.specifier and not req.specifier.contains(Version(future[dep]['version']),prereleases=True):
                        raise Blocked('Dependency version conflict: '+name+' -> '+str(req)+'; planned '+future[dep]['version'])
                    checks.append({'from':name,'requirement':str(req),'resolvedVersion':future[dep]['version']})
                    if len(checks)>50000:raise Blocked('Dependency edge limit')
                    requested={canonical_name(x) for x in req.extras}
                    provided={canonical_name(x) for x in future[dep].get('providesExtras',[])}
                    if not requested<=provided:raise Blocked('Dependency requests undeclared extra: '+str(req))
                    new=requested-extras[dep]
                    if new:extras[dep].update(new);changed=True
            if not changed:break
        else:raise Blocked('Dependency extras closure limit')
    except Blocked:raise
    except Exception as error:raise Blocked('Malformed or unsupported dependency metadata: '+str(error)) from error
    return {'installedExtrasAssumed':False,'automaticResolution':False,'networkPerformed':False,
        'versions':{n:x['version'] for n,x in sorted(future.items())},'checks':checks,
        'requestedExtras':{n:sorted(x) for n,x in extras.items() if x},'runtimeProfile':runtime_profile()}

def plan(artifacts, env_roots, models_root, workspace, now=None):
    """Offline plan. Paths are host configuration, NEVER raw MCP caller inputs."""
    if not artifacts or len(artifacts)>30:
        raise Blocked('Bounded explicit artifact list required')
    artifacts=[normalize_artifact(x) for x in artifacts]
    if len({a['filename'].lower() for a in artifacts})!=len(artifacts) or len({(a['kind']=='model',a['name']) for a in artifacts})!=len(artifacts):
        raise Blocked('Duplicate artifact/package')
    if sum(a['bytes'] for a in artifacts)>MAX_TOTAL:
        raise Blocked('Download budget exceeded')
    root=checked(workspace,'dir'); models=checked(models_root,'dir')
    env=[checked(p,'dir') for p in env_roots]
    if within(root,models) or within(models,root):
        raise Blocked('Workspace and models root must be separated')
    if not env or len(set(env))!=len(env) or any(within(a,b) for a in env for b in env if a!=b):
        raise Blocked('Environment roots must be distinct/non-nested')
    if any(within(p,root) or within(root,p) or within(p,models) or within(models,p) for p in env):
        raise Blocked('Maintenance workspace/model/environment must be separated')
    snapshots=[{'root':str(p),'manifest':tree_manifest(p)} for p in env]
    existing={}
    for a in artifacts:
        if a['kind']=='model':
            target=models/a['filename']
            if target.exists():
                checked(target,'file'); existing[a['name']]={'sha256':sha_file(target),'bytes':target.stat().st_size}
            else: existing[a['name']]=None
    t=now if now is not None else time.time()
    p={'schema':1,'runtimeProfile':runtime_profile(),'createdAt':t,'expiresAt':t+1800,'nonce':str(uuid.uuid4()),'artifacts':artifacts,
       'env':snapshots,'installed':inventory(env),'modelsRoot':str(models),'modelBaseline':existing,'workspace':str(root),
       'network':'stage only; HTTPS allowlist. Offline pip is not an OS network sandbox.',
       'build':'sdist build executes publisher backend; separate approval and environment snapshot mandatory',
       'engineCompatibility':'Whisper 20250625 only; other engine version requires separate review',
       'rollback':'full approved environment roots/model backup; originals retained, no physical deletion',
       'authority':'candidate plan only; must be gated by local approval/controller before any stage/build/apply'}
    return {'plan':p,'digest':hashlib.sha256(canonical_json(p)).hexdigest()}

def validate_plan(envelope, now=None, check_env=True):
    p=envelope['plan']
    if hashlib.sha256(canonical_json(p)).hexdigest()!=envelope['digest']:
        raise Blocked('Plan digest mismatch')
    if p.get('runtimeProfile')!=runtime_profile():raise Blocked('Runtime/ABI validator changed since planning')
    if (time.time() if now is None else now)>p['expiresAt']:
        raise Blocked('Plan expired; prepare/reapprove new plan')
    checked(p['workspace'],'dir'); checked(p['modelsRoot'],'dir')
    for a in p['artifacts']: normalize_artifact(a)
    if check_env:
        for e in p['env']:
            if tree_manifest(e['root'])!=e['manifest']:
                raise Blocked('Environment changed since planning')
    for name,baseline in p['modelBaseline'].items():
        target=Path(p['modelsRoot'])/(name+'.pt')
        actual=None
        if target.exists():
            checked(target,'file');actual={'sha256':sha_file(target),'bytes':target.stat().st_size}
        if actual!=baseline:raise Blocked('Model changed since planning')
    return p

def verify_pypi(a, fetch=read_json_url):
    if a['kind']=='model': return
    meta=fetch('https://pypi.org/pypi/'+a['name']+'/'+a['version']+'/json')
    good=[x for x in meta['urls'] if x['filename']==a['filename'] and x['url']==a['url'] and
          x['size']==a['bytes'] and x['digests']['sha256']==a['sha256'] and not x.get('yanked',False) and
          x['packagetype']==('bdist_wheel' if a['kind']=='wheel' else 'sdist')]
    if len(good)!=1:raise Blocked('Artifact not supported by exact official PyPI metadata')

def download(a, directory, open_response=response):
    directory=checked(directory,'dir'); target=directory/a['filename']; part=directory/(a['filename']+'.part')
    if target.exists() or part.exists():raise Blocked('No download overwrite/resume')
    total=0; h=hashlib.sha256(); started=time.monotonic()
    with open_response(a['url']) as r,open(part,'xb') as out:
        length=r.headers.get('Content-Length')
        if length is not None and int(length)!=a['bytes']:raise Blocked('HTTP size differs')
        while True:
            if time.monotonic()-started>3600:raise Blocked('Download deadline exceeded')
            block=r.read(1024*1024)
            if not block:break
            total+=len(block)
            if total>a['bytes']:raise Blocked('Download exceeded approved bytes')
            h.update(block);out.write(block)
        out.flush();os.fsync(out.fileno())
    if total!=a['bytes'] or h.hexdigest()!=a['sha256']:raise Blocked('Download length/hash mismatch; .part retained')
    # Directory is a new private UUID run under trusted local filesystem.
    if target.exists():raise Blocked('Destination appeared')
    part.rename(target)
    return {'file':str(target),'sha256':a['sha256'],'bytes':total}

def stage(envelope, run, fetch=read_json_url, open_response=response):
    p=validate_plan(envelope); run=checked(run,'dir')
    if Path(run).parent!=Path(p['workspace']):raise Blocked('Run outside approved workspace')
    marker=run/'stage-attempt.json';write_new(marker,{'digest':envelope['digest'],'at':time.time()})
    target=new_dir(run,'downloads'); results=[]
    required=sum(a['bytes'] for a in p['artifacts'])
    if shutil.disk_usage(run).free<required+512*1024**2:raise Blocked('Insufficient disk for staged bytes')
    for a in p['artifacts']:
        if a['kind']=='model' and p['modelBaseline'][a['name']] and p['modelBaseline'][a['name']]['sha256']==a['sha256']:
            results.append({'name':a['name'],'reusedLocal':True});continue
        verify_pypi(a,fetch)
        results.append(download(a,target,open_response))
    write_new(run/'stage-result.json',{'digest':envelope['digest'],'artifacts':results,'completedAt':time.time()})
    return results

def check_record_scope(env):
    for e in env:
        for d in metadata.distributions(path=[e['root']]):
            import csv
            record=d.read_text('RECORD')
            if record is None:raise Blocked('Installed distribution lacks RECORD: '+str(d.metadata['Name']))
            for row in csv.reader(record.splitlines()):
                if not row or not row[0]:raise Blocked('Malformed installed RECORD')
                target=Path(d.locate_file(row[0])).resolve()
                if not any(within(x['root'],target) for x in env):
                    raise Blocked('Installed RECORD outside snapshotted roots: '+str(target))

def copy_tree_checked(source,dest):
    source=checked(source,'dir');checked(Path(dest).parent,'dir');Path(dest).mkdir(exist_ok=False)
    for current,dirs,files in os.walk(source,followlinks=False):
        rel=Path(current).relative_to(source);out=Path(dest)/rel
        for name in dirs:
            checked(Path(current)/name,'dir');(out/name).mkdir(exist_ok=False)
        for name in files:
            src=checked(Path(current)/name,'file');dst=out/name
            with open(src,'rb') as inp,open(dst,'xb') as target:shutil.copyfileobj(inp,target,1024*1024)
            shutil.copystat(src,dst,follow_symlinks=False)

def snapshot_env(p, run):
    check_record_scope(p['env'])
    required=2*sum(e['manifest']['bytes'] for e in p['env'])+1024**3
    if shutil.disk_usage(run).free<required:raise Blocked('Insufficient disk for full backup plus retained failed environment')
    backup=new_dir(run,'environment-backup-'+str(uuid.uuid4()));entries=[]
    for i,e in enumerate(p['env']):
        if tree_manifest(e['root'])!=e['manifest']:raise Blocked('Environment changed before snapshot')
        target=backup/str(i);copy_tree_checked(e['root'],target)
        if tree_manifest(target)!=e['manifest'] or tree_manifest(e['root'])!=e['manifest']:raise Blocked('Snapshot verification failed')
        entries.append({'root':e['root'],'backup':str(target),'manifest':e['manifest']})
    write_new(backup/'receipt.json',{'roots':entries,'createdAt':time.time()})
    return entries

def restore_env(entries,run):
    """Retain current roots instead of deletion. Failure returns recovery evidence, never hides partial state."""
    quarantine=new_dir(run,'retired-environment-'+str(uuid.uuid4()));progress=[]
    for i,e in enumerate(entries):
        source=checked(e['backup'],'dir'); root=Path(e['root']); checked(root,'dir')
        if tree_manifest(source)!=e['manifest']:raise Blocked('Backup damaged; restoration blocked')
        replacement=root.parent/('mcp-restore-'+str(uuid.uuid4()))
        copy_tree_checked(source,replacement)
        if tree_manifest(replacement)!=e['manifest']:raise Blocked('Restoration copy invalid')
        retired=quarantine/str(i)
        # Same-volume rename required; never fallback to destructive cross-volume operations.
        root.rename(retired)
        try:replacement.rename(root)
        except BaseException:
            retired.rename(root);raise
        if tree_manifest(root)!=e['manifest']:raise Blocked('Restored root mismatch')
        progress.append({'root':str(root),'retired':str(retired),'restored':True})
        write_new(quarantine/('restored-'+str(i)+'.json'),progress[-1])
    return progress

def verify_wheel(file,name,version):
    file=checked(file,'file')
    with zipfile.ZipFile(file) as z:
        if len(z.infolist())>50000 or sum(x.file_size for x in z.infolist())>16*1024**3:raise Blocked('Wheel expansion limit')
        names=z.namelist()
        if len(names)!=len({n.casefold() for n in names}):raise Blocked('Duplicate/case-colliding wheel member')
        for x in z.infolist():
            if '\\' in x.filename or x.filename.startswith('/') or any(a in ('..','') for a in x.filename.rstrip('/').split('/')) or ':' in x.filename or (x.external_attr>>16)&0o170000==0o120000:
                raise Blocked('Unsafe wheel path/link')
            parts=x.filename.rstrip('/').split('/')
            if parts[0].endswith('.data') and (len(parts)<2 or parts[1] not in ('purelib','platlib','scripts')):
                raise Blocked('Wheel data outside snapshotted roots requires separate review')
            if x.filename.lower().endswith('.pth'):raise Blocked('Executable path hook requires separate review')
        infos=[n for n in names if n.endswith('.dist-info/METADATA')]
        if len(infos)!=1:raise Blocked('Wheel must have single metadata')
        from email.parser import BytesParser
        if z.getinfo(infos[0]).file_size>2*1024**2:raise Blocked('Wheel METADATA limit')
        m=BytesParser().parsebytes(z.read(infos[0]))
        if len(m.get_all('Name',[]))!=1 or len(m.get_all('Version',[]))!=1 or len(m.get_all('Requires-Python',[]))>1:raise Blocked('Missing/duplicate wheel identity or Requires-Python')
        info_root=infos[0].split('/')[0]
        if any(n.split('/')[0].endswith('.dist-info') and n.split('/')[0]!=info_root for n in names):raise Blocked('Unexpected additional dist-info root')
        if any(n.split('/')[0].endswith('.data') and n.split('/')[0]!=info_root[:-10]+'.data' for n in names):raise Blocked('Wheel data root identity mismatch')
        if canonical_name(m['Name'])!=canonical_name(name) or m['Version']!=version:raise Blocked('Wheel identity mismatch')
        _,sys_tags,parse_filename,Version,Specifiers,_,environment=packaging_api()
        try:
            parsed_name,parsed_version,_,filename_tags=parse_filename(file.name)
            if canonical_name(parsed_name)!=canonical_name(name) or parsed_version!=Version(version):raise Blocked('Wheel filename identity mismatch')
            if infos[0].split('/')[0] != file.name.rsplit('-',3)[0]+'.dist-info':
                # Optional build tag is not part of dist-info directory identity.
                expected={canonical_name(name).replace('-','_')+'-'+version+'.dist-info'}
                if infos[0].split('/')[0] not in expected:raise Blocked('Wheel dist-info identity mismatch')
            supported=set(sys_tags())
            if not filename_tags & supported:raise Blocked('Wheel ABI/platform tags incompatible with this interpreter')
            wheel_path=infos[0].rsplit('/',1)[0]+'/WHEEL'
            if wheel_path not in names:raise Blocked('Wheel WHEEL metadata missing')
            if z.getinfo(wheel_path).file_size>65536:raise Blocked('Wheel WHEEL metadata limit')
            wm=BytesParser().parsebytes(z.read(wheel_path))
            if wm.get_all('Wheel-Version')!=['1.0']:raise Blocked('Unsupported or duplicate Wheel-Version')
            from packaging.tags import parse_tag
            declared=set()
            for value in wm.get_all('Tag',[]):declared.update(parse_tag(value))
            if declared!=filename_tags:raise Blocked('Wheel filename/WHEEL tags differ')
            rp=m.get('Requires-Python')
            if rp and not Specifiers(rp).contains(environment()['python_full_version'],prereleases=True):raise Blocked('Wheel Requires-Python incompatible')
        except Blocked:raise
        except Exception as error:raise Blocked('Invalid wheel compatibility metadata: '+str(error)) from error
        return {'name':canonical_name(m['Name']),'version':m['Version'],'requires':m.get_all('Requires-Dist',[]),
            'requiresPython':rp,'providesExtras':m.get_all('Provides-Extra',[]),'tags':sorted(str(t) for t in filename_tags)}

def offline_env():
    # Isolation of pip settings, NOT a firewall/OS sandbox for publisher code.
    env=dict(os.environ)
    for k in list(env):
        if k.startswith(('PIP_','PYTHON')) or k.lower().endswith('_proxy'):env.pop(k,None)
    env.update(PIP_CONFIG_FILE=os.devnull,PIP_NO_INDEX='1',PIP_DISABLE_PIP_VERSION_CHECK='1',PIP_NO_INPUT='1',PYTHONDONTWRITEBYTECODE='1')
    return env

def validate_install_destination(env):
    # Query the actual installed pip scheme, not only sysconfig's approximation.
    # Wheel inspection separately rejects .data destinations other than libraries/scripts.
    from pip._internal.locations import get_scheme
    scheme=get_scheme('mcp-maintenance-review',user=False,prefix=sys.prefix)
    approved={checked(e['root'],'dir') for e in env}
    actual={Path(getattr(scheme,k)).resolve() for k in ('purelib','platlib','scripts')}
    if actual!=approved:raise Blocked('Actual pip installation scheme differs from retained environment roots')
    return {'prefix':str(Path(sys.prefix).resolve()),'user':False,
            'destinations':{k:str(Path(getattr(scheme,k)).resolve()) for k in ('purelib','platlib','scripts')}}


def run_pip(args,log,timeout=3600):
    log=Path(log);checked(log.parent,'dir')
    scratch=new_dir(log.parent,'pip-work-'+log.stem)
    env=offline_env();env.update(TMP=str(scratch),TEMP=str(scratch),TMPDIR=str(scratch))
    # Each invocation has its own retained working directory. These application
    # controls are not a sandbox for publisher code or an OS network firewall.
    with open(log,'xb') as out:
        try:
            proc=subprocess.run([sys.executable,'-I','-B','-m','pip','--isolated','--disable-pip-version-check','--no-input',*args],
                 stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,env=env,cwd=scratch,shell=False,timeout=timeout)
        except subprocess.TimeoutExpired as error:
            # subprocess.run terminates/waits for its direct child, NOT a proven
            # complete descendant tree. Never swap/restore roots under live code.
            write_new(log.parent/('recovery-required-'+str(uuid.uuid4())+'.json'),
                      {'reason':'pip timeout; descendant quiescence unproven','log':str(log),'automaticRestoreAllowed':False})
            raise RecoveryRequired('pip timeout: descendants unverified; retain transaction and require recovery review') from error
    if proc.returncode:raise Blocked('Offline pip failed; see retained '+str(log))

def inspect_sdist(file):
    import tarfile
    import tomllib
    with tarfile.open(checked(file,'file'),'r:gz') as archive:
        members=archive.getmembers()
        if len(members)>50000 or sum(m.size for m in members)>2*1024**3:
            raise Blocked('Source archive exceeds extraction limits')
        names=set()
        for member in members:
            parts=member.name.rstrip('/').split('/')
            if member.name in names or member.name.startswith('/') or any(x in ('..','') for x in parts) or '\\' in member.name or ':' in member.name or not (member.isfile() or member.isdir()):
                raise Blocked('Unsafe source archive member/link')
            names.add(member.name)
        projects=[m for m in members if len(m.name.split('/'))==2 and m.name.endswith('/pyproject.toml')]
        if len(projects)!=1 or projects[0].size>100000:
            raise Blocked('Bounded pyproject required')
        project=tomllib.loads(archive.extractfile(projects[0]).read().decode('utf8'))
        build=project.get('build-system',{})
        if build.get('build-backend')!='setuptools.build_meta' or 'backend-path' in build:
            raise Blocked('Unreviewed source build backend')
        return {'backend':build['build-backend'],'requires':build.get('requires',[]),
                'warning':'Publisher build code executes; no OS network/filesystem isolation claimed.'}

class RecoveryRequired(Blocked):
    recoveryRequired=True


def retained_context(p,run):
    """Uses retained original filesystem objects, never legacy content-only copies.
    Calling authority still belongs to the external phase approval/controller.
    """
    import importlib.util
    source=checked(Path(__file__).with_name('maintenance_recovery.py'),'file')
    spec=importlib.util.spec_from_file_location('candidate_retained_recovery',source)
    recovery=importlib.util.module_from_spec(spec);spec.loader.exec_module(recovery)
    security=recovery.WindowsSecurity() if os.name=='nt' else recovery.PosixTestSecurity()
    return recovery,security


def retained_begin(p,run):
    check_record_scope(p['env'])
    for e in p['env']:
        if tree_manifest(e['root'])!=e['manifest']:raise Blocked('Environment drift before retained-original transaction')
    recovery,security=retained_context(p,run)
    try:tx=recovery.begin([e['root'] for e in p['env']],run,security)
    except recovery.RecoveryBlocked as error:
        if getattr(error,'recoveryRequired',False):raise RecoveryRequired(str(error)) from error
        raise Blocked(str(error)) from error
    return recovery,security,tx


def retained_restore(recovery,security,tx,run,expected_post=None):
    try:return recovery.rollback(tx,run,security,expected_post)
    except BaseException as error:
        marker=Path(run)/('recovery-required-'+str(uuid.uuid4())+'.json')
        write_new(marker,{'transactionId':tx['id'],'error':str(error),'activeEnvironmentMayBeIncomplete':True})
        raise RecoveryRequired('Retained-original restoration incomplete; no ASR/pip until explicit recovery review: '+str(error)) from error


def build_sdist(envelope,run,runner=run_pip):
    p=validate_plan(envelope);run=checked(run,'dir')
    if run.parent!=Path(p['workspace']):raise Blocked('Wrong run root')
    sources=[a for a in p['artifacts'] if a['kind']=='sdist']
    if len(sources)!=1 or sources[0]['name']!='openai-whisper':raise Blocked('Only explicit reviewed Whisper sdist build supported')
    a=sources[0];src=checked(run/'downloads'/a['filename'],'file')
    if sha_file(src)!=a['sha256']:raise Blocked('Source changed')
    source_review=inspect_sdist(src)
    # Build-system inspection must be reviewed by operator before authorizing this separate operation.
    write_new(run/'build-attempt.json',{'digest':envelope['digest'],'executesPublisherBackend':True,'sourceReview':source_review})
    if runner is run_pip:validate_install_destination(p['env'])
    recovery,security,tx=retained_begin(p,run)
    out=None
    try:
        out=new_dir(run,'built-wheels')
        runner(['wheel','--no-index','--no-deps','--no-build-isolation','--no-cache-dir','--wheel-dir',str(out),str(src)],run/'build.log')
        wheels=list(out.glob('*.whl'))
        if len(wheels)!=1:raise Blocked('Expected exactly one built wheel')
        info=verify_wheel(wheels[0],a['name'],a['version'])
        artifact={'file':str(wheels[0]),'sha256':sha_file(wheels[0]),'bytes':wheels[0].stat().st_size,**info}
    except RecoveryRequired:
        # Unknown descendant activity: retain originals and journal, do not race a restore.
        raise
    except BaseException:
        retained_restore(recovery,security,tx,run)
        raise
    else:
        retained_restore(recovery,security,tx,run)
    artifact['recovery']={'method':'retained-original-v1','transactionId':tx['id'],'originalsRestored':True}
    write_new(run/'build-result.json',artifact)
    return artifact

def install_review(envelope,run,wheels):
    """Read-only preflight of staged/built wheels. This is not a permission grant."""
    p=validate_plan(envelope);run=checked(run,'dir')
    if run.parent!=Path(p['workspace']) or not wheels or len(wheels)>30:raise Blocked('Wrong apply scope')
    if len({canonical_name(w['name']) for w in wheels})!=len(wheels):raise Blocked('Duplicate install wheel package')
    approved={a['name']:a['version'] for a in p['artifacts'] if a['kind']!='model'}
    paths=[];wheel_infos=[]
    for w in wheels:
        file=checked(w['file'],'file')
        if not within(run,file) or sha_file(file)!=w['sha256'] or approved.get(canonical_name(w['name']))!=w['version']:
            raise Blocked('Wheel outside approved plan/run or changed')
        if file.parent == run/'downloads':
            matches=[a for a in p['artifacts'] if a['kind']=='wheel' and a['filename']==file.name and a['sha256']==w['sha256']]
            if len(matches)!=1:raise Blocked('Wheel not bound to approved stage artifact')
        elif file.parent == run/'built-wheels':
            receipt=json.loads(checked(run/'build-result.json','file').read_text())
            if receipt['file']!=str(file) or receipt['sha256']!=w['sha256'] or receipt['name']!=canonical_name(w['name']) or receipt['version']!=w['version']:
                raise Blocked('Built wheel differs from retained build receipt')
        else:raise Blocked('Unknown wheel provenance')
        wheel_infos.append(verify_wheel(file,w['name'],w['version']));paths.append(str(file))
    dependencies=dependency_check(p['env'],wheel_infos)
    operation={'phase':'apply','runId':run.name,'planDigest':envelope['digest'],'expiresAt':p['expiresAt'],
        'wheels':[{'file':str(checked(w['file'],'file')),'sha256':w['sha256'],'name':canonical_name(w['name']),'version':w['version']} for w in wheels],
        'environmentRoots':[e['root'] for e in p['env']],'outputRoot':str(run),
        'dependencies':dependencies,'rights':{'network':False,'publisherCodeExecution':True,
            'packageMutation':True,'retainedOriginalRecovery':True,'modelActivation':False,'sourceMutation':False}}
    return {'operation':operation,'digest':hashlib.sha256(canonical_json(operation)).hexdigest()}

def prepare_install_review(envelope,run,wheels,*,receipt_file=None):
    review=install_review(envelope,run,wheels)
    target=Path(receipt_file) if receipt_file else Path(run)/'install-review.json'
    if target.parent!=Path(run):raise Blocked('Install review must be in this run')
    write_new(target,review)
    return review

def apply_wheels(envelope,run,wheels,runner=run_pip,*,review_digest=None,review_file=None):
    """Digest is required but is NOT human approval. An external verified controller
    must obtain fresh phase-specific consent; MCP still refuses this phase entirely.
    """
    review=install_review(envelope,run,wheels)
    if not isinstance(review_digest,str) or review_digest!=review['digest']:raise Blocked('Exact fresh install-review digest required')
    target=Path(review_file) if review_file else Path(run)/'install-review.json'
    if target.parent!=Path(run):raise Blocked('Install review must be in this run')
    saved=json.loads(checked(target,'file').read_text())
    if saved!=review:raise Blocked('Saved install review differs; prepare/reapprove new phase')
    p=envelope['plan'];run=checked(run,'dir');dependencies=review['operation']['dependencies']
    paths=[w['file'] for w in review['operation']['wheels']]
    write_new(run/'dependency-check.json',dependencies)
    write_new(run/'apply-attempt.json',{'digest':envelope['digest'],'installReviewDigest':review_digest,'wheels':wheels})
    if runner is run_pip:validate_install_destination(p['env'])
    recovery,security,tx=retained_begin(p,run)
    try:
        runner(['install','--prefix',str(Path(sys.prefix).resolve()),'--no-user','--no-index','--no-deps','--no-compile','--no-cache-dir','--force-reinstall',*paths],run/'install.log')
        runner(['check'],run/'pip-check.log')
        installed=inventory([e['root'] for e in p['env']])
        wanted={canonical_name(w['name']):w['version'] for w in wheels}
        if any(installed.get(k)!=v for k,v in wanted.items()):raise Blocked('Post-install versions mismatch')
        baseline=dict(p['installed']);baseline.update(wanted)
        if installed!=baseline:raise Blocked('Unexpected distribution changes')
        post=recovery.post_snapshot(tx,run,security)
        result={'installed':wanted,'recovery':{'method':'retained-original-v1','transaction':tx,'post':post},
            'postManifests':[{'root':e['root'],'manifest':tree_manifest(e['root'])} for e in p['env']]}
        write_new(run/'apply-result.json',result)
        return result
    except RecoveryRequired:
        raise
    except BaseException as ex:
        progress=retained_restore(recovery,security,tx,run)
        write_new(run/'apply-failure-restored.json',{'reason':str(ex),'method':'retained-original-v1','recovery':progress})
        raise

def activate_model(envelope,run,name):
    p=validate_plan(envelope);run=checked(run,'dir')
    if run.parent!=Path(p['workspace']):raise Blocked('Wrong run scope')
    matches=[a for a in p['artifacts'] if a['kind']=='model' and a['name']==name]
    if len(matches)!=1:raise Blocked('Unplanned model')
    a=matches[0];target=Path(p['modelsRoot'])/a['filename']
    if p['modelBaseline'][name] and p['modelBaseline'][name]['sha256']==a['sha256']:
        return {'reusedLocal':True,'file':str(target),'sha256':a['sha256']}
    src=checked(run/'downloads'/a['filename'],'file')
    if sha_file(src)!=a['sha256'] or src.stat().st_size!=a['bytes']:raise Blocked('Staged model changed')
    write_new(run/'model-apply-attempt.json',{'digest':envelope['digest'],'name':name})
    backup=new_dir(run,'model-backup');old=None
    if target.exists():
        checked(target,'file');old=backup/a['filename']
        with open(target,'rb') as f,open(old,'xb') as g:shutil.copyfileobj(f,g,1024*1024)
        if sha_file(old)!=p['modelBaseline'][name]['sha256']:raise Blocked('Model backup mismatch')
    temp=target.parent/('maintenance-'+str(uuid.uuid4())+'.part')
    with open(src,'rb') as f,open(temp,'xb') as g:shutil.copyfileobj(f,g,1024*1024)
    if sha_file(temp)!=a['sha256']:raise Blocked('Model activation copy mismatch')
    if target.exists():
        # Retire original atomically within its directory before publishing new model.
        retired=target.parent/('retired-'+str(uuid.uuid4())+'-'+a['filename'])
        target.rename(retired)
    else:retired=None
    try:
        temp.rename(target)
        if sha_file(target)!=a['sha256']:raise Blocked('Published model mismatch')
    except BaseException:
        if target.exists():target.rename(backup/('failed-'+a['filename']))
        if retired is not None:retired.rename(target)
        raise
    result={'file':str(target),'sha256':a['sha256'],'backup':str(old) if old else None,'retiredOriginal':str(retired) if retired else None}
    write_new(run/'model-apply-result.json',result);return result

def rollback_environment(run):
    run=checked(run,'dir');receipt=json.loads(checked(run/'apply-result.json','file').read_text())
    r=receipt.get('recovery',{})
    if r.get('method')!='retained-original-v1':raise Blocked('Legacy content-only receipt is not authorized for this rollback')
    for e in receipt['postManifests']:
        if tree_manifest(e['root'])!=e['manifest']:raise Blocked('Environment changed after apply; no blind rollback')
    recovery,security=retained_context(None,run)
    # Validate original objects, owner/group/DACL and active post-state before consuming rollback.
    try:
        recovery.validate_receipt(r['transaction'],run)
    except recovery.RecoveryBlocked as error:raise Blocked(str(error)) from error
    write_new(run/'rollback-attempt.json',{'at':time.time(),'method':'retained-original-v1'})
    progress=retained_restore(recovery,security,r['transaction'],run,r['post'])
    write_new(run/'rollback-result.json',{'restored':progress,'method':'retained-original-v1'});return progress


def rollback_model(envelope,run,name):
    p=envelope['plan'];run=checked(run,'dir')
    if run.parent!=Path(p['workspace']) or name not in MODEL_NAMES:
        raise Blocked('Unexpected rollback scope')
    # Rollback may be needed after plan expiry, but still requires a separate fresh approval.
    if hashlib.sha256(canonical_json(p)).hexdigest()!=envelope['digest']:
        raise Blocked('Rollback plan digest mismatch')
    receipt=json.loads(checked(run/'model-apply-result.json','file').read_text())
    target=Path(p['modelsRoot'])/(name+'.pt');checked(target,'file')
    if receipt['file']!=str(target) or sha_file(target)!=receipt['sha256']:
        raise Blocked('Model changed after activation')
    baseline=p['modelBaseline'][name]
    retired=Path(receipt['retiredOriginal']) if receipt['retiredOriginal'] else None
    if baseline:
        if retired is None or retired.parent!=target.parent or sha_file(checked(retired,'file'))!=baseline['sha256']:
            raise Blocked('Retained original model missing/changed')
    write_new(run/'model-rollback-attempt.json',{'name':name,'at':time.time()})
    kept=run/('retired-model-'+str(uuid.uuid4())+'.pt');target.rename(kept)
    if retired:
        try:retired.rename(target)
        except BaseException:
            kept.rename(target);raise
    result={'restoredOriginal':bool(retired),'retainedActivated':str(kept)}
    write_new(run/'model-rollback-result.json',result);return result
