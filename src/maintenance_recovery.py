"""Candidate retained-original recovery; no package manager, network, ACL grants or installer.
Windows self-test touches ONLY a new UUID under the existing transcripts root.
The original directory objects are renamed/retained, not reconstructed from a copy.
"""
from __future__ import annotations
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import time
import uuid

class RecoveryBlocked(RuntimeError):
    pass


class RecoveryRequired(RecoveryBlocked):
    recoveryRequired=True


class SecurityMismatch(RecoveryBlocked):
    def __init__(self,path,expected,actual):
        super().__init__('Copied security descriptor differs; no activation')
        self.details={'path':str(path),'expected':expected,'actual':actual}


def protected_test_descriptor(security):
    """Expected descriptor for this synthetic protection probe ONLY.
    On the observed Windows host, enabling protection clears DACL AUTO_INHERITED.
    Do not strip flags from production descriptors or weaken clone/rollback equality.
    ACEs, owner and group remain byte-for-byte unchanged in this expected SDDL.
    """
    if set(security)!={'sddl','daclProtected'} or not isinstance(security['sddl'],str) or type(security['daclProtected']) is not bool:
        raise RecoveryBlocked('Unexpected synthetic descriptor schema')
    if security['daclProtected']:return dict(security)
    before,sep,dacl=security['sddl'].partition('D:')
    if not sep or '(' not in dacl:raise RecoveryBlocked('Explicit synthetic ACE list required')
    control,aces=dacl.split('(',1)
    if control not in ('','AI'):raise RecoveryBlocked('Unreviewed synthetic DACL control flags')
    return {'sddl':before+'D:P('+aces,'daclProtected':True}


def checked(p, kind=None):
    p=Path(p).absolute()
    for x in [*reversed(p.parents),p]:
        s=x.lstat()
        if x.is_symlink() or getattr(x,'is_junction',lambda:False)() or x.resolve()!=x:
            raise RecoveryBlocked('Alias/link/junction rejected: '+str(x))
        attributes=getattr(s,'st_file_attributes',0)
        if attributes & 0x400:
            raise RecoveryBlocked('Reparse point rejected')
        if attributes & (0x4000|0x1000|0x40000|0x400000):
            raise RecoveryBlocked('Encrypted/offline/recall data requires separate reviewed handling')
        if x.is_file() and s.st_nlink!=1:raise RecoveryBlocked('Hardlinked file rejected')
    if kind=='dir' and not p.is_dir() or kind=='file' and not p.is_file():raise RecoveryBlocked('Wrong file type')
    return p


def digest(file):
    h=hashlib.sha256()
    with open(file,'rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()


def write_new(file,data):
    checked(Path(file).parent,'dir')
    with open(file,'x',encoding='utf-8') as f:
        json.dump(data,f,sort_keys=True);f.flush();os.fsync(f.fileno())


def read_json(file):
    p=checked(file,'file')
    if p.stat().st_size>128*1024**2:raise RecoveryBlocked('Receipt too large')
    return json.loads(p.read_text(encoding='utf-8'))


class PosixTestSecurity:
    """Linux synthetic tests only. Does NOT claim POSIX extended ACL or Windows semantics."""
    name='posix-mode-test-only'
    def inspect(self,p):return {'mode':stat.S_IMODE(p.stat().st_mode)}
    def apply(self,p,security):os.chmod(p,security['mode'])
    def streams(self,p):return []
    def volume(self,p):return p.stat().st_dev


class WindowsSecurity:
    name='windows-owner-group-dacl-retained-file-id'
    def __init__(self):
        if os.name!='nt':raise RecoveryBlocked('Native Windows required')
        from ctypes import wintypes as w
        self.w=w;self.a=ctypes.WinDLL('advapi32',use_last_error=True);self.k=ctypes.WinDLL('kernel32',use_last_error=True)
        self.a.GetFileSecurityW.argtypes=[w.LPCWSTR,w.DWORD,w.LPVOID,w.DWORD,ctypes.POINTER(w.DWORD)];self.a.GetFileSecurityW.restype=w.BOOL
        self.a.SetFileSecurityW.argtypes=[w.LPCWSTR,w.DWORD,w.LPVOID];self.a.SetFileSecurityW.restype=w.BOOL
        self.a.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes=[w.LPVOID,w.DWORD,w.DWORD,ctypes.POINTER(w.LPWSTR),ctypes.POINTER(w.DWORD)];self.a.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype=w.BOOL
        self.a.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes=[w.LPCWSTR,w.DWORD,ctypes.POINTER(w.LPVOID),ctypes.POINTER(w.DWORD)];self.a.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype=w.BOOL
        self.a.GetSecurityDescriptorControl.argtypes=[w.LPVOID,ctypes.POINTER(w.WORD),ctypes.POINTER(w.DWORD)];self.a.GetSecurityDescriptorControl.restype=w.BOOL
        self.k.LocalFree.argtypes=[w.HLOCAL];self.k.LocalFree.restype=w.HLOCAL
        class Stream(ctypes.Structure):_fields_=[('size',ctypes.c_longlong),('name',w.WCHAR*296)]
        self.Stream=Stream
        self.k.FindFirstStreamW.argtypes=[w.LPCWSTR,ctypes.c_int,ctypes.POINTER(Stream),w.DWORD];self.k.FindFirstStreamW.restype=w.HANDLE
        self.k.FindNextStreamW.argtypes=[w.HANDLE,ctypes.POINTER(Stream)];self.k.FindNextStreamW.restype=w.BOOL
        self.k.FindClose.argtypes=[w.HANDLE];self.k.FindClose.restype=w.BOOL
        self.k.GetVolumePathNameW.argtypes=[w.LPCWSTR,w.LPWSTR,w.DWORD];self.k.GetVolumePathNameW.restype=w.BOOL
        self.k.GetVolumeInformationW.argtypes=[w.LPCWSTR,w.LPWSTR,w.DWORD,ctypes.POINTER(w.DWORD),ctypes.POINTER(w.DWORD),ctypes.POINTER(w.DWORD),w.LPWSTR,w.DWORD];self.k.GetVolumeInformationW.restype=w.BOOL
    def error(self,what):raise RecoveryBlocked(what+': '+str(ctypes.WinError(ctypes.get_last_error())))
    def inspect(self,p):
        w=self.w;n=w.DWORD()
        self.a.GetFileSecurityW(str(p),7,None,0,ctypes.byref(n))
        if not n.value:self.error('Read owner/group/DACL length failed')
        buf=ctypes.create_string_buffer(n.value)
        if not self.a.GetFileSecurityW(str(p),7,buf,n.value,ctypes.byref(n)):self.error('Read owner/group/DACL failed')
        out=w.LPWSTR();length=w.DWORD();control=w.WORD();revision=w.DWORD()
        if not self.a.GetSecurityDescriptorControl(buf,ctypes.byref(control),ctypes.byref(revision)):self.error('Read DACL protection failed')
        if not self.a.ConvertSecurityDescriptorToStringSecurityDescriptorW(buf,1,7,ctypes.byref(out),ctypes.byref(length)):self.error('SDDL conversion failed')
        try:return {'sddl':out.value,'daclProtected':bool(control.value&0x1000)}
        finally:self.k.LocalFree(ctypes.cast(out,w.HLOCAL))
    def apply(self,p,security):
        if self.inspect(p)==security:return
        w=self.w;ptr=w.LPVOID();size=w.DWORD()
        if not self.a.ConvertStringSecurityDescriptorToSecurityDescriptorW(security['sddl'],1,ctypes.byref(ptr),ctypes.byref(size)):self.error('Parse retained SDDL failed')
        try:
            flags=7 | (0x80000000 if security['daclProtected'] else 0x20000000)
            if not self.a.SetFileSecurityW(str(p),flags,ptr):self.error('Copy exact owner/group/DACL denied; no privilege elevation attempted')
        finally:self.k.LocalFree(ptr)
        actual=self.inspect(p)
        if actual!=security:raise SecurityMismatch(p,security,actual)
    def streams(self,p):
        d=self.Stream();h=self.k.FindFirstStreamW(str(p),0,ctypes.byref(d),0)
        if h==ctypes.c_void_p(-1).value:
            if ctypes.get_last_error()==38:return []
            self.error('Alternate-stream enumeration failed')
        out=[]
        try:
            while True:
                if d.name!='::$DATA':out.append(d.name)
                if not self.k.FindNextStreamW(h,ctypes.byref(d)):
                    if ctypes.get_last_error()!=38:self.error('Stream enumeration interrupted')
                    break
        finally:self.k.FindClose(h)
        return sorted(out)
    def volume(self,p):
        w=self.w;root=ctypes.create_unicode_buffer(32768);fs=ctypes.create_unicode_buffer(128);serial=w.DWORD()
        if not self.k.GetVolumePathNameW(str(p),root,len(root)):self.error('Volume path unavailable')
        if not self.k.GetVolumeInformationW(root.value,None,0,ctypes.byref(serial),None,None,fs,len(fs)):self.error('Volume information unavailable')
        if fs.value!='NTFS':raise RecoveryBlocked('NTFS required for this candidate')
        return (root.value.casefold(),serial.value)


def capture(root,security):
    root=checked(root,'dir');entries=[]
    for current,dirs,files in os.walk(root,followlinks=False):
        for p in [Path(current),*[Path(current)/n for n in sorted(files)]]:
            p=checked(p,'dir' if p.is_dir() else 'file');s=p.stat()
            if not s.st_ino:raise RecoveryBlocked('Stable filesystem object ID unavailable')
            if security.streams(p):raise RecoveryBlocked('Alternate data streams require separate reviewed handling; no implicit stripping')
            e={'path':p.relative_to(root).as_posix(),'kind':'dir' if p.is_dir() else 'file','security':security.inspect(p),'objectId':[s.st_dev,s.st_ino]}
            if p.is_file():e.update(bytes=s.st_size,sha256=digest(p))
            entries.append(e)
        for n in dirs:checked(Path(current)/n,'dir')
    return sorted(entries,key=lambda e:e['path'])


def content_security(manifest):return [{k:v for k,v in e.items() if k!='objectId'} for e in manifest]


def clone(source,target,manifest,security):
    checked(target.parent,'dir');target.mkdir(exist_ok=False)
    for e in sorted(manifest,key=lambda e:(e['path'].count('/'),e['path'])):
        if e['path']=='.':continue
        src=source/e['path'];dst=target/e['path']
        if e['kind']=='dir':dst.mkdir(exist_ok=False)
        else:
            checked(src,'file')
            with open(src,'rb') as f,open(dst,'xb') as g:shutil.copyfileobj(f,g,1024*1024)
            shutil.copystat(src,dst,follow_symlinks=False)
    # Apply restrictive security only after all content exists; deepest entries before root.
    for e in sorted(manifest,key=lambda e:(e['path'].count('/'),e['path']),reverse=True):security.apply(target/e['path'],e['security'])
    if content_security(capture(target,security))!=content_security(manifest):raise RecoveryBlocked('Working clone content/security differs')


def validate_receipt(tx,run):
    if set(tx)!={'schema','id','run','securityBackend','entries'} or tx['schema']!=1:raise RecoveryBlocked('Unexpected transaction receipt')
    if str(checked(run,'dir'))!=tx['run'] or str(uuid.UUID(tx['id']))!=tx['id']:raise RecoveryBlocked('Transaction scope mismatch')
    roots=[]
    for i,e in enumerate(tx['entries']):
        if set(e)!={'root','working','retainedOriginal','baseline'}:raise RecoveryBlocked('Unexpected receipt entry')
        root=Path(e['root']);checked(root.parent,'dir');roots.append(root)
        if not root.is_absolute() or str(root.parent/('mcp-working-'+tx['id']+'-'+str(i)))!=e['working'] or str(root.parent/('mcp-original-'+tx['id']+'-'+str(i)))!=e['retainedOriginal']:
            raise RecoveryBlocked('Unexpected retained/working path')
    if not roots or len(set(roots))!=len(roots) or any(a in b.parents for a in roots for b in roots if a!=b):raise RecoveryBlocked('Overlapping transaction roots')
    return tx


def journal(run,tx,event,detail=None):
    write_new(run/('recovery-event-'+str(uuid.uuid4())+'.json'),{'transaction':tx['id'],'event':event,'detail':detail,'at':time.time()})


def rollback(tx,run,security,expected_post=None):
    run=checked(run,'dir');validate_receipt(tx,run)
    if tx['securityBackend']!=security.name:raise RecoveryBlocked('Security backend mismatch')
    # Validate every retained original before changing any active path.
    for i,e in enumerate(tx['entries']):
        original=Path(e['retainedOriginal']);root=Path(e['root'])
        if original.exists():
            if capture(original,security)!=e['baseline']:raise RecoveryBlocked('Retained original object/content/security changed; manual recovery required')
            if expected_post is not None and (not root.exists() or capture(root,security)!=expected_post[i]['manifest']):raise RecoveryBlocked('Active environment drift; no blind rollback')
        elif not root.exists() or capture(root,security)!=e['baseline']:
            raise RecoveryBlocked('Original not found at retained or active path; manual recovery required')
    progress=[]
    for e in reversed(tx['entries']):
        root=Path(e['root']);original=Path(e['retainedOriginal'])
        if not original.exists():continue
        retired=None
        if root.exists():
            retired=root.parent/('mcp-retired-'+str(uuid.uuid4()))
            journal(run,tx,'before-retire-active',{'root':str(root),'retired':str(retired)})
            root.rename(retired)
        try:original.rename(root)
        except BaseException:
            if retired is not None:retired.rename(root)
            raise
        if capture(root,security)!=e['baseline']:raise RecoveryBlocked('Restored original identity/security mismatch')
        progress.append({'root':str(root),'retired':str(retired) if retired else None,'originalObjectRestored':True})
        journal(run,tx,'original-restored',progress[-1])
    journal(run,tx,'rollback-completed',progress)
    return progress


def begin(roots,run,security=None,rename=None):
    """Creates full working copies; retains originals by same-volume rename before mutations.
    No pip call. Failure reverses completed swaps, retaining all derivatives. No deletion.
    """
    security=security or (WindowsSecurity() if os.name=='nt' else PosixTestSecurity())
    run=checked(run,'dir');roots=[checked(p,'dir') for p in roots];rename=rename or (lambda a,b:a.rename(b))
    if not roots or len(roots)>4 or len(set(roots))!=len(roots) or any(a in b.parents for a in roots for b in roots if a!=b):raise RecoveryBlocked('Distinct bounded roots required')
    if any(p==run or p in run.parents or run in p.parents for p in roots):raise RecoveryBlocked('Run and environment roots must be separated')
    token=str(uuid.uuid4());tx={'schema':1,'id':token,'run':str(run),'securityBackend':security.name,'entries':[]}
    total=0
    for i,root in enumerate(roots):
        if security.volume(root)!=security.volume(root.parent):raise RecoveryBlocked('Same-volume rename required')
        m=capture(root,security);total+=sum(e.get('bytes',0) for e in m)
        tx['entries'].append({'root':str(root),'working':str(root.parent/('mcp-working-'+token+'-'+str(i))),
            'retainedOriginal':str(root.parent/('mcp-original-'+token+'-'+str(i))),'baseline':m})
    validate_receipt(tx,run)
    # Each source volume must have room for all clones; conservatively require full total on each volume.
    if any(shutil.disk_usage(p).free<total+512*1024**2 for p in roots):raise RecoveryBlocked('Insufficient disk for retained-original transaction')
    write_new(run/('recovery-transaction-'+token+'.json'),tx)
    for e in tx['entries']:
        clone(Path(e['root']),Path(e['working']),e['baseline'],security)
        if capture(Path(e['root']),security)!=e['baseline']:raise RecoveryBlocked('Original drift during clone; swap blocked')
    journal(run,tx,'clones-ready')
    try:
        for e in tx['entries']:
            root=Path(e['root']);original=Path(e['retainedOriginal']);working=Path(e['working'])
            if original.exists():raise RecoveryBlocked('Retained original path already exists')
            if capture(root,security)!=e['baseline']:raise RecoveryBlocked('Original drift immediately before swap')
            journal(run,tx,'before-retain-original',{'root':str(root),'retained':str(original)})
            rename(root,original);journal(run,tx,'original-retained',{'root':str(root)})
            rename(working,root);journal(run,tx,'working-active',{'root':str(root)})
        for e in tx['entries']:
            if capture(Path(e['retainedOriginal']),security)!=e['baseline']:raise RecoveryBlocked('Retained object identity/security changed')
        journal(run,tx,'transaction-ready')
        return tx
    except BaseException as error:
        try:rollback(tx,run,security)
        except BaseException as failure:
            journal(run,tx,'recovery-required',{'operationError':str(error),'recoveryError':str(failure)})
            raise RecoveryRequired('Partial activation; recovery required. Do not start ASR or pip. '+str(failure)) from error
        raise


def post_snapshot(tx,run,security):
    validate_receipt(tx,run)
    for e in tx['entries']:
        if capture(Path(e['retainedOriginal']),security)!=e['baseline']:raise RecoveryBlocked('Retained original changed before commit')
    out=[{'root':e['root'],'manifest':capture(Path(e['root']),security)} for e in tx['entries']]
    write_new(Path(run)/('recovery-post-'+tx['id']+'.json'),out)
    return out


def windows_self_test():
    if os.name!='nt':raise RecoveryBlocked('Windows self-test cannot be substituted by sandbox tests')
    base=Path(os.environ.get('MCP_WORKSPACE_ROOT',''))
    if not base.is_absolute():raise RecoveryBlocked('Configure an absolute test workspace root')
    root=checked(base/'files'/'transcripts','dir')
    s=WindowsSecurity()
    run=root/str(uuid.uuid4());run.mkdir(exist_ok=False)
    # state file prevents the runtime gate ignoring a diagnostic run.
    write_new(run/'state.json',{'state':'preparing','action':'maintenance-recovery-selftest','inferencePerformed':False})
    report={'status':'running','runId':run.name,'outputDirectory':str(run),'host':sys.platform,
        'interpreter':sys.executable,'securityBackend':s.name,'networkPerformed':False,'pipPerformed':False,
        'actualPythonEnvironmentTouched':False,'SACLReadOrModified':False,'tests':[]}
    def sample(name):
        base=run/name;base.mkdir();site=base/'site';scripts=base/'Scripts';logs=base/'evidence'
        for p in [site,scripts,logs]:p.mkdir()
        (site/'sample.txt').write_text('synthetic module, no personal data',encoding='utf-8')
        (scripts/'sample.cmd').write_text('@echo synthetic-only\n',encoding='ascii')
        return [site,scripts],logs
    try:
        roots,logs=sample('normal')
        # Only a newly created synthetic file gets a protected DACL, never a pre-existing file.
        probe=roots[0]/'sample.txt';sd=s.inspect(probe)
        if not sd['daclProtected']:
            s.apply(probe,protected_test_descriptor(sd))
        before=[capture(p,s) for p in roots]
        tx=begin(roots,logs,s);(roots[0]/'sample.txt').write_text('simulated update',encoding='utf-8')
        post=post_snapshot(tx,logs,s);rollback(tx,logs,s,post)
        if [capture(p,s) for p in roots]!=before:raise RecoveryBlocked('Normal rollback mismatch')
        report['tests'].append({'test':'normal-update-and-rollback-original-file-ids-content-owner-group-dacl','passed':True})
        roots,logs=sample('failed-swap');before=[capture(p,s) for p in roots];calls=0
        def fail_second_publish(a,b):
            nonlocal calls
            calls+=1
            if calls==4:raise OSError('synthetic second-root publish failure')
            return a.rename(b)
        try:begin(roots,logs,s,fail_second_publish)
        except OSError:pass
        else:raise RecoveryBlocked('Injected failure did not occur')
        if [capture(p,s) for p in roots]!=before:raise RecoveryBlocked('Partial-swap rollback mismatch')
        report['tests'].append({'test':'partial-two-root-swap-failure-recovers-originals','passed':True})
        roots,logs=sample('drift');tx=begin(roots,logs,s);post=post_snapshot(tx,logs,s)
        (roots[0]/'sample.txt').write_text('later external edit',encoding='utf-8')
        try:rollback(tx,logs,s,post)
        except RecoveryBlocked as e:
            if 'drift' not in str(e):raise
        else:raise RecoveryBlocked('Post-commit drift not blocked')
        # Only the synthetic test's own transaction is deliberately recovered after recorded refusal.
        rollback(tx,logs,s)
        report['tests'].append({'test':'post-commit-drift-blocks-blind-rollback','passed':True})
        roots,logs=sample('locked');before=[capture(p,s) for p in roots]
        w=s.w;s.k.CreateFileW.argtypes=[w.LPCWSTR,w.DWORD,w.DWORD,w.LPVOID,w.DWORD,w.DWORD,w.HANDLE];s.k.CreateFileW.restype=w.HANDLE
        s.k.CloseHandle.argtypes=[w.HANDLE];s.k.CloseHandle.restype=w.BOOL
        h=s.k.CreateFileW(str(roots[0]/'sample.txt'),0x80000000,3,None,3,0x80,None)
        if h==ctypes.c_void_p(-1).value:s.error('Synthetic locked-file handle failed')
        blocked=False;tx=None
        try:
            try:tx=begin(roots,logs,s)
            except (OSError,RecoveryBlocked):blocked=True
        finally:s.k.CloseHandle(h)
        if tx is not None:rollback(tx,logs,s)
        if not blocked:raise RecoveryBlocked('This Windows filesystem did not demonstrate expected locked-file refusal; activation remains blocked')
        if [capture(p,s) for p in roots]!=before:raise RecoveryBlocked('Locked-file rejection did not preserve originals')
        report['tests'].append({'test':'native-file-handle-denying-delete-blocks-swap-safely','passed':True})
        roots,logs=sample('alternate-stream');before=(roots[0]/'sample.txt').read_bytes()
        with open(str(roots[0]/'sample.txt')+':mcp-synthetic-ads','w',encoding='utf-8') as f:f.write('synthetic ADS; retained')
        try:begin(roots,logs,s)
        except RecoveryBlocked as e:
            if 'Alternate data streams' not in str(e):raise
        else:raise RecoveryBlocked('ADS stripping was not blocked')
        if (roots[0]/'sample.txt').read_bytes()!=before:raise RecoveryBlocked('ADS refusal changed main source')
        report['tests'].append({'test':'alternate-stream-copy-rejected-without-stripping','passed':True})
        report['status']='completed';report['scope']='synthetic NTFS roots only; not global Python rollback or package update'
    except BaseException as e:
        report['status']='failed';report['error']=str(e)
        if isinstance(e,SecurityMismatch):report['securityMismatch']=e.details
    finally:
        write_new(run/'recovery-selftest-report.json',report)
        (run/'state.json').write_text(json.dumps({'state':'completed' if report['status']=='completed' else 'failed','action':'maintenance-recovery-selftest','result':report}),encoding='utf-8')
        print(json.dumps(report,ensure_ascii=True,indent=2))
    if report['status']!='completed':raise RecoveryBlocked('Native synthetic recovery self-test not completed; keep installation disabled')


if __name__=='__main__':
    try:
        if sys.argv[1:]!=['--self-test']:raise RecoveryBlocked('Only --self-test is accepted; no arbitrary paths/commands')
        windows_self_test()
    except BaseException as e:
        print(str(e),file=sys.stderr);sys.exit(1)
