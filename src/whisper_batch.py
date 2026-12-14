"""Explicit cross-run reuse of complete items; never a mid-inference checkpoint.
Prior outputs are read-only. A fresh approval and new output UUID are still required.
"""
import hashlib
import json
from pathlib import Path
import re
import shutil
import uuid

def sha(file):
    h=hashlib.sha256()
    with open(file,'rb') as f:
        for b in iter(lambda:f.read(1024**2),b''):h.update(b)
    return h.hexdigest()

def checked(file,kind=None):
    p=Path(file).absolute()
    for q in [*reversed(p.parents),p]:
        st=q.lstat()
        if q.is_symlink() or getattr(q,'is_junction',lambda:False)() or q.resolve()!=q.absolute():raise ValueError('Batch link/alias rejected')
        if q.is_file() and st.st_nlink!=1:raise ValueError('Batch hardlink rejected')
    if kind=='file' and not p.is_file() or kind=='dir' and not p.is_dir():raise ValueError('Batch type mismatch')
    return p

def key(item,parameters,versions,model_sha):
    data={'sourceSha256':item['sha256'],'sourceRelative':item['relative'],'parameters':parameters,'versions':versions,'modelSha256':model_sha}
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()

def write(file,value):
    with Path(file).open('x',encoding='utf-8') as f:json.dump(value,f,ensure_ascii=False,indent=2)

def complete(out,reuse_key,provenance=None):
    out=checked(out,'dir');files=[]
    for base in (out,):
        checked(base,'dir')
        for f in sorted(base.iterdir()):
            if f.name=='completion.json' or f.is_dir():continue
            checked(f,'file')
            files.append({'path':f.relative_to(out).as_posix(),'bytes':f.stat().st_size,'sha256':sha(f)})
    if not any(f['path']=='report.json' for f in files) or not any(f['path']=='result.raw.json' for f in files):raise ValueError('Incomplete batch item')
    write(out/'completion.json',{'schema':1,'key':reuse_key,'files':files,'provenance':provenance,'completed':True})

def index(source_id,output):
    if source_id is None:return {}
    if not isinstance(source_id,str) or str(uuid.UUID(source_id))!=source_id:raise ValueError('Canonical resume UUID required')
    output=checked(output,'dir');source=checked(output.parent/source_id,'dir')
    if source==output:raise ValueError('Distinct resume source required')
    found={}
    for directory in sorted(source.iterdir()):
        if not re.fullmatch(r'audio-\d{3}',directory.name):continue
        checked(directory,'dir');receipt=directory/'completion.json'
        if not receipt.exists():continue  # interrupted item is recomputed in a NEW run
        checked(receipt,'file')
        if receipt.stat().st_size>200000:raise ValueError('Oversize completion receipt')
        r=json.loads(receipt.read_text(encoding='utf-8'))
        if r.get('schema')!=1 or r.get('completed') is not True or not re.fullmatch('[a-f0-9]{64}',r.get('key','')):raise ValueError('Invalid completion receipt')
        files=r.get('files',[])
        if not 2<=len(files)<=250 or len({f['path'] for f in files})!=len(files):raise ValueError('Invalid completion file list')
        for f in files:
            name=f['path']
            if not re.fullmatch(r'[A-Za-z0-9_.-]+',name) or name in ('.','..','completion.json'):raise ValueError('Unsafe completion path')
            p=checked(directory/name,'file')
            if p.stat().st_size!=f['bytes'] or sha(p)!=f['sha256']:raise ValueError('Completed output drift; reuse blocked')
        report=json.loads(checked(directory/'report.json','file').read_text(encoding='utf-8'))
        if not isinstance(report.get('technicalQA'),str) or not report['technicalQA'].startswith('PASS:'):raise ValueError('Only technically complete items may be reused')
        expected=key({'sha256':report['sourceSha256'],'relative':report['input']},report['effectiveParameters'],report['versions'],report['modelSha256'])
        if expected!=r['key']:raise ValueError('Completion identity mismatch')
        if not {'report.json','result.raw.json'}.issubset({f['path'] for f in files}):raise ValueError('Missing required outputs')
        found.setdefault(r['key'],(directory,r,sha(receipt)))
    return found

def reuse(entry,out,source_check=None):
    source,receipt,receipt_sha=entry
    if sha(checked(source/'completion.json','file'))!=receipt_sha:raise ValueError('Receipt changed during reuse')
    if shutil.disk_usage(out.parent).free<sum(f['bytes'] for f in receipt['files'])+16*1024**2:raise ValueError('Insufficient reuse output space')
    out.mkdir(exist_ok=False)
    for f in receipt['files']:
        src=checked(source/f['path'],'file');dst=out/f['path']
        if sha(src)!=f['sha256']:raise ValueError('Source changed during reuse')
        with src.open('rb') as a,dst.open('xb') as b:shutil.copyfileobj(a,b)
        if sha(dst)!=f['sha256']:raise ValueError('Reuse copy verification failed')
    if source_check is not None:source_check()
    complete(out,receipt['key'],{'sourceRunId':source.parent.name,'sourceItem':source.name,'receiptSha256':receipt_sha})
    return {'reused':True,'report':str(out/'report.json'),'humanListening':False}
