"""Hosted CI runner; source snapshot and evidence never enter the launcher repository."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile

LIMIT = 256 * 1024**2
HEX = re.compile(r'[0-9a-f]{64}')
SHA = re.compile(r'[0-9a-f]{40}')
SELECTORS = re.compile(r'[A-Za-z0-9_]+(?:,[A-Za-z0-9_]+)*')
SUITES = ('Gui','ZipSmoke','Clients','Focused','Archive')
DEFAULT_TIMEOUT_MINUTES = 20
MAX_TIMEOUT_MINUTES = 90
JOB_MARGIN_MINUTES = 15


def suite_timeout(value):
    require(type(value) is int and 1 <= value <= MAX_TIMEOUT_MINUTES)
    return value


def job_timeout(value):
    return suite_timeout(value) + JOB_MARGIN_MINUTES


def require(ok):
    if not ok: raise ValueError('verification contract failed')


def digest(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()


def token(job):
    audience=urllib.parse.quote('public-ci:'+job,safe='')
    request=urllib.request.Request(os.environ['ACTIONS_ID_TOKEN_REQUEST_URL']+'&audience='+audience,headers={'Authorization':'Bearer '+os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']})
    with urllib.request.urlopen(request,timeout=15) as f: return json.load(f)['value']


def download(base,job,action,path,expected=None,limit=LIMIT):
    for attempt in range(12):
        try:
            request=urllib.request.Request(base+'/'+action,headers={'Authorization':'Bearer '+token(job)})
            with urllib.request.urlopen(request,timeout=60) as f, path.open('wb') as out:
                size=int(f.headers['Content-Length']); sha=f.headers['X-Content-SHA256']
                require(0<size<=limit and HEX.fullmatch(sha) and (expected is None or expected==sha))
                left=size; h=hashlib.sha256()
                while left:
                    b=f.read(min(1024**2,left));require(b);out.write(b);h.update(b);left-=len(b)
                require(h.hexdigest()==sha)
            return sha
        except Exception:
            path.unlink(missing_ok=True)
            if attempt==11: raise
            time.sleep(5)


def upload(base,job,path):
    # urllib streams the existing file; never load it entirely in RAM.
    size=path.stat().st_size; require(0<size<=LIMIT)
    with path.open('rb') as body:
        req=urllib.request.Request(base+'/result',data=body,headers={'Authorization':'Bearer '+token(job),'Content-Length':str(size),'Content-Type':'application/octet-stream','X-Content-SHA256':digest(path)},method='POST')
        with urllib.request.urlopen(req,timeout=120) as f: require(f.status==201)


def env_for_child():
    # No transport/OIDC credentials or runner command-file paths in test process environment.
    return {k:v for k,v in os.environ.items() if not k.startswith(('ACTIONS_','GITHUB_','BRIDGE_')) and k not in ('GH_TOKEN','GITHUB_TOKEN','JOB_ID','INPUT_SHA256','RUNNER_KIND','JOB_TIMEOUT_MINUTES','SYSTEM_ACCESSTOKEN')}


def validate_manifest(m,kind):
    require(isinstance(m,dict) and set(m)=={'snapshot_sha','suite','gui_filter','selftest_filter','runtime_sha256','keep_zip','timeout_minutes'})
    suite_timeout(m['timeout_minutes'])
    require(SHA.fullmatch(m['snapshot_sha']) and m['suite'] in SUITES and (kind=='linux')==(m['suite']=='Archive'))
    for key in ('gui_filter','selftest_filter'):
        v=m[key];require(isinstance(v,str) and (not v or len(v)<=512 and SELECTORS.fullmatch(v) and len(v.split(','))==len(set(v.split(',')))))
    require((m['suite']=='Focused')==bool(m['gui_filter'] or m['selftest_filter']))
    require(type(m['keep_zip']) is bool and (not m['keep_zip'] or m['suite']=='Archive'))
    require((m['suite']=='Archive' and HEX.fullmatch(m['runtime_sha256'])) or (m['suite']!='Archive' and m['runtime_sha256']==''))


def call(args, cwd, env, log, timeout=120):
    with log.open('ab') as out:
        p=subprocess.Popen(args,cwd=cwd,env=env,stdout=out,stderr=subprocess.STDOUT)
        try:return p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name=='nt': subprocess.run(['taskkill','/PID',str(p.pid),'/T','/F'],stdout=out,stderr=out,timeout=15)
            else: p.kill()
            p.wait(timeout=15);return 124


def must(args,cwd,env,log,timeout=120):
    require(call(args,cwd,env,log,timeout)==0)


def capture(args,cwd,env):
    return subprocess.check_output(args,cwd=cwd,env=env,stderr=subprocess.DEVNULL,timeout=30,text=True).strip()


def checkout(bundle,root,job,m,env,log):
    root.mkdir(); must(['git','init','-q'],root,env,log);must(['git','config','core.autocrlf','false'],root,env,log)
    must(['git','fetch','--no-tags',str(bundle),'refs/workflow-public-ci/'+job],root,env,log)
    must(['git','checkout','--detach','FETCH_HEAD'],root,env,log)
    require(capture(['git','rev-parse','HEAD'],root,env)==m['snapshot_sha'] and capture(['git','rev-list','--count','HEAD'],root,env)=='1')


def archive(root,work,env,log,m,base,job):
    asset=work/'asset.bin';download(base,job,'asset',asset,m['runtime_sha256'])
    vendor=root/'vendor/ansible-runtime'; downloads=root/'downloads'; sdk=root/'.dotnet'
    require(not any(p.exists() or p.is_symlink() for p in (vendor,downloads,sdk,root/'global.json')))
    vendor.mkdir(parents=True); downloads.mkdir()
    # Python's data filter rejects absolute paths, traversal, device files and escaping symlinks.
    with tarfile.open(asset,'r:gz') as f: f.extractall(vendor,filter='data')
    asset.unlink()
    source=work/'kitty.zip'
    with urllib.request.urlopen('https://github.com/cyd01/KiTTY/releases/download/v0.76.1.13/kitty-bin-0.76.1.13.zip',timeout=60) as response,source.open('wb') as out:
        left=16*1024**2
        while True:
            b=response.read(min(1024**2,left+1))
            if not b:break
            left-=len(b);require(left>=0);out.write(b)
    require(digest(source)=='768d93e616c0dd8918c08d317da3857d37a5328daff5c7115b40700913773965')
    exe=downloads/'kitty_portable-0.76.1.13.exe'
    with zipfile.ZipFile(source) as z,z.open('kitty_portable.exe') as i,exe.open('wb') as o: shutil.copyfileobj(i,o)
    require(digest(exe)=='5b51a46c1d7bb81fbe2a0f8d2911db2e5c3cc2fb6edae8d2de2ee1f687ac5b88');source.unlink()
    (root/'global.json').write_text('{"sdk":{"version":"8.0.428","rollForward":"disable"}}\n')
    sdk.symlink_to(Path(shutil.which('dotnet')).resolve().parent,target_is_directory=True)
    require(capture([str(sdk/'dotnet'),'--version'],root,env)=='8.0.428')
    return call(['bash','scripts/verify-release-archive.sh',str(work/'archive-evidence')],root,env,log,suite_timeout(m['timeout_minutes'])*60)


def evidence_files(root,work,m):
    yield work/'verification.log','verification.log'
    if m['suite']=='Archive':
        d=work/'archive-evidence'
        for name in ('SHA256SUMS','payload.sha256'):
            p=d/name
            if p.is_file(): yield p,'archive/'+name
        if m['keep_zip']:
            for p in sorted(d.glob('KiTTYManager-*-windows-x64.zip')):
                if p.is_file(): yield p,'archive/'+p.name
        return
    # Keep actual assertions, reports, screenshots and phase logs; never build trees or binaries.
    artifacts=root/'artifacts'
    for sub in ('ci-logs','gui','gui-focused','gui-zip-smoke','clients','stage2-dialogs','stage3-dialogs','focused-stage2-dialogs','focused-stage3-dialogs','app-logs'):
        d=artifacts/sub
        if not d.exists():continue
        for p in sorted(d.rglob('*')):
            if p.is_symlink():raise ValueError('unexpected evidence link')
            if p.is_file() and p.suffix.lower() in ('.json','.log','.txt','.png','.xml','.trx','.jpg','.jpeg','.sha256'):
                require(p.resolve().is_relative_to(d.resolve()));yield p,'artifacts/'+p.relative_to(artifacts).as_posix()


def run():
    job=os.environ['JOB_ID']; expected=os.environ['INPUT_SHA256'];kind=os.environ['RUNNER_KIND'];base=os.environ['BRIDGE_ENDPOINT'].rstrip('/')+'/'+job
    require(re.fullmatch(r'[0-9a-f]{32}',job) and HEX.fullmatch(expected) and kind in ('windows','linux') and base.startswith('https://'))
    with tempfile.TemporaryDirectory(prefix='isolated-ci-',dir=os.environ['RUNNER_TEMP']) as tmp:
        work=Path(tmp);root=work/'snapshot';bundle=work/'input.bundle';manifest=work/'manifest.json';log=work/'verification.log';log.touch()
        download(base,job,'manifest',manifest,limit=16384);m=json.loads(manifest.read_text());validate_manifest(m,kind)
        require(os.environ['JOB_TIMEOUT_MINUTES']==str(job_timeout(m['timeout_minutes'])))
        download(base,job,'bundle',bundle,expected);env=env_for_child()
        env['GIT_CONFIG_NOSYSTEM']='1';env['GIT_CONFIG_GLOBAL']=os.devnull
        checkout(bundle,root,job,m,env,log);bundle.unlink()
        # setup-dotnet installs 8.0 but hosted images also contain newer SDKs.
        # Pin selection in the disposable parent (not in the project snapshot).
        installed=capture(['dotnet','--list-sdks'],root,env).splitlines()
        versions=[v.split()[0] for v in installed if re.fullmatch(r'8\.0\.\d+',v.split()[0])]
        require(versions)
        selected='8.0.428' if m['suite']=='Archive' else max(versions,key=lambda v:tuple(map(int,v.split('.'))))
        require(selected in versions)
        (work/'global.json').write_text(json.dumps({'sdk':{'version':selected,'rollForward':'disable'}}))
        sdk=capture(['dotnet','--version'],root,env);require(sdk==selected);rc=125
        try:
            if m['suite']=='Archive': rc=archive(root,work,env,log,m,base,job)
            else:
                env.update(KITTY_CI_GUI_FILTER=m['gui_filter'],KITTY_CI_SELFTEST_FILTER=m['selftest_filter'])
                rc=call(['pwsh','-NoProfile','-NonInteractive','-File','scripts/run-windows-ci.ps1','-Suite',m['suite'],'-TimeoutMinutes',str(m['timeout_minutes'])],root,env,log,suite_timeout(m['timeout_minutes'])*60+30)
        except Exception: rc=125
        package=work/'evidence.zip';entries=[];total=0
        with zipfile.ZipFile(package,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=1) as z:
            for p,name in evidence_files(root,work,m):
                require(not p.is_symlink() and p.is_file());size=p.stat().st_size;total+=size
                require(total<=LIMIT and size<=(LIMIT if name.endswith('.zip') else 16*1024**2));entries.append({'path':name,'sha256':digest(p),'bytes':size});z.write(p,name)
            z.writestr('run.json',json.dumps({'job_id':job,'input_sha256':expected,'manifest':m,'os':platform.platform(),'dotnet':sdk,'python':platform.python_version(),'exit_code':rc,'files':entries},sort_keys=True))
        upload(base,job,package)
        return rc

if __name__=='__main__':
    try:
        code=run()
        print('Verification PASS' if code==0 else 'Verification FAIL')
        sys.exit(0 if code==0 else 1)
    except Exception:
        print('Infrastructure FAIL')
        sys.exit(2)
