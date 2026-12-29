#!/usr/bin/env python3
"""Check declarative contributions via the actual installed CLI. Does not launch apps or guest-provided executable code."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def guest():
    # Secondary checks only. The operator must also select an offline disposable VM
    # without shared folders, devices or credentials; do not regard JSON as attestation.
    r=subprocess.run(['/usr/bin/systemd-detect-virt','--vm'],capture_output=True,timeout=3)
    check(r.returncode==0 and r.stdout.decode().strip() in {'kvm','qemu','vmware','microsoft','oracle','bochs','xen'},'not a supported test VM')
    check(sorted(x.name for x in Path('/sys/class/net').iterdir())==['lo'],'disconnect VM NICs; loopback only')
    data=Path('/etc/os-release').read_text()
    m=re.search(r'^BUILD_ID="?(sha256-[a-f0-9]{24,64})"?$',data,re.M)
    check(m and ('tropoklad' in data.lower() or 'тропоклад' in data.lower()),'Tropoklad test image required')
    return m[1]


def run(candidate, cli, mode, build_id):
    check(os.geteuid()!=0,'use a disposable unprivileged user')
    check(candidate.is_file() and not candidate.is_symlink() and 0<candidate.stat().st_size<=32768,'invalid candidate')
    raw=candidate.read_bytes();sha=hashlib.sha256(raw).hexdigest()
    check(len(raw)<=32768,'oversized candidate')
    with tempfile.TemporaryDirectory(prefix='tropo-plugin-fixture-') as name:
        tmp=Path(name); file=tmp/'candidate.tropoplugin';file.write_bytes(raw)
        env={'HOME':name,'XDG_STATE_HOME':str(tmp/'state'),'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1'}
        def cmd(*args):
            r=subprocess.run([str(cli),*map(str,args)],env=env,cwd=tmp,capture_output=True,timeout=10)
            check(r.returncode==0,'runtime command failed: '+str(args[0]))
            return json.loads(r.stdout)
        info=cmd('inspect',file);check(info['sha256']==sha,'runtime inspected different bytes')
        m=info['manifest'];id=m['id']; grants=[]
        for permission in m['permissions']:grants+=['--grant',permission]
        allkeys=('menu','panel','theme')
        check(cmd('list')['plugins']==[],'state not empty')
        installed=cmd('install-local',file,'--unreviewed','--sha256',sha,*grants)
        check(installed['enabled'] is False and installed['trust']=='local-unreviewed','bad install trust')
        check(all(not x for x in cmd('contributions').values()),'disabled package produced contributions')
        check(cmd('enable',id,'--sha256',sha)['enabled'] is True,'not enabled')
        rows=cmd('contributions')
        for k in allkeys:
            expected=m['contributions'].get(k,[])
            if k=='theme' and expected:expected=[expected]
            check(len(rows[k])==len(expected),'contribution count mismatch')
            for n,(row,original) in enumerate(zip(rows[k],expected)):
                check(row=={'id':id,'sha256':sha,'trust':'local-unreviewed','index':n,**original},'contribution mismatch')
        check(cmd('disable',id)['enabled'] is False,'not disabled')
        check(all(not x for x in cmd('contributions').values()),'disabled package persisted')
        check(cmd('uninstall',id,'--sha256',sha)['installed'] is False and not cmd('list')['plugins'],'failed to remove')
    return {'schema':1,'artifact_sha256':sha,'isolation':mode,'build_id':build_id,
            'tested_at':datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z'),
            'checks':dict.fromkeys(['install','enable','contributions','disable','uninstall'],True),'passed':True}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('package',type=Path);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--self-test-only',action='store_true',help='developer smoke only; not accepted as VM evidence')
    a=p.parse_args()
    try:
        if a.self_test_only:
            cli=Path(__file__).resolve().parents[1]/'runtime/tropo-plugins';mode='developer-smoke-not-vm';bid='not-a-release'
        else:
            cli=Path('/usr/bin/tropo-plugins');mode='offline-disposable-guest';bid=guest()
        report=run(a.package,cli,mode,bid)
        fd=os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f:json.dump(report,f,indent=2);f.write('\n')
        print(mode, report['artifact_sha256'])
        return 0
    except (ValueError,OSError,KeyError,subprocess.SubprocessError) as e:
        print(json.dumps({'error':str(e)},ensure_ascii=True),file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
