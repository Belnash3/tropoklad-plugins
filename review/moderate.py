#!/usr/bin/env python3
"""Offline, data-only intake, explicit review decisions and signed registry staging."""
import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

# Import only the maintainer's trusted checkout. Never import from a submission.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'runtime'))
from tropo_plugins import parse_package

LIMIT = 32768
MAX_REGISTRY = 1024 * 1024
HEX = re.compile(r'[a-f0-9]{64}\Z')
RID = re.compile(r'GH-[1-9][0-9]{0,9}\Z')
STEPS = {'install', 'enable', 'contributions', 'disable', 'uninstall'}
MANUAL = {'publisher', 'id-history', 'source', 'purpose', 'permissions', 'display', 'guest-log'}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def utc():
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(value):
    return value.isoformat(timespec='seconds').replace('+00:00', 'Z')


def timestamp(value):
    require(isinstance(value, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', value), 'invalid UTC timestamp')
    return datetime.fromisoformat(value[:-1] + '+00:00')


def unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, 'duplicate JSON key')
        out[key] = value
    return out


def load(raw):
    def reject(_):
        raise ValueError('invalid JSON number')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=reject)


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def read(path, maximum):
    # Reject pipes, symlinks, devices. Bounded even if source file grows.
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_size <= maximum, 'file not regular or too large')
        raw = f.read(maximum + 1)
        require(len(raw) <= maximum, 'file too large')
        return raw


def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())


def source_url(value):
    require(isinstance(value, str) and len(value) <= 150, 'bad source URL')
    parsed = urlsplit(value)
    require(parsed.scheme == 'https' and parsed.netloc == 'github.com' and not parsed.query and not parsed.fragment, 'source must be an HTTPS GitHub repository URL')
    parts = parsed.path.split('/')
    require(len(parts) == 3 and not parts[0] and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}', parts[1]) and re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', parts[2]) and parts[2] not in {'.','..'}, 'source must point to owner/repository')
    require(value == 'https://github.com/' + parts[1] + '/' + parts[2], 'noncanonical source URL')
    return value


def parse_issue(body):
    require(len(body) <= 60000, 'issue body too large')
    body = body.decode('utf-8').replace('\r\n', '\n').rstrip('\n')
    prefix = 'TROPO-SUBMISSION/1\n\n```json\n'
    require(body.startswith(prefix) and body.endswith('\n```'), 'invalid issue envelope')
    obj = load(body[len(prefix):-4].encode())
    require(type(obj) is dict and set(obj) == {'schema','id','version','source','sha256','package_base64'} and type(obj['schema']) is int and obj['schema'] == 1, 'invalid envelope fields')
    source_url(obj['source'])
    require(isinstance(obj['sha256'], str) and HEX.fullmatch(obj['sha256']), 'invalid hash')
    b64 = obj['package_base64']
    require(isinstance(b64, str) and len(b64) <= ((LIMIT + 2) // 3) * 4, 'encoded package too large')
    raw = base64.b64decode(b64, validate=True)
    require(base64.b64encode(raw).decode() == b64 and 0 < len(raw) <= LIMIT, 'invalid package encoding')
    require(digest(raw) == obj['sha256'], 'hash mismatch')
    m = parse_package(raw)
    require(m['id'] == obj['id'] and m['version'] == obj['version'], 'identity mismatch')
    return obj, raw


def intake(args):
    require(RID.fullmatch(args.issue), 'invalid issue id')
    body = read(args.body, 60000)
    env, raw = parse_issue(body)
    dest = Path(args.into)
    dest.mkdir(mode=0o700, exist_ok=False)
    write_new(dest / 'candidate.tropoplugin', raw)
    record = {'schema':1,'issue':args.issue,'source':env['source'],'sha256':digest(raw),'received_at':iso(utc()),'body_sha256':digest(body)}
    write_new(dest / 'intake.json', encoded(record))
    return {'state':'quarantined','issue':args.issue,'sha256':digest(raw)}


def clam_scan(raw):
    # Only the OS-packaged scanner in a fixed trusted path; no executable submitted by an author.
    exe = '/usr/bin/clamscan'
    if not Path(exe).is_file():
        return {'status':'unavailable','reason':'OS clamscan not installed'}
    env = {'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','TZ':'UTC','HOME':'/nonexistent'}
    try:
        version = subprocess.run([exe,'--version'], capture_output=True, timeout=15, env=env, check=True).stdout.decode('ascii').strip()
        require(len(version) <= 200, 'bad scanner version')
        match = re.fullmatch(r'ClamAV ([\w.\-]+)/([0-9]+)/(.+)', version)
        require(match, 'scanner database not loaded')
        db_time = datetime.strptime(match[3], '%a %b %d %H:%M:%S %Y').replace(tzinfo=timezone.utc)
        age = utc() - db_time
        require(-timedelta(minutes=10) <= age <= timedelta(days=7), 'database too old or from future')
        # stdin is exactly the same bytes whose digest is recorded (not a path that can change).
        result = subprocess.run([exe, '--no-summary', '--max-filesize=1M', '-'], input=raw,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90, env=env)
        status = {0:'clean', 1:'detected'}.get(result.returncode, 'error')
        return {'status':status,'engine':match[1],'database':int(match[2]),'database_at':iso(db_time)}
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError) as err:
        return {'status':'error','reason':type(err).__name__}


def case_data(case):
    case = Path(case)
    require(case.is_dir() and not case.is_symlink(), 'case must be a local directory')
    item = load(read(case/'intake.json', 4096))
    require(type(item) is dict and set(item) == {'schema','issue','source','sha256','received_at','body_sha256'}, 'bad intake record')
    require(type(item['schema']) is int and item['schema'] == 1 and RID.fullmatch(item['issue']), 'bad issue')
    source_url(item['source']); timestamp(item['received_at'])
    require(HEX.fullmatch(item['body_sha256']), 'bad original issue hash')
    raw = read(case/'candidate.tropoplugin', LIMIT)
    require(digest(raw) == item['sha256'], 'candidate changed after intake')
    return case, item, raw, parse_package(raw)


def scan(args):
    case, item, raw, m = case_data(args.case)
    report = {'schema':1,'kind':'static-review','checked_at':iso(utc()),'issue':item['issue'],'artifact_sha256':digest(raw),
              'id':m['id'],'version':m['version'],'size':len(raw),'permissions':m['permissions'],
              'static':'declarative-schema-valid','antivirus':clam_scan(raw),'decision':'pending'}
    write_new(args.report, encoded(report))
    return {'state':'pending','report_sha256':digest(encoded(report)), 'antivirus':report['antivirus']['status']}


def guest_evidence(value, sha):
    require(type(value) is dict and value.get('schema') == 1 and value.get('artifact_sha256') == sha and value.get('isolation') == 'offline-disposable-guest', 'invalid VM evidence identity')
    require(isinstance(value.get('build_id'),str) and re.fullmatch(r'sha256-[a-f0-9]{24,64}',value['build_id']), 'invalid VM build id')
    require(value.get('passed') is True and type(value.get('checks')) is dict and set(value['checks']) == STEPS and all(v is True for v in value['checks'].values()), 'missing VM acceptance checks')
    require(timedelta(0) <= utc()-timestamp(value.get('tested_at')) <= timedelta(days=7), 'stale VM evidence')


def reviewed_evidence(report_b, evidence_b, sha, item, m):
    report = load(report_b)
    require(report.get('kind')=='static-review' and report.get('artifact_sha256')==sha and report.get('issue')==item['issue'] and report.get('id')==m['id'] and report.get('version')==m['version'], 'review report identity mismatch')
    require(report.get('static')=='declarative-schema-valid' and report.get('antivirus',{}).get('status')=='clean', 'clean AV scan required')
    require(timedelta(0) <= utc()-timestamp(report['checked_at']) <= timedelta(days=1), 'AV report older than 24h')
    require(timedelta(minutes=-10) <= utc()-timestamp(report['antivirus']['database_at']) <= timedelta(days=7), 'AV database is stale')
    guest_evidence(load(evidence_b),sha)


def decision(args):
    case, item, raw, m = case_data(args.case)
    sha = digest(raw)
    require(args.confirm_sha256 == sha, 'explicit confirmation of exact digest required')
    d = {'schema':1,'issue':item['issue'],'source':item['source'],'artifact_sha256':sha,'id':m['id'],'version':m['version'],
         'decision':args.verdict,'decided_at':iso(utc())}
    if args.verdict == 'approved':
        require(args.report and args.vm_evidence and set(args.ack)==MANUAL, 'all manual checks, AV report and trusted VM evidence required')
        require(args.source_commit and re.fullmatch(r'[0-9a-f]{40}',args.source_commit), 'manual review of an exact source commit required')
        report_b = read(args.report, 16384); evidence_b = read(args.vm_evidence, 16384)
        reviewed_evidence(report_b,evidence_b,sha,item,m)
        d.update({'report_sha256':digest(report_b),'evidence_sha256':digest(evidence_b),'source_commit':args.source_commit,'ack':sorted(MANUAL)})
    else:
        require(args.reason in {'incompatible','security','test-failure','source','duplicate','withdrawn','policy'}, 'explicit rejection category required')
        d['reason'] = args.reason
    write_new(args.output, encoded(d))
    return {'state':args.verdict,'sha256':sha,'decision_sha256':digest(encoded(d))}


def openssl(*args, data=None):
    cmd=['/usr/bin/openssl',*map(str,args)]
    require(Path(cmd[0]).is_file(), 'system OpenSSL is required')
    r=subprocess.run(cmd,input=data,capture_output=True,timeout=20,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
    require(r.returncode==0, 'OpenSSL verification or signing failed')
    return r.stdout


def verify_registry(d, pub, signature=None):
    signature=signature if signature is not None else d/'registry.sig'
    raw=read(d/'registry.json',MAX_REGISTRY); sig=read(signature,512)
    require(len(sig)==384,'invalid RSA-3072 signature length')
    desc=openssl('pkey','-pubin','-in',pub,'-text','-noout')
    require(b'Public-Key: (3072 bit)' in desc and b'Modulus:' in desc,'trusted reviewer key must be RSA-3072')
    openssl('dgst','-sha256','-verify',pub,'-signature',signature,data=raw)
    idx=load(raw)
    require(set(idx)=={'schema','sequence','published_at','expires_at','plugins','revoked'} and type(idx['schema']) is int and idx['schema']==1 and type(idx['sequence']) is int and idx['sequence']>=1,'invalid registry')
    require(type(idx['plugins']) is list and type(idx['revoked']) is list and len(idx['plugins'])<=2048 and len(idx['revoked'])<=4096,'invalid registry arrays')
    require(all(isinstance(x,str) and HEX.fullmatch(x) for x in idx['revoked']) and len(set(idx['revoked']))==len(idx['revoked']),'invalid revocations')
    published=timestamp(idx['published_at']);expiry=timestamp(idx['expires_at'])
    require(published<=utc()+timedelta(minutes=5) and published<expiry<=published+timedelta(days=30),'invalid catalog validity period')
    ids=set();hashes=set()
    for entry in idx['plugins']:
        require(type(entry) is dict and set(entry)=={'id','version','sha256','size','path','name','description','permissions','reviewed_at','review_id'},'invalid entry')
        h=entry['sha256'];require(isinstance(h,str) and HEX.fullmatch(h) and h not in idx['revoked'] and h not in hashes,'bad or revoked entry hash')
        require(entry['path']==f'packages/{h}.tropoplugin' and type(entry['size']) is int and 0<entry['size']<=LIMIT,'invalid package path/size')
        require(entry['id'] not in ids and RID.fullmatch(entry['review_id']),'duplicate id or invalid review reference')
        timestamp(entry['reviewed_at']); ids.add(entry['id']); hashes.add(h)
        b=read(d/entry['path'],LIMIT); m=parse_package(b)
        require(digest(b)==h and len(b)==entry['size'] and all(entry[k]==m[k] for k in ('id','version','name','description','permissions')),'entry does not match package')
    return idx


def catalog(args):
    # Prepare a fresh local release. Does NOT publish, push, upload, update a Site, or modify any prior release.
    pub=Path(args.public_key);dest=Path(args.out)
    require(bool(args.signing_key) != args.prepare_only, 'select one: external --prepare-only or local protected --signing-key')
    if args.signing_key:
        key=Path(args.signing_key)
        require(key.is_file() and not key.is_symlink() and (key.stat().st_mode & 0o077)==0,'signing key must be protected 0600/0400')
        source_root=Path(__file__).resolve().parents[1]
        require(not key.resolve().is_relative_to(source_root),'private signing key must live outside this repository')
    require(not dest.exists() and not dest.is_symlink() and dest.parent.is_dir(),'output must be a new local directory')
    prev=Path(args.previous) if args.previous else None
    if prev:
        idx=verify_registry(prev,pub)
        require(args.expect_sequence == idx['sequence'],'explicit previous release sequence mismatch')
    else:
        require(args.action=='init' and args.expect_sequence==0 and args.confirm_action=='init','explicit genesis only')
        idx={'schema':1,'sequence':0,'plugins':[],'revoked':[]}
    require(args.confirm_action==args.action and 1<=args.valid_days<=30,'explicit action or validity missing')
    rows=idx['plugins'][:]; blocks=set(idx['revoked']); pending=None
    if args.action=='approve':
        require(prev and args.case and args.decision and args.confirm_sha256,'approved case required')
        _,item,raw,m=case_data(args.case); sha=digest(raw); dec=load(read(args.decision,16384))
        require(args.confirm_sha256==sha and dec.get('decision')=='approved' and dec.get('artifact_sha256')==sha and dec.get('source')==item['source'] and dec.get('issue')==item['issue'] and dec.get('id')==m['id'] and dec.get('version')==m['version'],'wrong approval')
        require(set(dec.get('ack',[]))==MANUAL and all(HEX.fullmatch(dec.get(k,'')) for k in ['report_sha256','evidence_sha256']) and re.fullmatch(r'[0-9a-f]{40}',dec.get('source_commit','')),'incomplete decision')
        require(timedelta(0)<=utc()-timestamp(dec['decided_at'])<=timedelta(days=1),'decision older than 24h')
        require(args.report and args.vm_evidence and digest(read(args.report,16384))==dec['report_sha256'] and digest(read(args.vm_evidence,16384))==dec['evidence_sha256'],'decision artifacts missing/changed')
        reviewed_evidence(read(args.report,16384),read(args.vm_evidence,16384),sha,item,m)
        require(sha not in blocks,'revoked artifact cannot return')
        old=next((x for x in rows if x['id']==m['id']),None)
        if old:
            require(tuple(map(int,m['version'].split('.')))>tuple(map(int,old['version'].split('.'))), 'same/older version cannot replace approved bytes')
            rows.remove(old)
        entry={k:m[k] for k in ['id','version','name','description','permissions']}
        entry.update({'sha256':sha,'size':len(raw),'path':f'packages/{sha}.tropoplugin','reviewed_at':dec['decided_at'],'review_id':item['issue']})
        rows.append(entry);pending=raw
    elif args.action=='revoke':
        h=args.confirm_sha256
        require(prev and h and HEX.fullmatch(h) and h not in blocks,'explicit unseen SHA required')
        blocks.add(h);rows=[e for e in rows if e['sha256']!=h]
    elif args.action=='renew':require(bool(prev),'cannot renew nonexistent registry')
    elif args.action=='init':require(not prev,'cannot reinitialize existing registry')
    now=utc()
    idx={'schema':1,'sequence':idx['sequence']+1,'published_at':iso(now),'expires_at':iso(now+timedelta(days=args.valid_days)),
         'plugins':sorted(rows,key=lambda x:x['id']),'revoked':sorted(blocks)}
    with tempfile.TemporaryDirectory(prefix='.registry-stage-',dir=dest.parent) as temp:
        tmp=Path(temp)/'release';tmp.mkdir();(tmp/'packages').mkdir()
        for e in rows:
            data=pending if pending is not None and digest(pending)==e['sha256'] else read(prev/e['path'],LIMIT)
            require(digest(data)==e['sha256'],'package changed while staging')
            write_new(tmp/e['path'],data)
        data=encoded(idx);write_new(tmp/'registry.json',data)
        members=[tmp/'packages',tmp/'registry.json']
        if not args.prepare_only:
            write_new(tmp/'registry.sig',openssl('dgst','-sha256','-sign',key,data=data))
            require(verify_registry(tmp,pub)==idx,'post-sign verification failed')
            members.append(tmp/'registry.sig')
        # dest created empty by this process; exclusive reservation, no replacing another staging dir.
        dest.mkdir(mode=0o700)
        for f in members:
            f.rename(dest/f.name)
    return {'state':'awaiting-external-signature' if args.prepare_only else 'staged-offline','sequence':idx['sequence'],'plugins':len(rows),'revoked':len(blocks),'registry_sha256':digest(data)}


def seal(args):
    # The hardware/DPAPI/offline signer supplies only the standard detached signature.
    d=Path(args.candidate);sig=Path(args.signature);pub=Path(args.public_key);dest=Path(args.out)
    require(not d.is_symlink() and d.is_dir() and not dest.exists() and not dest.is_symlink() and dest.parent.is_dir(),'candidate or output path invalid')
    raw=read(d/'registry.json',MAX_REGISTRY)
    require(args.confirm_registry_sha256==digest(raw),'confirm the exact external signing payload')
    idx=verify_registry(d,pub,sig)
    require(timestamp(idx['published_at'])<=utc()<timestamp(idx['expires_at']),'release not currently valid')
    with tempfile.TemporaryDirectory(prefix='.registry-seal-',dir=dest.parent) as temp:
        tmp=Path(temp)/'release';tmp.mkdir();(tmp/'packages').mkdir()
        write_new(tmp/'registry.json',raw);write_new(tmp/'registry.sig',read(sig,512))
        for e in idx['plugins']:write_new(tmp/e['path'],read(d/e['path'],LIMIT))
        require(verify_registry(tmp,pub)==idx,'post-copy signature or package mismatch')
        dest.mkdir(mode=0o700)
        for f in (tmp/'packages',tmp/'registry.json',tmp/'registry.sig'):f.rename(dest/f.name)
    return {'state':'staged-offline','sequence':idx['sequence'],'plugins':len(idx['plugins']),'registry_sha256':digest(raw)}


def main():
    parser=argparse.ArgumentParser(description=__doc__);subs=parser.add_subparsers(dest='operation',required=True)
    p=subs.add_parser('intake');p.add_argument('--body',required=True);p.add_argument('--issue',required=True);p.add_argument('--into',required=True);p.set_defaults(func=intake)
    p=subs.add_parser('scan');p.add_argument('--case',required=True);p.add_argument('--report',required=True);p.set_defaults(func=scan)
    p=subs.add_parser('decision');p.add_argument('verdict',choices=['approved','rejected']);p.add_argument('--case',required=True);p.add_argument('--output',required=True);p.add_argument('--confirm-sha256',required=True)
    p.add_argument('--report');p.add_argument('--vm-evidence');p.add_argument('--ack',action='append',default=[]);p.add_argument('--source-commit');p.add_argument('--reason');p.set_defaults(func=decision)
    p=subs.add_parser('catalog');p.add_argument('action',choices=['init','approve','revoke','renew']);p.add_argument('--previous');p.add_argument('--expect-sequence',type=int,required=True)
    for k in ['public-key','out','confirm-action']:p.add_argument('--'+k,required=True)
    group=p.add_mutually_exclusive_group(required=True);group.add_argument('--signing-key');group.add_argument('--prepare-only',action='store_true')
    for k in ['case','decision','confirm-sha256','report','vm-evidence']:p.add_argument('--'+k)
    p.add_argument('--valid-days',type=int,default=14);p.set_defaults(func=catalog)
    p=subs.add_parser('seal');p.set_defaults(func=seal)
    for k in ['candidate','signature','public-key','confirm-registry-sha256','out']:p.add_argument('--'+k,required=True)
    args=parser.parse_args()
    try:
        print(json.dumps(args.func(args),sort_keys=True));return 0
    except (ValueError,TypeError,KeyError,OSError,RecursionError,binascii.Error,subprocess.SubprocessError) as err:
        # Keep terminal/log output free of any author-supplied control sequences.
        message=str(err).encode('unicode_escape',errors='backslashreplace').decode('ascii')[:280]
        print(json.dumps({'error':message}),file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
