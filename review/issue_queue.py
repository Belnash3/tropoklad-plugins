#!/usr/bin/env python3
"""Read-only public GitHub Issue queue. No credentials, uploads, downloads from author URLs, or package execution."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import urllib.parse
import urllib.request
from urllib.error import HTTPError, URLError

from moderate import parse_issue, utc, iso, timestamp, require

REPO='Belnash3/tropoklad-plugins'
ENDPOINT='https://api.github.com/repos/'+REPO+'/issues'
START='1970-01-01T00:00:00Z'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def github(params):
    url=ENDPOINT+'?'+urllib.parse.urlencode(params)
    req=urllib.request.Request(url,headers={'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'Tropoklad-plugins-inbox/1'})
    # Fixed endpoint, standard CA, no redirects or tokens. Resource limits include invalid submissions.
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=12) as res:
        require(res.status==200,'unexpected API response')
        raw=res.read(4*1024*1024+1)
        require(len(raw)<=4*1024*1024,'response too large')
    return json.loads(raw)


def scan(query, since, pages=20):
    import datetime
    timestamp(since)
    # GitHub's "since" is strict; overlap handles timestamp granularity and repeat events.
    overlap=max(timestamp(START),timestamp(since)-datetime.timedelta(minutes=5))
    result=[];high=since
    for page in range(1,pages+1):
        batch=query({'state':'all','sort':'updated','direction':'asc','since':iso(overlap),'per_page':25,'page':page})
        require(type(batch) is list and len(batch)<=25,'invalid issue page')
        for issue in batch:
            require(type(issue) is dict and type(issue.get('number')) is int and issue['number']>0,'invalid issue')
            t=issue.get('updated_at','');timestamp(t);high=max(high,t)
            body=issue.get('body') or ''
            if 'pull_request' in issue or type(body) is not str or not body.startswith('TROPO-SUBMISSION/1'):
                continue
            raw=body.encode('utf-8')
            rec={'number':issue['number'],'updated_at':t,'state':issue.get('state'),'body_sha256':hashlib.sha256(raw).hexdigest(),
                 'status':'invalid','url':f'https://github.com/{REPO}/issues/{issue["number"]}'}
            try:
                env,_=parse_issue(raw)
                rec.update(status='needs-review',id=env['id'],version=env['version'],sha256=env['sha256'])
            except (ValueError,TypeError,KeyError,RecursionError):pass
            result.append(rec)
        if len(batch)<25:return result,high
    raise ValueError('page budget exhausted; keep cursor unchanged, use a larger budget or a narrower trusted window')


def open_db(folder):
    folder=Path(folder).absolute()
    require(not folder.is_relative_to(Path(__file__).resolve().parents[1]),'state must live outside source repository')
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    require(not folder.is_symlink() and folder.stat().st_uid==os.getuid() and folder.stat().st_mode & 0o077==0,'queue directory must be owner-only')
    db=folder/'github-queue.sqlite'
    if db.exists():require(not db.is_symlink() and db.is_file() and db.stat().st_nlink==1 and db.stat().st_uid==os.getuid(),'unsafe queue file')
    conn=sqlite3.connect(db,timeout=8)
    conn.executescript('CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL); CREATE TABLE IF NOT EXISTS inbox(issue INTEGER NOT NULL, digest TEXT NOT NULL, data TEXT NOT NULL, ack INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(issue,digest));')
    return conn


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--state',required=True,type=Path);s=p.add_subparsers(dest='operation',required=True)
    poll=s.add_parser('poll');poll.add_argument('--pages',type=int,default=20)
    s.add_parser('list')
    ack=s.add_parser('ack');ack.add_argument('--number',type=int,required=True);ack.add_argument('--body-sha256',required=True)
    args=p.parse_args();os.umask(0o077)
    try:
        db=open_db(args.state)
        try:
            if args.operation=='poll':
                require(1<=args.pages<=100,'invalid page budget')
                row=db.execute("SELECT v FROM meta WHERE k='since'").fetchone()
                events,watermark=scan(github,row[0] if row else START,args.pages)
                with db:
                    for e in events:
                        db.execute('INSERT OR IGNORE INTO inbox(issue,digest,data) VALUES(?,?,?)',(e['number'],e['body_sha256'],json.dumps(e,sort_keys=True)))
                    db.execute("INSERT INTO meta VALUES('since',?) ON CONFLICT(k) DO UPDATE SET v=max(v,excluded.v)",(watermark,))
            elif args.operation=='ack':
                require(args.number>0 and re.fullmatch('[a-f0-9]{64}',args.body_sha256),'invalid receipt')
                with db:
                    cur=db.execute('UPDATE inbox SET ack=1 WHERE issue=? AND digest=?',(args.number,args.body_sha256))
                    require(cur.rowcount==1,'receipt not found')
            count=db.execute('SELECT count(*) FROM inbox WHERE ack=0').fetchone()[0]
            rows=[json.loads(r[0]) for r in db.execute('SELECT data FROM inbox WHERE ack=0 ORDER BY issue,digest LIMIT 50')]
            print(json.dumps({'pending_count':count,'items':rows},sort_keys=True))
        finally:db.close()
        return 0
    except (ValueError,TypeError,KeyError,OSError,HTTPError,URLError,sqlite3.Error) as e:
        print(json.dumps({'error':str(e)},ensure_ascii=True),file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
