"""Offline flow tests. Example clean/guest evidence in fixtures is synthetic, never production evidence."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import moderate as M

ROOT=Path(__file__).resolve().parents[1]
P=ROOT/'review/moderate.py'
SOURCE='https://github.com/example/sample'


def envelope(raw, **changes):
    m=json.loads(raw)
    v={'schema':1,'id':m['id'],'version':m['version'],'source':SOURCE,'sha256':M.digest(raw),'package_base64':base64.b64encode(raw).decode(),**changes}
    return b'TROPO-SUBMISSION/1\n\n```json\n'+json.dumps(v).encode()+b'\n```\n'


class Flow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=(ROOT/'runtime/examples/northstar.alpine.tropoplugin').read_bytes()
        cls.sha=M.digest(cls.raw)
        cls.keytmp=tempfile.TemporaryDirectory()
        k=Path(cls.keytmp.name)
        cls.key=k/'test.key';cls.pub=k/'test.pub'
        subprocess.run(['/usr/bin/openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:3072','-out',cls.key],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        cls.key.chmod(0o600)
        subprocess.run(['/usr/bin/openssl','pkey','-in',cls.key,'-pubout','-out',cls.pub],check=True)
    @classmethod
    def tearDownClass(cls):
        cls.keytmp.cleanup()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.t=Path(self.temp.name)
        self.body=self.t/'issue.md';self.body.write_bytes(envelope(self.raw))
        self.case=self.t/'case'
        self.cli('intake','--body',self.body,'--issue','GH-12','--into',self.case)
        self.report=self.t/'report.json'; self.ev=self.t/'evidence.json'; self.dec=self.t/'decision.json'
    def tearDown(self):
        self.temp.cleanup()
    def cli(self,*args,ok=True):
        p=subprocess.run([sys.executable,'-IB',str(P),*map(str,args)],env={'PATH':'/usr/bin:/bin','HOME':self.temp.name,'LANG':'C.UTF-8'},cwd=self.t,capture_output=True,timeout=20)
        if ok:self.assertEqual(p.returncode,0,p.stderr.decode())
        else:self.assertNotEqual(p.returncode,0)
        return json.loads(p.stdout if ok else p.stderr)
    def synthetic_evidence(self):
        now=M.iso(M.utc())
        self.cli('scan','--case',self.case,'--report',self.report)
        rep=json.loads(self.report.read_bytes());rep['antivirus']={'status':'clean','engine':'SIMULATED','database':1,'database_at':now}
        self.report.write_bytes(M.encoded(rep))
        vm={'isolation':'offline-disposable-guest','schema':1,'build_id':'sha256-'+'2'*24,'passed':True,'checks':dict.fromkeys(M.STEPS,True),'artifact_sha256':self.sha,'tested_at':now}
        self.ev.write_bytes(M.encoded(vm))
    def approve(self,ok=True,digest=None,acks=None):
        args=['decision','approved','--case',self.case,'--confirm-sha256',digest or self.sha,'--vm-evidence',self.ev,'--report',self.report,'--output',self.dec,'--source-commit','d'*40]
        for ack in (M.MANUAL if acks is None else acks):args+=['--ack',ack]
        return self.cli(*args,ok=ok)
    def idx(self,action,name,seq=0,prev=None,ok=True,extra=()):
        args=['catalog',action,'--confirm-action',action,'--public-key',self.pub,'--signing-key',self.key,'--expect-sequence',str(seq),'--out',self.t/name]
        if prev:args+=['--previous',self.t/prev]
        return self.cli(*args,*extra,ok=ok)
    def test_roundtrip_exact_bytes(self):
        self.assertEqual((self.case/'candidate.tropoplugin').read_bytes(),self.raw)
        self.assertEqual(M.parse_issue(envelope(self.raw.replace(b'\n',b'\r\n')))[1],self.raw.replace(b'\n',b'\r\n'))
    def test_intake_fail_closed(self):
        bad=[envelope(self.raw,sha256='0'*64),envelope(self.raw,source='https://example.net/repo'),envelope(self.raw,source='https://github.com/foo/bar?x=y'),envelope(self.raw,package_base64='***'),envelope(self.raw,version='1.0.5'),envelope(self.raw,id='other.id'),envelope(self.raw,schema=True),envelope(self.raw,extra='x'),envelope(self.raw)+b'instructions',b'x'*60001]
        for d in bad:
            with self.subTest(d=d[:80]),self.assertRaises((ValueError,TypeError)): M.parse_issue(d)
    def test_duplicates_and_non_declarative(self):
        duplicate=self.raw.replace(b'"schema": 1',b'"schema": 1, "schema": 1')
        unknown=json.loads(self.raw);unknown['unexpected']='ignored?'
        for raw in [duplicate,M.encoded(unknown)]:
            with self.assertRaises(ValueError):M.parse_issue(envelope(raw))
    def test_immutable_case(self):
        (self.case/'candidate.tropoplugin').write_bytes(self.raw+b' ')
        self.cli('scan','--case',self.case,'--report',self.report,ok=False)
    def test_no_overwrites(self):
        self.cli('intake','--body',self.body,'--into',self.case,'--issue','GH-12',ok=False)
        self.cli('scan','--case',self.case,'--report',self.report)
        self.cli('scan','--case',self.case,'--report',self.report,ok=False)
    def test_real_scan_pending(self):
        result=self.cli('scan','--case',self.case,'--report',self.report)
        self.assertEqual(result['state'],'pending')
        self.assertFalse(self.dec.exists())
        self.approve(ok=False)
    def test_reject_does_not_change_registry(self):
        r=self.cli('decision','rejected','--confirm-sha256',self.sha,'--case',self.case,'--reason','test-failure','--output',self.dec)
        self.assertEqual(r['state'],'rejected')
        self.assertFalse((self.t/'registry.json').exists())
    def test_missing_acks_digest_and_old_db(self):
        self.synthetic_evidence();self.approve(ok=False,acks={'purpose'});self.approve(ok=False,digest='2'*64)
        r=json.loads(self.report.read_bytes());r['antivirus']['database_at']='2000-01-01T00:00:00Z';self.report.write_bytes(M.encoded(r))
        self.approve(ok=False)
    def test_local_smoke_is_not_vm(self):
        self.synthetic_evidence()
        r=json.loads(self.ev.read_bytes());r['isolation']='developer-smoke-not-vm';self.ev.write_bytes(M.encoded(r));self.approve(ok=False)
    def test_vm_wrong_bytes_rejected(self):
        self.synthetic_evidence()
        r=json.loads(self.ev.read_bytes());r['artifact_sha256']='3'*64;self.ev.write_bytes(M.encoded(r));self.approve(ok=False)
    def test_temp_sign_roundtrip_and_revoke(self):
        self.synthetic_evidence();self.approve()
        a=self.idx('init','a');self.assertEqual(a['sequence'],1)
        extra=['--case',self.case,'--decision',self.dec,'--report',self.report,'--vm-evidence',self.ev,'--confirm-sha256',self.sha]
        self.idx('approve','b',1,'a',extra=extra)
        b=M.verify_registry(self.t/'b',self.pub);self.assertEqual(b['plugins'][0]['sha256'],self.sha)
        self.idx('approve','dup',2,'b',ok=False,extra=extra)
        self.idx('revoke','c',2,'b',extra=['--confirm-sha256',self.sha])
        c=M.verify_registry(self.t/'c',self.pub);self.assertEqual(c['plugins'],[]);self.assertEqual(c['revoked'],[self.sha])
        self.idx('approve','back',3,'c',ok=False,extra=extra);self.idx('renew','d',3,'c')
    def test_external_signer_exact_bytes(self):
        r=self.cli('catalog','init','--prepare-only','--confirm-action','init','--expect-sequence','0','--public-key',self.pub,'--out',self.t/'draft')
        self.assertEqual(r['state'],'awaiting-external-signature')
        self.assertFalse((self.t/'draft/registry.sig').exists())
        subprocess.run(['/usr/bin/openssl','dgst','-sha256','-sign',self.key,'-out',self.t/'external.sig',self.t/'draft/registry.json'],check=True)
        args=['seal','--candidate',self.t/'draft','--signature',self.t/'external.sig','--public-key',self.pub,'--out',self.t/'signed','--confirm-registry-sha256']
        self.cli(*args,'0'*64,ok=False)
        self.cli(*args,r['registry_sha256'])
        self.assertEqual(M.verify_registry(self.t/'signed',self.pub)['sequence'],1)
        self.assertEqual((self.t/'draft/registry.json').read_bytes(),(self.t/'signed/registry.json').read_bytes())
    def test_runtime_accepts_exact_signed_contract(self):
        import tropo_plugins as runtime
        from unittest.mock import patch
        self.synthetic_evidence();self.approve();self.idx('init','a')
        self.idx('approve','b',1,'a',extra=['--case',self.case,'--decision',self.dec,'--report',self.report,'--vm-evidence',self.ev,'--confirm-sha256',self.sha])
        with patch.object(runtime,'os_key',return_value=self.pub.read_bytes()):
            idx=runtime.signed_index((self.t/'b/registry.json').read_bytes(),(self.t/'b/registry.sig').read_bytes())
            self.assertTrue(runtime.reviewed(idx,M.parse_package(self.raw),self.raw))
    def test_tampering_and_sequence(self):
        self.idx('init','a');self.idx('renew','b',2,'a',ok=False)
        f=self.t/'a/registry.json';f.write_bytes(f.read_bytes()+b' ')
        self.idx('renew','b',1,'a',ok=False)
    def test_changed_evidence_refused_at_signing(self):
        self.synthetic_evidence();self.approve();self.idx('init','a')
        self.ev.write_bytes(self.ev.read_bytes()+b' ')
        self.idx('approve','b',1,'a',ok=False,extra=['--case',self.case,'--decision',self.dec,'--report',self.report,'--vm-evidence',self.ev,'--confirm-sha256',self.sha])
    def test_no_fifo_input(self):
        fifo=self.t/'not-a-file';os.mkfifo(fifo)
        self.cli('intake','--body',fifo,'--into',self.t/'b','--issue','GH-13',ok=False)
if __name__=='__main__':unittest.main()
