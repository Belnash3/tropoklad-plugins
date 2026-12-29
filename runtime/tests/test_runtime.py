"""Offline v1 acceptance tests. No host installation, real user files or network."""
import base64
import contextlib
import copy
import datetime as dt
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
sys.dont_write_bytecode=True
import tropo_plugins as t
CLI=str(ROOT/"tropo-plugins")
EXAMPLE=ROOT/"examples/northstar.alpine.tropoplugin"
OTHER=ROOT/"examples/atlas.pulse.tropoplugin"


class ManifestTests(unittest.TestCase):
    def setUp(self):self.m=t.parse_package(EXAMPLE.read_bytes())
    def rejects(self,change):
        obj=copy.deepcopy(self.m);change(obj)
        with self.assertRaises(ValueError):t.parse_package(json.dumps(obj).encode())
    def test_examples(self):
        for f in ROOT.glob("examples/*.tropoplugin"):
            self.assertEqual(t.parse_package(f.read_bytes())["schema"],1)
    def test_lengths_and_encoding(self):
        for raw in (b"",b" "*32769,b"{}\xff",b"\xef\xbb\xbf{}",b'{"schema":NaN}',b"["*5000+b"]"*5000):
            with self.subTest(length=len(raw)),self.assertRaises(ValueError):t.parse_package(raw)
    def test_duplicate_keys(self):
        for raw in (EXAMPLE.read_bytes().replace(b'"schema": 1',b'"schema": 1,"schema":1'),
                    EXAMPLE.read_bytes().replace(b'"theme": {',b'"theme":{},"theme": {')):
            with self.assertRaises(ValueError):t.parse_package(raw)
    def test_id_version_and_text(self):
        for key,vals in {"id":("../bad","Demo.Test","x.demo-","foo.bar.baz"),"version":("v1","1.00.0","1.0.9999999"),
                         "name":(""," leading","spoof\u202e","x"*81),"schema":(True,2)}.items():
            for value in vals:self.rejects(lambda o:o.update({key:value}))
    def test_no_opaque_code_or_unused_grants(self):
        for change in (lambda o:o.update(entrypoint="run.py"),lambda o:o["contributions"].update(script="cmd"),
                       lambda o:o["permissions"].append("menu.register"),lambda o:o["permissions"].clear(),
                       lambda o:o["permissions"].append("theme.palette"),lambda o:o["permissions"].append("shell"),
                       lambda o:o["contributions"]["theme"].update(accent="url(file:///etc/test)")):
            self.rejects(change)
    def test_bad_menu_and_panel(self):
        base=t.parse_package(OTHER.read_bytes())
        for fn in (lambda o:o["contributions"]["menu"][0]["action"].update(args=[]),
                   lambda o:o["contributions"]["menu"][0]["action"].update(desktop_id="/tmp/user.desktop"),
                   lambda o:o["contributions"]["menu"][0]["action"].update(type="shell"),
                   lambda o:o["contributions"]["panel"][0].update(metric="network"),
                   lambda o:o["contributions"].update(menu=[])):
            obj=copy.deepcopy(base);fn(obj)
            with self.assertRaises(ValueError):t.parse_package(json.dumps(obj).encode())


@unittest.skipIf(os.geteuid()==0,"runtime refuses root")
class CLITests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.env=dict(os.environ,XDG_STATE_HOME=str(self.root/"state"))
        self.h=t.digest(EXAMPLE.read_bytes());self.id="northstar.alpine"
    def cli(self,*args,ok=True):
        p=subprocess.run([CLI,*map(str,args)],env=self.env,capture_output=True,text=True,timeout=10)
        self.assertEqual(p.returncode,0 if ok else 2,(p.stdout,p.stderr))
        return json.loads(p.stdout) if ok else p.stderr
    def install(self):
        return self.cli("install-local",EXAMPLE,"--sha256",self.h,"--unreviewed","--grant","theme.palette")
    def test_sdk_and_inspect(self):
        self.assertEqual(self.cli("inspect",EXAMPLE)["sha256"],self.h)
        self.assertEqual(self.cli("permissions")["schema"],1)
        self.assertFalse((self.root/"state").exists())
    def test_scaffold_all_types(self):
        for kind in ("menu","panel","theme"):
            m=self.cli("init","demo.example","--kind",kind)
            self.assertEqual(list(t.parse_package(json.dumps(m).encode())["contributions"]),[kind])
        self.cli("init","../bad","--kind","theme",ok=False)
    def test_local_lifecycle(self):
        self.assertEqual(self.install()["trust"],"local-unreviewed")
        self.assertFalse(self.cli("list")["plugins"][0]["active"])
        self.assertEqual(self.cli("contributions","theme"),{"theme":[]})
        self.cli("enable",self.id,"--sha256",self.h)
        item=self.cli("contributions","theme")["theme"][0]
        self.assertEqual((item["id"],item["trust"],item["index"],item["accent"]),(self.id,"local-unreviewed",0,"#72E2AE"))
        self.assertTrue(self.cli("show",self.id)["active"])
        self.cli("disable",self.id)
        self.assertEqual(self.cli("contributions","theme"),{"theme":[]})
        self.cli("uninstall",self.id,"--sha256",self.h)
        self.assertEqual(self.cli("list"),{"plugins":[]})
    def test_grants_sha_and_warning(self):
        for opts in (["--sha256",self.h,"--grant","theme.palette"],["--unreviewed","--sha256",self.h],
                    ["--unreviewed","--sha256","0"*64,"--grant","theme.palette"],
                    ["--unreviewed","--sha256",self.h,"--grant","theme.palette","--grant","theme.palette"]):
            self.cli("install-local",EXAMPLE,*opts,ok=False)
        self.assertEqual(self.cli("list"),{"plugins":[]})
    def test_replace_resets_and_confirm_hash(self):
        self.install();self.cli("enable",self.id,"--sha256",self.h)
        mod=self.root/"new.tropoplugin";new=EXAMPLE.read_bytes().replace(b"1.0.0",b"1.1.0");mod.write_bytes(new);nh=t.digest(new)
        args=("install-local",mod,"--sha256",nh,"--unreviewed","--grant","theme.palette")
        self.cli(*args,ok=False);self.cli(*args,"--replace-sha256","0"*64,ok=False)
        self.cli(*args,"--replace-sha256",self.h)
        self.assertFalse(self.cli("show",self.id)["enabled"])
        self.cli("enable",self.id,"--sha256",self.h,ok=False)
        self.cli("uninstall",self.id,"--sha256",self.h,ok=False)
    def test_multi_contribution(self):
        inf=self.cli("inspect",OTHER);h=inf["sha256"];m=inf["manifest"]
        argv=["install-local",OTHER,"--sha256",h,"--unreviewed"]
        for p in m["permissions"]:argv += ["--grant",p]
        self.cli(*argv);self.cli("enable",m["id"],"--sha256",h)
        cs=self.cli("contributions");self.assertEqual(len(cs["panel"]),2);self.assertEqual(len(cs["menu"]),1)
        self.assertEqual(cs["menu"][0]["action"]["desktop_id"],"org.xfce.Thunar.desktop")
        self.cli("launch",m["id"],"99","--sha256",h,ok=False)
        self.cli("launch",m["id"],"0","--sha256","0"*64,ok=False)
    def test_local_file_and_state_guards(self):
        l=self.root/"link.tropoplugin";l.symlink_to(EXAMPLE);self.cli("inspect",l,ok=False)
        fifo=self.root/"fifo.tropoplugin";os.mkfifo(fifo);self.cli("inspect",fifo,ok=False)
        self.install();path=self.root/"state/tropoklad/plugins/v1/state.json"
        self.assertEqual(path.stat().st_mode & 0o777,0o600)
        path.chmod(0o644);self.cli("list",ok=False)
        path.unlink();target=self.root/"outside";target.write_text("KEEP");path.symlink_to(target);self.cli("list",ok=False)
        self.assertEqual(target.read_text(),"KEEP")
    def test_invalid_state_path(self):
        target=self.root/"dst";target.mkdir();(self.root/"state").symlink_to(target)
        self.cli("install-local",EXAMPLE,"--sha256",self.h,"--unreviewed","--grant","theme.palette",ok=False)
        self.assertEqual(list(target.iterdir()),[])
    def test_no_store_key_in_user_env(self):
        raw=self.root/"registry.json";raw.write_text("{}");sig=self.root/"registry.sig";sig.write_bytes(b"x"*384)
        self.env["TROPO_PLUGINS_PUBLIC_KEY"]=str(self.root/"untrusted-public-key")
        self.cli("install-reviewed",EXAMPLE,"--sha256",self.h,"--grant","theme.palette","--registry",raw,"--signature",sig,ok=False)
        self.assertEqual(self.cli("list"),{"plugins":[]})
    def test_locked_concurrent_installs(self):
        argv=[CLI,"install-local",str(EXAMPLE),"--unreviewed","--sha256",self.h,"--grant","theme.palette"]
        ps=[subprocess.Popen(argv,env=self.env,stdout=subprocess.PIPE,stderr=subprocess.PIPE) for _ in range(5)]
        for p in ps:p.communicate(timeout=10)
        self.assertEqual(sorted(p.returncode for p in ps),[0,2,2,2,2]);self.assertEqual(len(self.cli("list")["plugins"]),1)


@unittest.skipUnless(Path("/usr/bin/openssl").exists() and os.geteuid()!=0,"requires openssl and non-root")
class RegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.keys.cleanup)
        cls.priv=Path(cls.keys.name)/"test-only.key"
        subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:3072","-out",str(cls.priv)],capture_output=True,check=True)
        cls.pub=subprocess.check_output(["openssl","pkey","-in",str(cls.priv),"-pubout"])
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name)
        env=mock.patch.dict(os.environ,XDG_STATE_HOME=str(self.p/"state"));env.start();self.addCleanup(env.stop)
        pin=mock.patch.object(t,"os_key",return_value=self.pub);pin.start();self.addCleanup(pin.stop)
        self.h=t.digest(EXAMPLE.read_bytes());self.m=t.parse_package(EXAMPLE.read_bytes())
    def idx(self,seq=1,revoked=False,delta=dt.timedelta(days=2)):
        now=dt.datetime.now(dt.timezone.utc).replace(microsecond=0)-dt.timedelta(seconds=5)
        enc=lambda v:v.strftime("%Y-%m-%dT%H:%M:%SZ")
        m=self.m;h=self.h
        r={k:m[k] for k in ("id","version","name","description","permissions")}
        r.update(sha256=h,size=EXAMPLE.stat().st_size,path=f"packages/{h}.tropoplugin",reviewed_at=enc(now),review_id="GH-1")
        return {"schema":1,"sequence":seq,"published_at":enc(now),"expires_at":enc(now+delta),"plugins":[] if revoked else [r],"revoked":[h] if revoked else []}
    def sign(self,d):
        raw=json.dumps(d).encode();(self.p/"registry.json").write_bytes(raw)
        sig=subprocess.check_output(["openssl","dgst","-sha256","-sign",str(self.priv)],input=raw);(self.p/"registry.sig").write_bytes(sig)
        return raw,sig
    def index_args(self):return ["--registry",str(self.p/"registry.json"),"--signature",str(self.p/"registry.sig")]
    def run_main(self,*argv,ok=True):
        o=io.StringIO();e=io.StringIO()
        with contextlib.redirect_stdout(o),contextlib.redirect_stderr(e):rc=t.main([str(a) for a in argv])
        self.assertEqual(rc,0 if ok else 2,(o.getvalue(),e.getvalue()))
        return json.loads(o.getvalue()) if ok else e.getvalue()
    def test_reviewed_lifecycle_and_revocation(self):
        self.sign(self.idx());args=self.index_args()
        self.run_main("install-reviewed",EXAMPLE,*args,"--sha256",self.h,"--grant","theme.palette")
        self.run_main("enable",self.m["id"],"--sha256",self.h)
        self.assertEqual(self.run_main("contributions","theme")["theme"][0]["trust"],"reviewed")
        self.sign(self.idx(2,revoked=True));self.run_main("refresh",*args)
        self.assertEqual(self.run_main("show",self.m["id"])["status"],"revoked")
        self.assertEqual(self.run_main("contributions","theme")["theme"],[])
        self.run_main("install-local",EXAMPLE,"--unreviewed","--replace-sha256",self.h,"--sha256",self.h,"--grant","theme.palette",ok=False)
        self.sign(self.idx());self.run_main("refresh",*args,ok=False)
    def test_mismatch_and_staleness(self):
        d=self.idx();raw,sig=self.sign(d)
        with self.assertRaises(ValueError):t.signed_index(raw+b" ",sig)
        self.sign(self.idx(delta=dt.timedelta(seconds=1)));self.run_main("refresh",*self.index_args(),ok=False)
        d=self.idx();d["plugins"][0]["size"]+=1;self.sign(d)
        self.run_main("install-reviewed",EXAMPLE,*self.index_args(),"--sha256",self.h,"--grant","theme.palette",ok=False)
    def test_duplicate_and_same_sequence(self):
        d=self.idx();self.sign(d);self.run_main("refresh",*self.index_args())
        d["plugins"][0]["review_id"]="GH-2";self.sign(d);self.run_main("refresh",*self.index_args(),ok=False)
        d["sequence"]=2;d["plugins"].append(d["plugins"][0]);self.sign(d);self.run_main("refresh",*self.index_args(),ok=False)

if __name__=="__main__":unittest.main()
