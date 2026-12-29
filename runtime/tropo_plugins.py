"""Tropoklad Plugins 1: a bounded, declarative, offline plugin host (Linux)."""
import argparse
import base64
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import unicodedata

MAX_PACKAGE = 32768
MAX_REGISTRY = 1024 * 1024
MAX_INSTALLED = 128
ANCHOR = Path("/usr/share/tropoklad/plugins-v1/trusted-store.pub")
PERMS = {"menu.register", "launcher.open_app", "panel.read_system", "theme.palette"}
APPS = {
    "org.xfce.Thunar.desktop": "/usr/bin/thunar",
    "org.gnome.Nautilus.desktop": "/usr/bin/nautilus",
    "foot.desktop": "/usr/bin/foot",
    "org.gnome.Calculator.desktop": "/usr/bin/gnome-calculator",
    "org.xfce.Mousepad.desktop": "/usr/bin/mousepad",
    "org.gnome.Evince.desktop": "/usr/bin/evince",
    "firefox.desktop": "/usr/bin/firefox",
}
METRICS = {"cpu", "memory", "disk"}
ID = re.compile(r"[a-z](?:[a-z0-9-]{0,29}[a-z0-9])?\.[a-z](?:[a-z0-9-]{0,29}[a-z0-9])?\Z")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}\Z")
SHA = re.compile(r"[a-f0-9]{64}\Z")
COLOR = re.compile(r"#[a-fA-F0-9]{6}\Z")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def parse_json(raw, limit):
    require(type(raw) is bytes and 0 < len(raw) <= limit, "invalid file size")
    def pairs(xs):
        result = {}
        for k, v in xs:
            require(k not in result, "duplicate JSON property")
            result[k] = v
        return result
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=lambda x: require(False, "invalid JSON constant"))
    except (UnicodeError, RecursionError, json.JSONDecodeError) as e:
        raise ValueError("invalid UTF-8 JSON") from e


def fields(obj, required, optional=()):
    require(type(obj) is dict and set(required) <= obj.keys() <= set(required) | set(optional), "missing or unknown property")


def label(v, limit):
    require(type(v) is str and 0 < len(v) <= limit and v == v.strip() and
            not any(unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for c in v),
            "invalid display text")


def matches(pattern, value, msg):
    require(type(value) is str and pattern.fullmatch(value) is not None, msg)


def permissions(value):
    require(type(value) is list and len(value) <= len(PERMS) and all(type(x) is str and x in PERMS for x in value) and
            len(set(value)) == len(value), "invalid or duplicate permissions")


def parse_package(raw: bytes) -> dict:
    m = parse_json(raw, MAX_PACKAGE)
    fields(m, {"schema", "id", "name", "version", "description", "permissions", "contributions"})
    require(type(m["schema"]) is int and m["schema"] == 1, "unsupported plugin schema")
    matches(ID, m["id"], "invalid publisher.plugin ID")
    matches(VERSION, m["version"], "invalid version")
    label(m["name"], 80); label(m["description"], 600)
    permissions(m["permissions"]); used = set()
    c = m["contributions"]
    fields(c, (), ("menu", "panel", "theme"))
    require(bool(c), "no contributions")
    for group in ("menu", "panel"):
        if group not in c:
            continue
        items = c[group]
        require(type(items) is list and 0 < len(items) <= 16, "invalid contribution count")
        for item in items:
            if group == "menu":
                fields(item, {"label", "action"}); a = item["action"]
                fields(a, {"type", "desktop_id"})
                require(a["type"] == "open_app" and type(a["desktop_id"]) is str and a["desktop_id"] in APPS, "app is not allowlisted")
                used.update(("menu.register", "launcher.open_app"))
            else:
                fields(item, {"label", "metric"})
                require(type(item["metric"]) is str and item["metric"] in METRICS, "unknown metric")
                used.add("panel.read_system")
            label(item["label"], 80)
    if "theme" in c:
        fields(c["theme"], {"accent", "background", "foreground"})
        for value in c["theme"].values(): matches(COLOR, value, "invalid palette color")
        used.add("theme.palette")
    require(used == set(m["permissions"]), "declared permissions differ from required contributions")
    return m


def read_regular(path, limit, *, dir_fd=None, private=False):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open(path, flags, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_size <= limit, "not a bounded regular file")
        if private:
            require(st.st_uid == os.getuid() and st.st_nlink == 1 and not st.st_mode & 0o077, "unsafe state file")
        data = f.read(limit + 1)
        require(len(data) <= limit, "file too large")
        return data


def package_file(path):
    require(Path(path).suffix == ".tropoplugin", "expected a .tropoplugin file")
    raw = read_regular(path, MAX_PACKAGE)
    return raw, parse_package(raw)


@contextlib.contextmanager
def directory(path, *, create=False, private=False, anchor=False):
    """Walk with O_NOFOLLOW; never create directories through dangling links."""
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, "state directory must be absolute")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            try:
                new = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create: raise
                try: os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError: pass
                new = os.open(part, flags, dir_fd=fd)
            os.close(fd); fd = new
            st = os.fstat(fd)
            if anchor:
                require(st.st_uid == 0 and not st.st_mode & 0o022, "unsafe OS trust directory")
            elif private:
                require(st.st_uid in (0, os.getuid()) and (not st.st_mode & 0o022 or (st.st_uid == 0 and st.st_mode & stat.S_ISVTX)), "unsafe parent directory")
        if private:
            st = os.fstat(fd)
            require(st.st_uid == os.getuid() and not st.st_mode & 0o077, "state directory must be private")
        yield fd
    finally:
        os.close(fd)


def state_path():
    root = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local/state")
    return Path(root) / "tropoklad/plugins/v1"


def fresh():
    return {"schema": 1, "installed": {}, "sequence": 0, "registry_hash": "", "revoked": [], "snapshot": None}


@contextlib.contextmanager
def state(*, write=False):
    require(os.geteuid() != 0, "run as the desktop user, never root")
    with directory(state_path(), create=True, private=True) as d:
        lock = os.open("lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=d)
        try:
            st = os.fstat(lock)
            require(st.st_uid == os.getuid() and st.st_nlink == 1 and stat.S_ISREG(st.st_mode) and not st.st_mode & 0o077, "unsafe lock")
            fcntl.flock(lock, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
            try: s = parse_json(read_regular("state.json", 10*1024*1024, dir_fd=d, private=True), 10*1024*1024)
            except FileNotFoundError: s = fresh()
            fields(s, fresh().keys())
            require(type(s["schema"]) is int and s["schema"] == 1 and type(s["installed"]) is dict and len(s["installed"]) <= MAX_INSTALLED, "invalid state")
            require(type(s["sequence"]) is int and s["sequence"] >= 0 and type(s["revoked"]) is list and len(s["revoked"]) <= 4096 and
                    all(type(x) is str and SHA.fullmatch(x) for x in s["revoked"]), "invalid trust state")
            yield s
            if write:
                raw = json.dumps(s, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
                require(len(raw) <= 10*1024*1024, "state full")
                tmp = ".tmp-" + secrets.token_hex(16)
                fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=d)
                try:
                    with os.fdopen(fd, "wb") as f: f.write(raw); f.flush(); os.fsync(f.fileno())
                    os.replace(tmp, "state.json", src_dir_fd=d, dst_dir_fd=d)
                    os.fsync(d)
                finally:
                    try: os.unlink(tmp, dir_fd=d)
                    except FileNotFoundError: pass
        finally: os.close(lock)


def stamp(v):
    require(type(v) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", v), "invalid UTC timestamp")
    return dt.datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def os_key():
    try:
        with directory(ANCHOR.parent, anchor=True) as d:
            st = os.stat(ANCHOR.name, dir_fd=d, follow_symlinks=False)
            require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022, "unsafe OS trust key")
            return read_regular(ANCHOR.name, 8192, dir_fd=d)
    except FileNotFoundError as e:
        raise ValueError("store disabled: no OS-pinned review key") from e
    

def signature_check(raw, sig):
    require(len(sig) == 384, "expected RSA-3072 signature")
    key = os_key()
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp); (tmp/"sig").write_bytes(sig); (tmp/"pub").write_bytes(key)
        p=subprocess.run(["/usr/bin/openssl","dgst","-sha256","-verify",str(tmp/"pub"),"-signature",str(tmp/"sig")],
                         input=raw,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8,check=False)
        require(p.returncode == 0, "invalid registry signature")


def signed_index(raw, sig):
    require(0 < len(raw) <= MAX_REGISTRY, "invalid registry size")
    signature_check(raw, sig)
    d = parse_json(raw, MAX_REGISTRY)
    fields(d, {"schema","sequence","published_at","expires_at","plugins","revoked"})
    require(type(d["schema"]) is int and d["schema"] == 1 and type(d["sequence"]) is int and 0 < d["sequence"] <= 2**53-1,"invalid index")
    now=dt.datetime.now(dt.timezone.utc); since=stamp(d["published_at"]); expiry=stamp(d["expires_at"])
    require(since <= now < expiry, "registry expired or not yet valid")
    require(type(d["plugins"]) is list and len(d["plugins"]) <= 2048 and type(d["revoked"]) is list and len(d["revoked"]) <= 4096,"invalid registry entries")
    for h in d["revoked"]: matches(SHA,h,"invalid revoked digest")
    require(len(set(d["revoked"])) == len(d["revoked"]), "duplicate revocation")
    seen=set(); hashes=set(); revoked=set(d["revoked"])
    for row in d["plugins"]:
        fields(row,{"id","version","sha256","size","path","name","description","permissions","reviewed_at","review_id"})
        matches(ID,row["id"],"invalid catalog id"); matches(VERSION,row["version"],"invalid catalog version"); matches(SHA,row["sha256"],"invalid catalog SHA")
        require(row["id"] not in seen and row["sha256"] not in hashes and row["sha256"] not in revoked,"duplicate or revoked entry")
        seen.add(row["id"]);hashes.add(row["sha256"])
        require(row["path"] == "packages/"+row["sha256"]+".tropoplugin" and type(row["size"]) is int and 0 < row["size"] <= MAX_PACKAGE,"invalid catalog package")
        label(row["name"],80);label(row["description"],600);label(row["review_id"],96);permissions(row["permissions"])
        require(stamp(row["reviewed_at"]) <= since,"review time later than publication")
    return d


def refresh(s, raw, sig):
    d=signed_index(raw,sig); h=digest(raw); seq=d["sequence"]
    require(seq > s["sequence"] or (seq == s["sequence"] and h == s["registry_hash"]), "registry rollback or inconsistent sequence")
    revoked=sorted(set(s["revoked"])|set(d["revoked"]))
    require(len(revoked) <= 4096, "revocation history exceeds supported maximum")
    s.update(sequence=seq,registry_hash=h,revoked=revoked,snapshot=[base64.b64encode(raw).decode(),base64.b64encode(sig).decode()])
    for item in s["installed"].values():
        if item["sha256"] in revoked: item["enabled"]=False
    return d


def cached_index(s):
    v=s["snapshot"]
    require(type(v) is list and len(v)==2,"review store has no verified index")
    raw,sig=(base64.b64decode(x,validate=True) for x in v)
    d=signed_index(raw,sig)
    require(d["sequence"] == s["sequence"] and digest(raw)==s["registry_hash"],"inconsistent cached registry")
    return d


def reviewed(d,m,raw):
    h=digest(raw)
    for r in d["plugins"]:
        if r["id"] == m["id"] and r["sha256"] == h and r["size"] == len(raw) and all(
            r[k] == m[k] for k in ("name","description","version")) and set(r["permissions"]) == set(m["permissions"]):
            return True
    return False


def record(s, id):
    matches(ID,id,"invalid ID")
    it=s["installed"].get(id)
    require(it is not None, "not installed")
    fields(it,{"raw","enabled","trust","sha256"})
    require(it["trust"] in ("reviewed","local-unreviewed") and type(it["enabled"]) is bool,"invalid installed record")
    raw=base64.b64decode(it["raw"],validate=True)
    require(digest(raw)==it["sha256"], "installed package integrity error")
    m=parse_package(raw); require(m["id"]==id,"installed ID mismatch")
    return it,raw,m


def health(s,it,raw,m,cache):
    if it["sha256"] in s["revoked"]: return "revoked"
    if it["trust"] == "reviewed":
        if "index" not in cache:
            try: cache["index"] = cached_index(s)
            except (ValueError,OSError,subprocess.SubprocessError): cache["index"]=None
        if not cache["index"] or not reviewed(cache["index"],m,raw): return "review-unavailable"
    return "available"


def describe(s,id,cache):
    it,raw,m=record(s,id); status=health(s,it,raw,m,cache)
    return {"id":id,"name":m["name"],"version":m["version"],"sha256":it["sha256"],"trust":it["trust"],
            "permissions":m["permissions"],"enabled":it["enabled"],"active":it["enabled"] and status=="available","status":status}


def scaffold(id, kind):
    matches(ID, id, "invalid publisher.plugin ID")
    grants = {"theme":["theme.palette"], "panel":["panel.read_system"], "menu":["menu.register","launcher.open_app"]}
    fragment = {"theme":{"accent":"#72E2AE","background":"#0C201D","foreground":"#EDFFF4"},
                "panel":[{"label":"Оперативная память","metric":"memory"}],
                "menu":[{"label":"Открыть файлы","action":{"type":"open_app","desktop_id":"org.xfce.Thunar.desktop"}}]}
    result = {"schema":1,"id":id,"version":"1.0.0","name":id,"description":"Расширение Тропоклад ОС.",
              "permissions":grants[kind],"contributions":{kind:fragment[kind]}}
    return parse_package(json.dumps(result,ensure_ascii=False).encode())


def execute(a):
    if a.cmd=="init":return scaffold(a.id,a.kind)
    if a.cmd=="inspect":
        raw,m=package_file(a.file)
        return {"sha256":digest(raw),"size":len(raw),"manifest":m}
    if a.cmd=="permissions":return {"permissions":sorted(PERMS),"desktop_ids":sorted(APPS),"metrics":sorted(METRICS),"schema":1}
    if a.cmd=="refresh":
        raw=read_regular(a.registry,MAX_REGISTRY);sig=read_regular(a.signature,512)
        with state(write=True) as s: d=refresh(s,raw,sig);return {"sequence":d["sequence"],"entries":len(d["plugins"]),"revoked":len(s["revoked"])}
    if a.cmd in ("install-local","install-reviewed"):
        raw,m=package_file(a.file);h=digest(raw);id=m["id"]
        require(a.sha256==h,"SHA-256 confirmation mismatch")
        require(len(a.grant)==len(set(a.grant)) and set(a.grant)==set(m["permissions"]),"grant every requested permission exactly once")
        with state(write=True) as s:
            if a.cmd=="install-reviewed":
                d=refresh(s,read_regular(a.registry,MAX_REGISTRY),read_regular(a.signature,512))
                require(reviewed(d,m,raw),"not in signed reviewed registry");trust="reviewed"
            else:
                require(a.unreviewed,"explicit --unreviewed required");trust="local-unreviewed"
            require(h not in s["revoked"],"digest revoked")
            prev=s["installed"].get(id)
            if prev:
                require(a.replace_sha256 and a.replace_sha256==prev["sha256"],"replacement requires --replace-sha256 OLD")
            else:
                require(not a.replace_sha256 and len(s["installed"]) < MAX_INSTALLED,"unexpected replacement or capacity exceeded")
            s["installed"][id]={"raw":base64.b64encode(raw).decode(),"sha256":h,"trust":trust,"enabled":False}
            return {"id":id,"sha256":h,"enabled":False,"trust":trust}
    if a.cmd in ("enable","disable","uninstall"):
        with state(write=True) as s:
            it,raw,m=record(s,a.id)
            if a.cmd!="disable":require(a.sha256==it["sha256"],"installed SHA-256 confirmation mismatch")
            if a.cmd=="uninstall":
                del s["installed"][a.id];return {"id":a.id,"installed":False}
            if a.cmd=="enable":require(health(s,it,raw,m,{})=="available","revoked or unverified")
            it["enabled"]=a.cmd=="enable";return {"id":a.id,"enabled":it["enabled"],"trust":it["trust"]}
    with state() as s:
        cache={}
        if a.cmd=="list":return {"plugins":[describe(s,id,cache) for id in sorted(s["installed"])]}
        if a.cmd=="show":
            it,raw,m=record(s,a.id);return {**describe(s,a.id,cache),"manifest":m}
        if a.cmd=="contributions":
            result={g:[] for g in ("menu","panel","theme") if not a.group or a.group==g}
            for id in sorted(s["installed"]):
                it,raw,m=record(s,id)
                if not it["enabled"] or health(s,it,raw,m,cache)!="available":continue
                for group in result:
                    items=m["contributions"].get(group)
                    if items is None:continue
                    for i,item in enumerate([items] if group=="theme" else items):
                        result[group].append({"id":id,"sha256":it["sha256"],"trust":it["trust"],"index":i,**item})
            return result
        if a.cmd=="launch":
            it,raw,m=record(s,a.id)
            require(a.sha256==it["sha256"] and it["enabled"] and health(s,it,raw,m,cache)=="available","not enabled, changed or revoked")
            items=m["contributions"].get("menu",[])
            require(0<=a.index<len(items),"unknown menu action")
            desktop=items[a.index]["action"]["desktop_id"]; exe=APPS[desktop]
            require(Path(exe).is_file() and os.access(exe,os.X_OK),"application not installed")
            # Deliberately never invoke a shell or resolve applications from the caller's PATH.
            subprocess.Popen([exe],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True,start_new_session=True)
            return {"id":a.id,"launched":desktop}


def main(argv=None):
    p=argparse.ArgumentParser(description="Tropoklad declarative plugin manager v1")
    p.add_argument("--version",action="version",version="tropo-plugins 1.0.0")
    sub=p.add_subparsers(dest="cmd",required=True)
    q=sub.add_parser("init");q.add_argument("id");q.add_argument("--kind",choices=["theme","menu","panel"],default="theme")
    sub.add_parser("inspect").add_argument("file");sub.add_parser("permissions");sub.add_parser("list")
    sub.add_parser("show").add_argument("id")
    q=sub.add_parser("contributions");q.add_argument("group",nargs="?",choices=["menu","panel","theme"])
    for cmd in ("install-local","install-reviewed"):
        q=sub.add_parser(cmd);q.add_argument("file");q.add_argument("--sha256",required=True)
        q.add_argument("--grant",action="append",default=[]);q.add_argument("--replace-sha256")
        if cmd=="install-local":q.add_argument("--unreviewed",action="store_true",required=True)
        else:q.add_argument("--registry",required=True);q.add_argument("--signature",required=True)
    q=sub.add_parser("refresh");q.add_argument("--registry",required=True);q.add_argument("--signature",required=True)
    for cmd in ("enable","disable","uninstall","launch"):
        q=sub.add_parser(cmd);q.add_argument("id")
        if cmd=="launch":q.add_argument("index",type=int)
        if cmd!="disable":q.add_argument("--sha256",required=True)
    try:
        result=execute(p.parse_args(argv))
        print(json.dumps(result,ensure_ascii=False,allow_nan=False));return 0
    except (ValueError,OSError,subprocess.SubprocessError,KeyError,TypeError) as e:
        print(json.dumps({"error":str(e)},ensure_ascii=True),file=sys.stderr);return 2

if __name__=="__main__":raise SystemExit(main())
