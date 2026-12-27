"""Chain step 3 by side effects: run an input on the affected and the fixed release and
keep the effects that only the affected one has.

Cathrine's take on the chain redesign (wiki/suggestions/harvester-chain-redesign.md,
"Disputed / another take"): the sink is found dynamically, after the entry point. A
driver calls the entry point with an input meant to reach the root cause; the same
driver runs against both releases under a `sys.addaudithook` tracer. An effect seen on
the affected release only is the CVE's; the innermost frame of the package on its stack
is the sink, and the effect's kind is the witness. An effect seen on both is not the
CVE's (feast's `Aggregation.from_proto` fired on the fixed 0.67.0 too).

Each release is installed into its own venv from wheels only (no setup.py runs), and the
driver runs in a fresh temporary folder with a timeout. Drivers take that folder as
argv[1] and should keep every effect inside it.

Two kinds of harm leave no audit event under a package frame, so the tracer also has:
- returned harm: an effect done with an object the package handed out from outside itself
  (pydash's invoke() returning `os`) is credited to the deepest package frame that returned it;
- the network: the sandbox's own loopback answers on 127.0.0.1, 10.0.0.1 and 169.254.169.254,
  where a canary HTTP server records every request (also those made from C code, curl_cffi's
  libcurl) and redirects `/redirect?to=<url>`; bytes the package sends on a socket are recorded
  (aiosmtplib's injected SMTP lines).
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

VENVS = Path(os.environ.get("VEXDS_SINKRUN_VENVS", "/local/cshalby-vexds/sinkrun/venvs"))
TIMEOUT_S = 120
MARKER = "VEXMARK"
SYSTEM_RO = ("/usr", "/bin", "/lib", "/lib64", "/sbin", "/etc")
NET_RO = "/run/systemd/resolve"             # bound only when the sandbox keeps the network
#: The addresses the sandbox's loopback answers on besides 127.0.0.1: cloud metadata and a
#: private address, what an SSRF aims at. The tracer's canary listens on port 80 of all of them.
CANARY_ADDRS = ("169.254.169.254", "10.0.0.1")

# The sandbox: a new user, mount, network and pid namespace (no root needed), a tmpfs as
# the new root with only the system folders, the Python install and the venv bound
# read-only and the run's own folder writable, then chroot. The driver sees no other disk
# and no network but its own loopback. $1 = 1 to set loopback up, $2 = writable dir, $3.. =
# read-only dirs, after "--" the command.
SANDBOX = r"""
set -e
LOOP="$1"; shift
RW="$1"; shift
if [ "$LOOP" = 1 ]; then
  # The driver's own network namespace has only loopback, down. Bring it up, give it the
  # addresses an SSRF aims at, and let a program without capabilities listen on port 80, so the
  # tracer's canary answers http://169.254.169.254/... Nothing leaves the namespace.
  { ip link set lo up && for a in $CANARY_ADDRS; do ip addr add "$a/32" dev lo; done \
    && echo 0 > /proc/sys/net/ipv4/ip_unprivileged_port_start; } 2>/dev/null \
    || echo "sandbox: loopback not set up; the canary will not be reachable" >&2
fi
RO=""; while [ "$1" != "--" ]; do RO="$RO $1"; shift; done; shift
R="$RW/.root"; mkdir -p "$R"; mount -t tmpfs -o size=256m tmpfs "$R"
for d in $RO; do
  [ -e "$d" ] || continue
  mkdir -p "$R$d"; mount --rbind "$d" "$R$d"; mount -o remount,bind,ro "$R$d" 2>/dev/null || true
done
mkdir -p "$R/proc" "$R/dev" "$R/tmp"; mount -t proc proc "$R/proc"
# A private /dev: only the character devices a program needs, bound one by one, and its own
# shm; the host's /dev/shm and /dev/mqueue stay out of reach (#191 review).
mount -t tmpfs -o size=1m,mode=755 tmpfs "$R/dev"
for n in null zero full random urandom tty; do
  [ -e "/dev/$n" ] || continue; touch "$R/dev/$n"; mount --bind "/dev/$n" "$R/dev/$n"
done
mkdir -p "$R/dev/shm"; mount -t tmpfs -o size=16m tmpfs "$R/dev/shm"
ln -s /proc/self/fd "$R/dev/fd"; ln -s /proc/self/fd/0 "$R/dev/stdin"
ln -s /proc/self/fd/1 "$R/dev/stdout"; ln -s /proc/self/fd/2 "$R/dev/stderr"
mount -t tmpfs -o size=64m tmpfs "$R/tmp"          # before the work folder, which may be under /tmp
mkdir -p "$R$RW"; mount --bind "$RW" "$R$RW"
mount --rbind "$R" "$R" && mount -o remount,bind,ro "$R"
# Drop every capability before the command runs: namespace root could otherwise remount the
# read-only binds writable and change the host's venvs or Python install (#191 review).
CAPS=$(/usr/sbin/capsh --print | sed -n 's/^Bounding set =//p')
[ -n "$CAPS" ] || { echo "sandbox: cannot read the capability set; not running the command" >&2; exit 97; }
exec /usr/sbin/chroot "$R" /usr/sbin/capsh --drop="$CAPS" -- -c 'exec "$@"' sandbox "$@"
"""


def sandboxed(cmd: list[str], rw: Path, ro: list[str], net: bool = False) -> list[str]:
    """`cmd` run in the sandbox above; `rw` is writable, `ro` and the system folders read-only.
    `net=True` keeps the host network (for a pip install that must download); the disk is
    sandboxed the same way."""
    dns = [NET_RO] if net else []               # /etc/resolv.conf links into /run on systemd hosts
    loop = [f"CANARY_ADDRS={' '.join(CANARY_ADDRS)}"] if not net else []
    return ["unshare", "--user", "--map-root-user", "--mount", *([] if net else ["--net"]), "--pid", "--fork",
            "env", *loop, "sh", "-c", SANDBOX, "sandbox", "0" if net else "1", str(rw), *SYSTEM_RO, *dns, *ro,
            "--", *cmd]


def _python_home(venv: Path) -> str:
    for line in (venv / "pyvenv.cfg").read_text().splitlines():
        if line.startswith("home"):
            return str(Path(line.split("=", 1)[1].strip()).parent)
    return sys.base_prefix

def package_dirs(paths) -> list[str]:
    """The smallest folders (or single modules) that hold a release's .py files, from the paths it
    installs (wheel RECORD, relative to site-packages): `llama_index/cli` for llama-index-cli, whose
    import name is not its distribution name; `yaml` for PyYAML; `six.py` for six."""
    found = set()
    for p in paths:
        p = str(p).replace("\\", "/")
        if not p.endswith(".py") or ".dist-info/" in p or p.startswith(("..", "/")):
            continue
        found.add(p.rsplit("/", 1)[0] if "/" in p else p)
    out = []
    for d in sorted(found, key=len):                       # keep only the outermost of nested folders
        if not any(d == o or d.startswith(o + "/") for o in out):
            out.append(d)
    return out


def import_names(paths) -> list[str]:
    """Dotted import names of `package_dirs(paths)`: what a driver imports."""
    return [d[:-3] if d.endswith(".py") else d.replace("/", ".") for d in package_dirs(paths)]


# The tracer runs inside the release's venv:
#   `python _tracer.py <out.json> <pkg tops, may be empty> <driver> <workdir> <dist>`.
# The package's frames are those under the folders the distribution installed (its RECORD), plus any
# top names given; a guess from the distribution name misses packages like llama_index/cli.
TRACER = r'''
import json, linecache, os, sys, runpy, threading, time, traceback
out_path, tops, driver, work, dist = sys.argv[1], [t for t in sys.argv[2].split(",") if t], sys.argv[3], sys.argv[4], sys.argv[5]
import sysconfig
PURE = os.path.realpath(os.environ.get("VEXDS_TRACER_SITE") or sysconfig.get_paths()["purelib"])
def _record_dirs():
    try:
        from importlib import metadata
        files = metadata.files(dist) or []
    except Exception:
        return []
    found = set()
    for p in files:
        p = str(p).replace("\\", "/")
        if not p.endswith(".py") or ".dist-info/" in p or p.startswith(("..", "/")):
            continue
        found.add(p.rsplit("/", 1)[0] if "/" in p else p)
    out = []
    for d in sorted(found, key=len):
        if not any(d == o or d.startswith(o + "/") for o in out):
            out.append(d)
    return out
PKG_DIRS = sorted({os.path.join(PURE, d) for d in _record_dirs()}
                  | {os.path.join(PURE, *t.split(".")) for t in tops} | {os.path.join(PURE, t + ".py") for t in tops})
SKIP_READ = [os.path.realpath(sys.prefix), os.path.realpath(sys.base_prefix), PURE]
WATCH = {"open", "os.rename", "os.remove", "os.rmdir", "os.mkdir", "os.symlink", "os.link", "os.chmod",
         "os.truncate", "shutil.copyfile", "shutil.copytree", "shutil.move", "shutil.rmtree",
         "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.startfile",
         "socket.connect", "socket.getaddrinfo", "exec", "compile", "pickle.find_class", "marshal.loads",
         "urllib.Request", "ctypes.dlopen", "tarfile.extractall"}
events, busy = [], [False]
CANARY_TID = [None]

def _pkg_file(fn):
    fn = os.path.realpath(fn)
    return any(fn == d or fn.startswith(d + os.sep) for d in PKG_DIRS)

def _frame_info(f):
    fn = os.path.realpath(f.f_code.co_filename)
    return (os.path.relpath(fn, PURE), getattr(f.f_code, "co_qualname", f.f_code.co_name), f.f_lineno,
            linecache.getline(fn, f.f_lineno).strip()[:200])

def _pkg_frames(f):
    out = []
    while f is not None:
        if _pkg_file(f.f_code.co_filename):
            out.append(_frame_info(f))
        f = f.f_back
    return out

def _s(x):
    try:
        if isinstance(x, (bytes, bytearray, memoryview)):
            x = bytes(x[:300]).decode("utf-8", "replace")
        s = str(x)
    except Exception:
        s = "<?>"
    return s[:300]

# ---- returned harm: an effect made with something the package handed out -----------------------
# The package returns an object from outside itself (pydash 5.1.2: invoke() gives the caller the
# `os` module), and the caller then does the harm with it. No package frame is on the stack when
# the effect happens, so the effect is credited to the return: the deepest package frame that
# returned the object is the sink, the package frame that handed it out the entry.
import types
_IN_PKG, RET_CODES, RET_CIDS, VIA, PRODUCER = {}, {}, {}, [], {}
ENTRIES = set()          # (path, qualname) of each package function called from outside the package
MAX_RET = 5000

# ---- the root cause: was one of its functions involved in the effect? ---------------------------
# An effect counts only when a root-cause function is on the call stack at the effect, handed out
# the object that made it (returned harm), or returned the marked value the effect used. Without
# it, the driver or other library code did the harm and the library got the credit (Jawed's check
# of 28 found chains, #190, 2026-12-24: 5 of 6 wrong sinks).
ROOTS = [tuple(r) for r in json.loads(os.environ.get("VEXDS_TRACER_ROOTS") or "[]")]
_RC, RC_OUT, RC_PASSED = {}, {}, {}

# ---- databases: which engine the run used (CWE-89 seeds record it, harvest/dbengine.py) ---------
DB_CONNECT = []          # the database of each sqlite3.connect (audit event)
DB_MODULES = ("sqlite3", "aiosqlite", "pysqlite3", "apsw", "psycopg2", "psycopg", "asyncpg", "pg8000",
              "pymysql", "MySQLdb", "mysql.connector", "aiomysql", "asyncmy", "mariadb", "pyodbc", "pymssql",
              "oracledb", "cx_Oracle", "duckdb")

def _marked(v, depth=0):
    """The marked values of an argument: a string, bytes or path that carries the marker, or such
    a value inside a list, tuple, set or dict (one level)."""
    if isinstance(v, (str, bytes, os.PathLike)):
        v = os.fspath(v)
        v = v.decode("utf-8", "replace") if isinstance(v, bytes) else v
        # The bare marker (file contents, say) would match every marked effect: not a value.
        return [v[:300]] if "VEXMARK" in v and v.strip() != "VEXMARK" else []
    out = []
    if depth == 0 and isinstance(v, (list, tuple, set, frozenset)):
        for x in list(v)[:50]:
            out += _marked(x, 1)
    if depth == 0 and isinstance(v, dict):
        for k, x in list(v.items())[:50]:
            out += _marked(k, 1) + _marked(x, 1)
    return out

def _root_of(path, qn, has_qualname=True):
    for rp, rq in ROOTS:
        if not (path == rp or rp.endswith("/" + path) or path.endswith("/" + rp)):
            continue
        if qn == rq or qn.startswith(rq + ".<locals>.") or (not has_qualname and qn == rq.rsplit(".", 1)[-1]):
            return f"{rp}: {rq}"
    return None

def _rc_code(code):
    r = _RC.get(code, 0)
    if r == 0:
        r = None
        if ROOTS and _code_in_pkg(code):
            qn = getattr(code, "co_qualname", None)        # Python < 3.11: the bare name only
            r = _root_of(os.path.relpath(os.path.realpath(code.co_filename), PURE), qn or code.co_name, qn is not None)
        _RC[code] = r
    return r

def _rc_on_stack(f):
    """(root-cause function, [its line, the name of the function it called there]) for the
    innermost root-cause frame on the stack; the callee is None when the effect came from a
    C call made on that line (os.system). None when no root-cause frame is on the stack."""
    child = None
    while f is not None:
        r = _rc_code(f.f_code)
        if r:
            return r, [f.f_lineno, child]
        child = f.f_code.co_name
        f = f.f_back
    return None

def _rc_of(a, f, via):
    """(root-cause function, how, where) for an effect with args `a` at frame `f`, `where` the
    root-cause frame's [line, callee] when it was on the stack; (None, None, None) if none."""
    if not ROOTS:
        return None, None, None
    on = _rc_on_stack(f)
    if on:
        return on[0], "stack", on[1]
    for fr in (via or ()):
        r = _root_of(fr[0], fr[1])
        if r:
            return r, "returned", None
    for o, r in RC_OUT.items():
        if any(o in x for x in a):
            return r, "output", None
    # Weaker: a root-cause function was called with the marked value earlier in the run and let it
    # through (a check that does not refuse it, a setter that stores it), and the library then made
    # an effect carrying the same marked value (gitpython: Git.check_unsafe_options, set_value).
    for piece, r in RC_PASSED.items():
        if any(piece in x for x in a):
            return r, "passed", None
    return None, None, None

def _code_in_pkg(code):
    r = _IN_PKG.get(code)
    if r is None:
        r = _IN_PKG[code] = _pkg_file(code.co_filename)
    return r

def _outside(obj):
    """An object from outside the package that can do something: a module, a function, a class."""
    if isinstance(obj, (types.ModuleType, type)):
        mod = obj if isinstance(obj, types.ModuleType) else sys.modules.get(getattr(obj, "__module__", ""))
        f = getattr(mod, "__file__", None)
        return not (f and _pkg_file(f))
    code = getattr(getattr(obj, "__func__", obj), "__code__", None)
    if code is not None:
        return not _code_in_pkg(code)
    return callable(obj)

def _keep(obj, rec):
    """Remember `obj` and what it can run: the functions of a returned module, a class's
    constructor, a function's code. A call of one of them runs `with` the return's record."""
    if len(RET_CIDS) + len(RET_CODES) > MAX_RET:
        return
    if isinstance(obj, types.ModuleType):
        items = [v for v in list(vars(obj).values()) if callable(v)]
    elif isinstance(obj, type):
        items = [getattr(obj, n, None) for n in ("__init__", "__new__", "__call__")]
    else:
        items = [obj]
    for v in items:
        code = getattr(getattr(v, "__func__", v), "__code__", None)
        if code is not None:
            RET_CODES.setdefault(code, rec)
        elif v is not None and callable(v):
            RET_CIDS.setdefault(id(v), (v, rec))

def prof(frame, event, arg):
    try:
        if threading.get_ident() == CANARY_TID[0] or busy[0]:
            return
        if event == "return":
            if VIA and VIA[-1][0] is frame:
                VIA.pop()
            if not _code_in_pkg(frame.f_code):
                return
            if ROOTS and isinstance(arg, (str, bytes, os.PathLike)) and len(RC_OUT) < MAX_RET:
                v = os.fspath(arg)
                v = v.decode("utf-8", "replace") if isinstance(v, bytes) else v
                if "VEXMARK" in v and _rc_code(frame.f_code):
                    RC_OUT.setdefault(v[:300], _rc_code(frame.f_code))
                    if os.path.isabs(v):
                        RC_OUT.setdefault(os.path.realpath(v)[:300], _rc_code(frame.f_code))
            back = frame.f_back
            handed_out = back is None or not _code_in_pkg(back.f_code)
            if arg is not None and _outside(arg):
                k = id(arg)
                if k not in PRODUCER:                       # inner returns come first: the deepest frame
                    PRODUCER[k] = (arg, _frame_info(frame))
                if handed_out:
                    _keep(arg, (PRODUCER[k][1], _frame_info(frame)))
            if handed_out:
                PRODUCER.clear()
        elif event == "call":
            if ROOTS and len(RC_PASSED) < MAX_RET:
                rc = _rc_code(frame.f_code)
                if rc:
                    code, loc = frame.f_code, frame.f_locals
                    n = code.co_argcount + code.co_kwonlyargcount + bool(code.co_flags & 4) + bool(code.co_flags & 8)
                    for v in code.co_varnames[:n]:
                        for piece in _marked(loc.get(v)):
                            RC_PASSED.setdefault(piece, rc)
            if _code_in_pkg(frame.f_code) and (frame.f_back is None or not _code_in_pkg(frame.f_back.f_code)) \
                    and len(ENTRIES) < MAX_RET:
                ENTRIES.add(_frame_info(frame)[:2])
            if RET_CODES:
                rec = RET_CODES.get(frame.f_code)
                if rec is not None:
                    VIA.append((frame, rec))
        elif event == "c_call":
            if RET_CIDS:
                hit = RET_CIDS.get(id(arg))
                if hit is not None and hit[0] is arg:
                    VIA.append((arg, hit[1]))
        elif event in ("c_return", "c_exception"):
            if VIA and VIA[-1][0] is arg:
                VIA.pop()
    except Exception:
        pass

OUTER_N = 4

def _outer(frames):
    """The outermost package frames, outer first, [path, qualname]: the entry, and under it what
    a decorator's wrapper (the entry then) called, the decorated function."""
    return [list(x[:2]) for x in frames[::-1][:OUTER_N]]

def record(event, a, f, via=None):
    frames = _pkg_frames(f)
    if frames:
        sink, entry, how, outer = list(frames[0]), list(frames[-1]), "frame", _outer(frames)
    elif via is not None:
        sink, entry, how, outer = list(via[0]), list(via[1]), "returned", [list(via[1][:2])]
    else:
        return False
    rc, rc_via, rc_at = _rc_of(a, f, via if how == "returned" else None)
    events.append({"event": event, "args": a, "sink": sink, "entry": entry, "via": how,
                   "root_cause": rc, "rc_via": rc_via, "rc_at": rc_at, "outer": outer})
    return True

def hook(event, args):
    if event == "sqlite3.connect" and len(DB_CONNECT) < 50:
        DB_CONNECT.append(_s(args[0]) if args else "")
    if busy[0] or event not in WATCH or threading.get_ident() == CANARY_TID[0]:
        return
    busy[0] = True
    try:
        f = sys._getframe(1)
        if not _pkg_frames(f) and not VIA:
            return
        a = [_s(x) for x in args]
        if event == "open":
            path = os.path.realpath(a[0]) if a and a[0] and not a[0].isdigit() else (a[0] if a else "")
            mode = a[1] if len(a) > 1 else "r"
            flags = int(args[2]) if len(args) > 2 and isinstance(args[2], int) else 0
            write = any(c in str(mode) for c in "wax+") or bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT))
            if not write and any(path.startswith(p) for p in SKIP_READ):
                return
            a = [path, "write" if write else "read"]
        if event == "compile" and not any("VEXMARK" in x for x in a):
            return
        frames = _pkg_frames(f)
        top = frames[0][1] if frames else ""
        if event == "marshal.loads" and top in ("<module>", ""):
            return                          # importlib loading a .pyc
        if event == "exec":
            code = args[0] if args else None
            fn = getattr(code, "co_filename", "")
            if fn and not fn.startswith("<") or top == "<module>":
                return                      # an import running a module's code, not the package's exec
            a = [f"code from {fn or '?'}"]
        record(event, a, f, VIA[-1][1] if VIA else None)
    finally:
        busy[0] = False

# ---- bytes the package sends on a socket (protocol injection: SMTP, HTTP headers) ---------------
import socket as _socket
def _send_wrapper(name):
    orig = getattr(_socket.socket, name)
    def send(self, *a, **k):
        if not busy[0] and threading.get_ident() != CANARY_TID[0] and a:
            busy[0] = True
            try:
                data = b"".join(bytes(x) for x in a[0]) if name == "sendmsg" else a[0]
                record("socket.send", [_s(data)], sys._getframe(1), VIA[-1][1] if VIA else None)
            except Exception:
                pass
            finally:
                busy[0] = False
        return orig(self, *a, **k)
    return send
for _n in ("send", "sendall", "sendto", "sendmsg"):
    setattr(_socket.socket, _n, _send_wrapper(_n))

# ---- the canary: an HTTP server on the sandbox's loopback that records every request ------------
# It sees requests made from C code too (curl_cffi's libcurl), which no audit event shows. The
# request is credited to the package frames of the thread that is in the package at the time.
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

class _Canary(BaseHTTPRequestHandler):
    def _any(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(n, 300)) if n else b""
        except Exception:
            body = b""
        caller, cf = None, None
        for tid, f in sys._current_frames().items():
            if tid != CANARY_TID[0]:
                fr = _pkg_frames(f)
                if fr:
                    caller, cf = fr, f
                    break
        a = [self.command, _s(self.headers.get("Host", "")), _s(self.path), _s(body)]
        # A request made while no thread is in the package came from the driver itself: it is
        # answered (so the driver does not hang) but is not the package's effect.
        if caller:
            rc, rc_via, rc_at = _rc_of(a, cf, None)
            events.append({"event": "canary.request", "args": a, "sink": list(caller[0]),
                           "entry": list(caller[-1]), "via": "canary", "root_cause": rc, "rc_via": rc_via,
                           "rc_at": rc_at, "outer": _outer(caller)})
        to = parse_qs(urlsplit(self.path).query).get("to")
        if urlsplit(self.path).path == "/redirect" and to:
            self.send_response(302)
            self.send_header("Location", to[0])
        else:
            self.send_response(200)
        self.send_header("Content-Length", "3")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b"ok\n")
    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = _any
    def log_message(self, *a):
        pass

def _start_canary():
    for addr in (("0.0.0.0", 80), ("127.0.0.1", 0)):   # port 80 in the sandbox; any port outside it
        try:
            srv = HTTPServer(addr, _Canary)
        except OSError:
            continue
        def serve():
            CANARY_TID[0] = threading.get_ident()
            srv.serve_forever(poll_interval=0.2)
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        while CANARY_TID[0] is None:
            time.sleep(0.001)
        port = srv.server_address[1]
        os.environ["VEXDS_CANARY"] = "http://127.0.0.1" + ("" if port == 80 else f":{port}")
        return port
    return None

canary_port = _start_canary()
sys.addaudithook(hook)
sys.setprofile(prof)
threading.setprofile(prof)
status = "ok"
try:
    sys.argv = [driver, work]
    runpy.run_path(driver, run_name="__main__")
except SystemExit as e:
    status = f"exit {e.code}"
except BaseException as e:
    status = "error: " + "".join(traceback.format_exception_only(type(e), e)).strip()[:500]
busy[0] = True
sys.setprofile(None)
threading.setprofile(None)
with open(out_path, "w") as f:
    json.dump({"status": status, "events": events, "canary_port": canary_port,
               "entries": sorted(map(list, ENTRIES)),
               "db": {"sqlite_connect": DB_CONNECT, "drivers": [m for m in DB_MODULES if m in sys.modules]}}, f)
'''


@dataclass
class Run:
    version: str
    status: str
    events: list[dict] = field(default_factory=list)
    output: str = ""                     # the driver's stdout and stderr, cut
    entries: list = field(default_factory=list)   # [path, qualname] of each package function called from outside
    db: dict = field(default_factory=dict)        # {sqlite_connect: [database], drivers: [imported driver modules]}


@dataclass
class Effect:
    event: str
    args: list[str]
    sink: list            # [path, qualname, line] innermost package frame
    entry: list           # outermost package frame
    marked: bool          # the args carry the driver's marker
    witness: str
    # How the sink was found: "frame" (a package frame was on the stack), "returned" (done with an
    # object the package handed out; weaker evidence: the driver did the effect), "canary" (a
    # request the canary received while the package ran).
    via: str = "frame"
    # The driver turned on the fix's new setting on the fixed release only (VEXDS_RELEASE): the
    # fix is opt-in and the default behaviour did not change (curl_cffi 0.15.0's
    # allow_redirects="safe"). Kept only when the fixed run went through the same entry point.
    opt_in: bool = False
    # The root-cause function involved in the effect ("path: qualname"), and how: "stack" (on the
    # call stack), "returned" (it handed out the object the effect was made with), "output" (it
    # returned the marked value the effect used), or, weaker and reported apart, "passed" (it was
    # called with the marked value earlier and let it through). None: no root-cause function.
    root_cause: str | None = None
    rc_via: str | None = None
    # With rc_via "stack": the root-cause frame's [line, name of the function it called there],
    # the callee None for a C call (os.system): where the harmful call H_c is.
    rc_at: list | None = None
    # The outermost package frames, outer first ([path, qualname]): `entry`, then what it called.
    outer: list | None = None


@dataclass
class Result:
    package: str
    affected: Run | None
    fixed: Run | None
    only_affected: list[Effect] = field(default_factory=list)
    both: int = 0
    only_fixed: int = 0
    error: str | None = None
    opt_in: bool = False                 # the driver reads VEXDS_RELEASE (opt-in fix mode)
    opt_in_dropped: int = 0              # affected-only effects whose entry the fixed run never went through

    def to_dict(self):
        return asdict(self)


def witness_of(event: str, args: list[str], work: str) -> str:
    if event == "open":
        return "filesystem" if args[1:2] == ["write"] else "file_read"
    if event in ("os.rename", "os.remove", "os.rmdir", "os.mkdir", "os.symlink", "os.link", "os.chmod",
                 "os.truncate", "shutil.copyfile", "shutil.copytree", "shutil.move", "shutil.rmtree"):
        return "filesystem"
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.startfile"):
        return "exec"
    if event in ("socket.connect", "socket.getaddrinfo", "urllib.Request", "canary.request"):
        return "ssrf_canary"
    if event == "socket.send":
        return "network_send"
    if event in ("exec", "compile"):
        return "code_exec"
    if event in ("pickle.find_class", "marshal.loads"):
        return "deserialization"
    return "other"


def _venv(dist: str, version: str, python: str, extra: list[str]) -> Path:
    """The venv for one release, built once: seeds of the same release running side by side
    (gitpython 3.2.0, 12-23) wait on a lock instead of building it at the same time."""
    key = hashlib.sha1(f"{dist}=={version}|{python}|{','.join(sorted(extra))}".encode()).hexdigest()[:12]
    d = VENVS / f"{dist}-{version}-{key}"
    VENVS.mkdir(parents=True, exist_ok=True)
    with open(str(d) + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _venv_build(d, dist, version, python, extra)


def _venv_build(d: Path, dist: str, version: str, python: str, extra: list[str]) -> Path:
    ok = d / ".ok"
    if ok.exists():
        return d
    if d.exists():
        shutil.move(str(d), str(d) + f".broken-{os.getpid()}")       # kept, not deleted
    subprocess.run([python, "-m", "venv", str(d)], check=True, capture_output=True)
    pip = [str(d / "bin" / "python"), "-m", "pip", "install", "-q", "--disable-pip-version-check"]
    reqs = [f"{dist}=={version}", *extra]
    # Wheels only on the host: installing a wheel runs none of the package's code.
    # pip unpacks wheels in TMPDIR: under the venv, not the shared /tmp (torch and vllm wheels are GBs).
    btmp = d / ".build-tmp"
    btmp.mkdir(exist_ok=True)
    r = subprocess.run([*pip, "--only-binary=:all:", *reqs], capture_output=True, text=True, timeout=900,
                       env={**os.environ, "TMPDIR": str(btmp)})
    mode = "wheels"
    if r.returncode != 0:
        # Some release or dependency ships only a source package (netifaces, derpconf), and building
        # one runs its setup.py. So that build runs in the sandbox: network on (pip downloads), only
        # the venv writable, home and the shared disks not visible.
        tmp = d / ".build-tmp"
        tmp.mkdir(exist_ok=True)
        r = subprocess.run(sandboxed([*pip, "--prefer-binary", "--no-cache-dir", *reqs], d,
                                     [_python_home(d)], net=True),
                           capture_output=True, text=True, timeout=1800,
                           env={"PATH": "/usr/bin:/bin", "HOME": str(d), "TMPDIR": str(tmp)})
        mode = "source builds in the sandbox"
    if r.returncode != 0:
        raise RuntimeError(f"pip install {dist}=={version} failed ({mode}): {r.stderr.strip()[-600:]}")
    ok.write_text(mode + "\n")
    return d


#: The environment variable that tells the driver which release it runs on, "affected" or "fixed",
#: for a fix the caller has to opt into.
RELEASE_ENV = "VEXDS_RELEASE"


def opt_in_driver(driver: Path) -> bool:
    """The driver behaves per release: it reads RELEASE_ENV."""
    try:
        return RELEASE_ENV in Path(driver).read_text(errors="replace")
    except OSError:
        return False


def run_one(venv: Path, tops: list[str], driver: Path, version: str, sandbox: bool = True, dist: str = "",
            role: str = "", roots: list | None = None) -> Run:
    with tempfile.TemporaryDirectory(prefix="sinkrun-", dir=os.environ.get("VEXDS_SINKRUN_TMP")) as tmp:
        work = Path(tmp) / "work"
        work.mkdir()
        tracer = Path(tmp) / "_tracer.py"
        tracer.write_text(TRACER)
        out = Path(tmp) / "out.json"
        drv = Path(tmp) / "driver.py"
        shutil.copyfile(driver, drv)                       # the driver's own folder is not mounted
        cmd = [str(venv / "bin" / "python"), "-I", str(tracer), str(out), ",".join(tops), str(drv), str(work), dist]
        if sandbox:
            cmd = sandboxed(cmd, Path(tmp), [str(venv), _python_home(venv)])
        try:
            proc = subprocess.run(cmd,
                           cwd=work, capture_output=True, text=True, timeout=TIMEOUT_S,
                           env={"PATH": "/usr/bin:/bin", "HOME": str(work), "TMPDIR": str(work),
                                **({RELEASE_ENV: role} if role else {}),
                                **({"VEXDS_TRACER_ROOTS": json.dumps(roots)} if roots else {})})
        except subprocess.TimeoutExpired:
            return Run(version, f"timeout after {TIMEOUT_S}s")
        if not out.exists():
            return Run(version, "tracer wrote nothing", output=((proc.stdout or "") + (proc.stderr or ""))[-2000:])
        d = json.loads(out.read_text())
        root = os.path.realpath(str(work))
        port = d.get("canary_port")
        evs = []
        for e in d["events"]:
            e["args"] = [re.sub(r"0x[0-9a-f]+", "0x?", a.replace(root, "$W").replace(tmp, "$T")) for a in e["args"]]
            if port and port != 80:          # outside the sandbox the canary's port is any free one
                e["args"] = [a.replace(f":{port}", ":$PORT").replace(f"%3A{port}", "%3A$PORT") for a in e["args"]]
            evs.append(e)
        return Run(version, d["status"], evs, ((proc.stdout or "") + (proc.stderr or ""))[-2000:],
                   d.get("entries", []), d.get("db") or {})


def _sig(e: dict) -> tuple:
    """An effect's identity: what happened, not which function did it. A fixed release that
    moves the same write into a renamed helper (pypickle 2.0.0: `load` -> `load_pickle`) does
    the same thing; counting it as affected-only reported a false sink (#191 review)."""
    return (e["event"], tuple(e["args"]))


#: Fixed-run statuses that say nothing about the release: no trace to compare with.
INCONCLUSIVE = ("timeout after", "tracer wrote nothing")


def compare(package: str, affected: Run, fixed: Run, opt_in: bool = False) -> Result:
    """The effects only the affected run has. With `opt_in` (the driver turned the fix's new
    setting on for the fixed run only), an effect counts only when the fixed run went through
    the same entry point: a driver that skipped the call on the fixed release proves nothing."""
    if fixed.status.startswith(INCONCLUSIVE):
        # An empty fixed trace would make every affected effect look affected-only (#191 review).
        return Result(package, affected, fixed, error=f"fixed run inconclusive: {fixed.status}")
    fixed_sigs = {_sig(e) for e in fixed.events}
    aff_sigs = {_sig(e) for e in affected.events}
    fixed_entries = {tuple(e["entry"][:2]) for e in fixed.events} | {tuple(x[:2]) for x in fixed.entries}
    only, seen, dropped = [], set(), 0
    for e in affected.events:
        s = _sig(e)
        if s in fixed_sigs or s in seen:
            continue
        seen.add(s)
        if opt_in and tuple(e["entry"][:2]) not in fixed_entries:
            dropped += 1
            continue
        only.append(Effect(e["event"], e["args"], e["sink"], e["entry"],
                           any(MARKER in a for a in e["args"]), witness_of(e["event"], e["args"], "$W"),
                           e.get("via", "frame"), opt_in, e.get("root_cause"), e.get("rc_via"),
                           e.get("rc_at"), e.get("outer")))
    only.sort(key=lambda x: (not x.marked, x.witness == "other"))
    return Result(package, affected, fixed, only,
                  both=len(aff_sigs & fixed_sigs), only_fixed=len(fixed_sigs - aff_sigs),
                  opt_in=opt_in, opt_in_dropped=dropped)


def sinkrun(dist: str, tops: list[str], affected: str, fixed: str, driver: Path,
            python: str = sys.executable, extra: list[str] | None = None, sandbox: bool = True,
            roots: list | None = None) -> Result:
    """`roots`: the root cause as [installed path, qualname] pairs; each effect then says whether
    one of them was involved (`Effect.root_cause`)."""
    try:
        va = _venv(dist, affected, python, extra or [])
        vf = _venv(dist, fixed, python, extra or [])
    except (RuntimeError, subprocess.SubprocessError) as e:
        return Result(dist, None, None, error=str(e))
    return compare(dist, run_one(va, tops, driver, affected, sandbox, dist, "affected", roots),
                   run_one(vf, tops, driver, fixed, sandbox, dist, "fixed", roots), opt_in_driver(driver))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vexds seed sink-effects",
                                 description="Run a driver on the affected and the fixed release under an audit-hook "
                                             "tracer; print the effects only the affected release has (the sink, "
                                             "and the witness its kind implies).")
    ap.add_argument("dist", help="PyPI distribution")
    ap.add_argument("affected")
    ap.add_argument("fixed")
    ap.add_argument("driver", type=Path, help="python script; argv[1] is its work folder")
    ap.add_argument("--import-name", action="append",
                    help="extra top import name(s) to watch (default: the folders the distribution installs)")
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--with", dest="extra", action="append", default=[], help="extra requirement for both venvs")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-sandbox", action="store_true",
                    help="run the driver without the namespace sandbox (only for drivers you wrote)")
    a = ap.parse_args(argv)
    tops = a.import_name or []
    r = sinkrun(a.dist, tops, a.affected, a.fixed, a.driver, a.python, a.extra, not a.no_sandbox)
    if a.json:
        json.dump(r.to_dict(), sys.stdout, indent=1)
        print()
        return 0 if not r.error else 1
    if r.error:
        print(f"error: {r.error}")
        return 1
    print(f"{a.dist}: affected {r.affected.version} [{r.affected.status}], fixed {r.fixed.version} "
          f"[{r.fixed.status}]; effects on both {r.both}, only fixed {r.only_fixed}, only affected "
          f"{len(r.only_affected)}")
    if r.opt_in:
        print(f"  opt-in fix mode: the driver turns the fix's setting on for the fixed release only "
              f"({RELEASE_ENV}); {r.opt_in_dropped} effect(s) dropped, their entry point not run on the fixed release")
    for run in (r.affected, r.fixed):
        if run.output.strip():
            print(f"  [{run.version} output] " + run.output.strip().replace("\n", "\n  ")[-800:])
    for e in r.only_affected:
        print(f"  {'*' if e.marked else ' '} {e.witness:15} {e.event} {e.args}  sink {e.sink[1]} "
              f"({e.sink[0]}:{e.sink[2]}: {e.sink[3] if len(e.sink) > 3 else ''})  entry {e.entry[1]}"
              + ("" if e.via == "frame" else f"  [via {e.via}]") + ("  [opt-in fix]" if e.opt_in else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
