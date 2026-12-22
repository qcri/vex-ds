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
"""
from __future__ import annotations

import argparse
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

# The sandbox: a new user, mount, network and pid namespace (no root needed), a tmpfs as
# the new root with only the system folders, the Python install and the venv bound
# read-only and the run's own folder writable, then chroot. The driver sees no other disk
# and has no network. $1 = writable dir, $2.. = read-only dirs, after "--" the command.
SANDBOX = r"""
set -e
RW="$1"; shift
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
    return ["unshare", "--user", "--map-root-user", "--mount", *([] if net else ["--net"]), "--pid", "--fork",
            "sh", "-c", SANDBOX, "sandbox", str(rw), *SYSTEM_RO, *dns, *ro, "--", *cmd]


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
import json, linecache, os, sys, runpy, traceback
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

def _pkg_frames(f):
    out = []
    while f is not None:
        fn = os.path.realpath(f.f_code.co_filename)
        if any(fn == d or fn.startswith(d + os.sep) for d in PKG_DIRS):
            out.append((os.path.relpath(fn, PURE), getattr(f.f_code, "co_qualname", f.f_code.co_name), f.f_lineno,
                        linecache.getline(fn, f.f_lineno).strip()[:200]))
        f = f.f_back
    return out

def _s(x):
    try:
        if isinstance(x, (bytes, bytearray)):
            x = x[:300].decode("utf-8", "replace")
        s = str(x)
    except Exception:
        s = "<?>"
    return s[:300]

def hook(event, args):
    if busy[0] or event not in WATCH:
        return
    busy[0] = True
    try:
        frames = _pkg_frames(sys._getframe(1))
        if not frames:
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
        if event == "marshal.loads" and frames[0][1] == "<module>":
            return                          # importlib loading a .pyc
        if event == "exec":
            code = args[0] if args else None
            fn = getattr(code, "co_filename", "")
            if fn and not fn.startswith("<") or frames[0][1] == "<module>":
                return                      # an import running a module's code, not the package's exec
            a = [f"code from {fn or '?'}"]
        events.append({"event": event, "args": a, "sink": list(frames[0]), "entry": list(frames[-1])})
    finally:
        busy[0] = False

sys.addaudithook(hook)
status = "ok"
try:
    sys.argv = [driver, work]
    runpy.run_path(driver, run_name="__main__")
except SystemExit as e:
    status = f"exit {e.code}"
except BaseException as e:
    status = "error: " + "".join(traceback.format_exception_only(type(e), e)).strip()[:500]
busy[0] = True
with open(out_path, "w") as f:
    json.dump({"status": status, "events": events}, f)
'''


@dataclass
class Run:
    version: str
    status: str
    events: list[dict] = field(default_factory=list)
    output: str = ""                     # the driver's stdout and stderr, cut


@dataclass
class Effect:
    event: str
    args: list[str]
    sink: list            # [path, qualname, line] innermost package frame
    entry: list           # outermost package frame
    marked: bool          # the args carry the driver's marker
    witness: str


@dataclass
class Result:
    package: str
    affected: Run | None
    fixed: Run | None
    only_affected: list[Effect] = field(default_factory=list)
    both: int = 0
    only_fixed: int = 0
    error: str | None = None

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
    if event in ("socket.connect", "socket.getaddrinfo", "urllib.Request"):
        return "ssrf_canary"
    if event in ("exec", "compile"):
        return "code_exec"
    if event in ("pickle.find_class", "marshal.loads"):
        return "deserialization"
    return "other"


def _venv(dist: str, version: str, python: str, extra: list[str]) -> Path:
    key = hashlib.sha1(f"{dist}=={version}|{python}|{','.join(sorted(extra))}".encode()).hexdigest()[:12]
    d = VENVS / f"{dist}-{version}-{key}"
    ok = d / ".ok"
    if ok.exists():
        return d
    if d.exists():
        shutil.move(str(d), str(d) + f".broken-{os.getpid()}")       # kept, not deleted
    subprocess.run([python, "-m", "venv", str(d)], check=True, capture_output=True)
    pip = [str(d / "bin" / "python"), "-m", "pip", "install", "-q", "--disable-pip-version-check"]
    reqs = [f"{dist}=={version}", *extra]
    # Wheels only on the host: installing a wheel runs none of the package's code.
    r = subprocess.run([*pip, "--only-binary=:all:", *reqs], capture_output=True, text=True, timeout=900)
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


def run_one(venv: Path, tops: list[str], driver: Path, version: str, sandbox: bool = True, dist: str = "") -> Run:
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
                           env={"PATH": "/usr/bin:/bin", "HOME": str(work), "TMPDIR": str(work)})
        except subprocess.TimeoutExpired:
            return Run(version, f"timeout after {TIMEOUT_S}s")
        if not out.exists():
            return Run(version, "tracer wrote nothing", output=((proc.stdout or "") + (proc.stderr or ""))[-2000:])
        d = json.loads(out.read_text())
        root = os.path.realpath(str(work))
        evs = []
        for e in d["events"]:
            e["args"] = [re.sub(r"0x[0-9a-f]+", "0x?", a.replace(root, "$W").replace(tmp, "$T")) for a in e["args"]]
            evs.append(e)
        return Run(version, d["status"], evs, ((proc.stdout or "") + (proc.stderr or ""))[-2000:])


def _sig(e: dict) -> tuple:
    """An effect's identity: what happened, not which function did it. A fixed release that
    moves the same write into a renamed helper (pypickle 2.0.0: `load` -> `load_pickle`) does
    the same thing; counting it as affected-only reported a false sink (#191 review)."""
    return (e["event"], tuple(e["args"]))


#: Fixed-run statuses that say nothing about the release: no trace to compare with.
INCONCLUSIVE = ("timeout after", "tracer wrote nothing")


def compare(package: str, affected: Run, fixed: Run) -> Result:
    if fixed.status.startswith(INCONCLUSIVE):
        # An empty fixed trace would make every affected effect look affected-only (#191 review).
        return Result(package, affected, fixed, error=f"fixed run inconclusive: {fixed.status}")
    fixed_sigs = {_sig(e) for e in fixed.events}
    aff_sigs = {_sig(e) for e in affected.events}
    only, seen = [], set()
    for e in affected.events:
        s = _sig(e)
        if s in fixed_sigs or s in seen:
            continue
        seen.add(s)
        only.append(Effect(e["event"], e["args"], e["sink"], e["entry"],
                           any(MARKER in a for a in e["args"]), witness_of(e["event"], e["args"], "$W")))
    only.sort(key=lambda x: (not x.marked, x.witness == "other"))
    return Result(package, affected, fixed, only,
                  both=len(aff_sigs & fixed_sigs), only_fixed=len(fixed_sigs - aff_sigs))


def sinkrun(dist: str, tops: list[str], affected: str, fixed: str, driver: Path,
            python: str = sys.executable, extra: list[str] | None = None, sandbox: bool = True) -> Result:
    try:
        va = _venv(dist, affected, python, extra or [])
        vf = _venv(dist, fixed, python, extra or [])
    except (RuntimeError, subprocess.SubprocessError) as e:
        return Result(dist, None, None, error=str(e))
    return compare(dist, run_one(va, tops, driver, affected, sandbox, dist),
                   run_one(vf, tops, driver, fixed, sandbox, dist))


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
    for run in (r.affected, r.fixed):
        if run.output.strip():
            print(f"  [{run.version} output] " + run.output.strip().replace("\n", "\n  ")[-800:])
    for e in r.only_affected:
        print(f"  {'*' if e.marked else ' '} {e.witness:15} {e.event} {e.args}  sink {e.sink[1]} "
              f"({e.sink[0]}:{e.sink[2]}: {e.sink[3] if len(e.sink) > 3 else ''})  entry {e.entry[1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
