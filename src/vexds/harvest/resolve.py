"""Ground c.api candidates in the installed library.

Asks the pinned library, inside a container:
  - `resolve`: does this dotted name exist in purl@version, from which module
    does a consumer import it, and which function object is it (qualname, file)?
  - `public_api`: the package's public callables (top-level functions and
    classes, plus one level of public methods), from its real import roots
    (a distribution name is not an import name: pyjwt -> jwt);
  - `shape`: the callable's signature (async?, method needing its class built
    first?, required and keyword-only parameters).

Ported from qcri/vex-ds `tools/seedmin/resolve.py`, `tools/seedmin/callshape.py`
and `tools/enrich/capi_resolve.py`; the probe scripts are kept close to the
originals, which were hardened against lazy imports, optional extras that raise
and CLI modules that call sys.exit at import.

The library is, by construction, a version with a known vulnerability, and
importing it runs its module code. So nothing is installed or imported on the
host: each probe runs in a throwaway container of the per-CVE image V_dyn uses
(`sandbox.docker.ensure_cve_image`, which installs the pin at image build), with
no network, no host mount (the script goes in on stdin), a non-root user, a
read-only root filesystem and a time limit. Building that image does use the
network, once per library and version, to install the package from PyPI; the
probes themselves never do. Results are cached under $VEXDS_RESOLVE_CACHE
(default ~/.cache/vexds-resolve), so a repeated harvest starts no container.

A probe that could not run (the image did not build, a timeout, no or malformed
output) is not an answer: `resolve` marks it `probe_failed` and `public_api`
returns None, so a seed never states "does not resolve" for a check that did
not happen.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import uuid
from pathlib import Path

from vexds import IMAGE_VERSION
from vexds.sandbox.docker import docker_available, effective_pyver, ensure_cve_image

CACHE = Path(os.environ.get("VEXDS_RESOLVE_CACHE") or Path.home() / ".cache" / "vexds-resolve")
PROBE_USER = "65534:65534"  # nobody: the probes only read site-packages
MAX_OUTPUT = 4_000_000       # bytes of probe output read back; more is an error

# PEP 508 project names, and version strings as PyPI writes them. Advisory data
# is attacker-influenced; anything else is refused before it reaches `docker build`.
_DIST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.+!_-]*[A-Za-z0-9])?$")

_HELPERS = r'''
import importlib, inspect, json, sys
_MISS = object()

def _ga(o, a):
    """getattr that cannot raise: a lazy module __getattr__ may import an
    optional extra and raise ModuleNotFoundError."""
    try:
        return getattr(o, a)
    except BaseException:
        return _MISS

def _import_roots(dist):
    """Import names the installed distribution provides (top_level.txt, else
    its files), then the dist name itself."""
    roots = []
    try:
        from importlib import metadata
        d = metadata.distribution(dist)
        top = d.read_text("top_level.txt")
        if top:
            roots += [ln.strip() for ln in top.splitlines() if ln.strip()]
        if not roots:
            for f in (d.files or []):
                p = str(f)
                if p.endswith("__init__.py") and p.count("/") == 1:
                    roots.append(p.split("/")[0])
                elif p.endswith(".py") and "/" not in p:
                    roots.append(p[:-3])
    except Exception:
        pass
    roots.append(dist.replace("-", "_"))
    out = []
    for r in roots:
        if r and not r.endswith(".dist-info") and r not in out:
            out.append(r)
    return out
'''

_RESOLVE = _HELPERS + r'''
target, dist = sys.argv[1], sys.argv[2]
parts = target.split(".")
obj = None; modname = None; via_class = None
# 1. the longest importable module prefix, then attributes
for i in range(len(parts), 0, -1):
    try:
        mod = importlib.import_module(".".join(parts[:i]))
    except Exception:
        continue
    obj = mod; modname = ".".join(parts[:i]); ok = True
    for a in parts[i:]:
        if not hasattr(obj, a):
            ok = False; break
        obj = getattr(obj, a)
    if ok:
        break
    obj = None
# 2. a name exported by a top-level package (Prompter, LabelModel, ...)
if obj is None:
    for _root in _import_roots(dist):
        try:
            mod = importlib.import_module(_root)
        except Exception:
            continue
        if _ga(mod, parts[0]) is not _MISS:
            try:
                obj = mod
                for a in parts:
                    obj = getattr(obj, a)
                modname = getattr(inspect.unwrap(obj), "__module__", _root)
                break
            except Exception:
                obj = None
# 3. walk the submodules (and the classes each defines, for a bare method name)
if obj is None:
    import pkgutil, warnings
    warnings.filterwarnings("ignore")
    pkgs = []
    for _root in _import_roots(dist):
        try:
            _p = importlib.import_module(_root)
        except Exception:
            continue
        if hasattr(_p, "__path__"):
            pkgs.append(_p)
    def _submodules(pkg):
        names, queue = [], [(pkg.__name__, list(pkg.__path__))]
        while queue:
            pn, pp = queue.pop(0)
            try:
                children = list(pkgutil.iter_modules(pp, pn + "."))
            except BaseException:
                continue
            for mi in children:
                if mi.name.rsplit(".", 1)[-1] == "__main__":
                    continue
                names.append(mi.name)
                if mi.ispkg:
                    try:
                        sub = importlib.import_module(mi.name)
                    except BaseException:
                        continue
                    if hasattr(sub, "__path__"):
                        queue.append((mi.name, list(sub.__path__)))
        return names
    for pkg in pkgs:
        for name in _submodules(pkg):
            try:
                cand = importlib.import_module(name)
            except BaseException:
                continue
            probe = cand; ok = True
            for a in parts:
                probe = _ga(probe, a)
                if probe is _MISS:
                    ok = False; break
            if ok:
                obj = probe; modname = name; break
            try:
                members = inspect.getmembers(cand, inspect.isclass)
            except BaseException:
                members = []
            for _cn, cls in members:
                if getattr(cls, "__module__", None) != name:
                    continue
                probe = cls; ok = True
                for a in parts:
                    probe = _ga(probe, a)
                    if probe is _MISS:
                        ok = False; break
                if ok:
                    obj = probe; modname = name; via_class = _cn; break
            if obj is not None:
                break
        if obj is not None:
            break
# 4. a builtin (exec / eval)
if obj is None:
    import builtins as _b
    if hasattr(_b, parts[0]):
        try:
            obj = _b
            for a in parts:
                obj = getattr(obj, a)
            modname = "builtins"
        except Exception:
            obj = None
# 5. written relative to the package (yacc.yacc for ply.yacc.yacc)
if obj is None:
    for _root in _import_roots(dist):
        _parts = [_root] + parts
        for i in range(len(_parts), 0, -1):
            try:
                mod = importlib.import_module(".".join(_parts[:i]))
            except Exception:
                continue
            cand = mod; ok = True
            for a in _parts[i:]:
                if not hasattr(cand, a):
                    ok = False; break
                cand = getattr(cand, a)
            if ok:
                obj = cand; modname = ".".join(_parts[:i]); break
        if obj is not None:
            break
if obj is None:
    print(json.dumps({"found": False, "roots": _import_roots(dist)})); raise SystemExit(0)
fn = inspect.unwrap(obj)

def _public_module(o, ps, roots, defining):
    """The shallowest module a consumer can import the same object from."""
    segs = (defining or "").split(".")
    cands = [".".join(segs[:i]) for i in range(1, len(segs) + 1) if segs[:i]]
    cands += [r for r in roots if r not in cands]
    cands.sort(key=lambda m: (m.count("."), len(m)))
    for m in cands:
        try:
            mod = importlib.import_module(m)
        except BaseException:
            continue
        for start in range(len(ps)):
            cur = mod; ok = True
            for a in ps[start:]:
                cur = _ga(cur, a)
                if cur is _MISS:
                    ok = False; break
            if ok and cur is o:
                return m
    return defining

defining = getattr(fn, "__module__", modname) or modname
try:
    public = _public_module(obj, parts, _import_roots(dist), defining)
except BaseException:
    public = defining
out = {"found": True, "module": public, "defining_module": defining,
       "callable": callable(obj), "qualname": getattr(fn, "__qualname__", None),
       "via_class": via_class, "roots": _import_roots(dist)}
try:
    out["file"] = inspect.getsourcefile(fn)
except Exception:
    out["file"] = None
print(json.dumps(out))
'''

_PUBLIC_API = _HELPERS + r'''
out = set()
for r in _import_roots(sys.argv[1]):
    try:
        mod = importlib.import_module(r)
    except BaseException:
        continue
    try:
        names = [n for n in dir(mod) if not n.startswith("_")]
    except BaseException:
        continue
    for name in names[:400]:
        o = _ga(mod, name)
        if o is _MISS:
            continue
        try:
            if inspect.isfunction(o) or inspect.isbuiltin(o):
                out.add(name)
            elif inspect.isclass(o):
                out.add(name)
                for m in [x for x in dir(o) if not x.startswith("_")][:120]:
                    if callable(_ga(o, m)):
                        out.add(name + "." + m)
        except BaseException:
            pass
print(json.dumps(sorted(out)))
'''

_SHAPE = _HELPERS + r'''
mod_name, qual = sys.argv[1], sys.argv[2]
try:
    obj = importlib.import_module(mod_name)
except BaseException:
    print(json.dumps({"ok": False})); raise SystemExit(0)
owner = None
for a in qual.split("."):
    nxt = _ga(obj, a)
    if nxt is _MISS:
        print(json.dumps({"ok": False})); raise SystemExit(0)
    owner, obj = obj, nxt

def describe(f):
    try:
        sig = inspect.signature(f)
    except BaseException:
        return None
    return [{"name": n, "kind": str(p.kind).split(".")[-1].lower(),
             "required": p.default is inspect.Parameter.empty}
            for n, p in sig.parameters.items() if n not in ("self", "cls")]

out = {"ok": True, "is_coroutine": inspect.iscoroutinefunction(obj),
       "is_class": inspect.isclass(obj), "params": describe(obj)}
if inspect.isclass(owner):
    out["owner_class"] = owner.__name__
    out["owner_init_params"] = describe(owner.__init__)
print(json.dumps(out))
'''


def _dist(purl: str) -> str:
    return purl.rsplit("/", 1)[-1].split("@")[0]


class ResolveError(RuntimeError):
    pass


class SandboxUnavailable(ResolveError):
    """Docker cannot be used. Never caught here: there is no host fallback."""


_docker_ok = False
_images: dict[tuple[str, str, tuple[str, ...]], str | ResolveError] = {}


def require_docker() -> None:
    """Raise SandboxUnavailable unless a Docker daemon answers this user."""
    global _docker_ok
    if _docker_ok:
        return
    why = "docker not found on PATH"
    if docker_available():
        try:
            r = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                               capture_output=True, text=True, timeout=30)
            why = (r.stderr or r.stdout).strip()[-200:] if r.returncode else ""
        except (OSError, subprocess.TimeoutExpired) as e:
            why = str(e)[:200]
    if why:
        raise SandboxUnavailable(
            "--resolve runs the vulnerable library in the Docker sandbox and will not "
            f"install it on the host; Docker is unavailable here ({why})")
    _docker_ok = True


def _image(purl: str, version: str) -> str:
    """The per-CVE image (built once; a failed build is not retried in this run)."""
    require_docker()
    # The whole name after `pkg:pypi/` is what reaches `pip install`, not only the
    # last path segment.
    name = purl[len("pkg:pypi/"):] if purl.startswith("pkg:pypi/") else ""
    if not _DIST_RE.fullmatch(name) or not _VERSION_RE.fullmatch(version or ""):
        raise ResolveError(f"refusing to build an image for {name or purl!r}=={version!r}: "
                           "not a valid package name and version")
    key = (purl, version, EXTRA_REQS)
    if key not in _images:
        try:
            _images[key] = ensure_cve_image(purl, version, extra_reqs=list(EXTRA_REQS) or None)
        except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as e:
            _images[key] = ResolveError(f"image for {_dist(purl)}=={version} failed: {str(e)[-300:]}")
    got = _images[key]
    if isinstance(got, ResolveError):
        raise got
    return got


def _run_in_container(image: str, script: str, args: tuple[str, ...], timeout: int) -> str:
    """Run `script` (on stdin) in a locked-down container; return its stdout."""
    name = f"vexds-resolve-{uuid.uuid4().hex[:12]}"
    cmd = [
        "docker", "run", "--rm", "-i", "--name", name,
        "--network", "none", "--user", PROBE_USER, "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--memory", "2g", "--pids-limit", "256",
        "--tmpfs", "/tmp:size=64m", "-w", "/tmp",
        "--env", "HOME=/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1",
        image, "python", "-", *args,
    ]
    try:
        r = subprocess.run(cmd, input=script, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        raise
    err = (r.stderr or "")[-2000:].strip()
    if r.returncode != 0:
        # A probe that crashed (exit 137: out of memory) may have printed a partial
        # answer first; it is not an answer.
        raise ResolveError(f"probe exited {r.returncode}: {err[-200:]}")
    if not r.stdout.strip():
        raise ResolveError(f"probe produced no output: {err[-200:]}")
    if len(r.stdout) > MAX_OUTPUT:
        raise ResolveError(f"probe output too large ({len(r.stdout)} bytes)")
    return r.stdout


_DOTTED = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")


def _dotted(v) -> bool:
    return isinstance(v, str) and _DOTTED.fullmatch(v) is not None


def _check_shape(probe: str, result) -> None:
    """The fields the harvest reads, of the types it expects. Anything else
    (`{"found": true, "module": 5}`, a name with a newline) is a failed probe, so
    it becomes a gap and never reaches a seed."""
    def bad(why):
        raise ResolveError(f"probe {probe} returned an unexpected shape: {why}")
    if probe == "resolve":
        if not isinstance(result, dict) or not isinstance(result.get("found"), bool):
            bad("`found` is not a boolean")
        if not all(_dotted(x) for x in result.get("roots") or []):
            bad("`roots` holds a non-identifier")
        if result["found"]:
            for k in ("module", "defining_module", "qualname", "via_class"):
                if result.get(k) is not None and not _dotted(result[k]):
                    bad(f"`{k}` is not a dotted name")
    elif probe == "public_api":
        if not isinstance(result, list) or not all(_dotted(x) for x in result):
            bad("not a list of dotted names")
    elif probe == "shape":
        if not isinstance(result, dict) or not isinstance(result.get("ok"), bool):
            bad("`ok` is not a boolean")
        for prm in result.get("params") or []:
            if not (isinstance(prm, dict) and _dotted(prm.get("name")) and isinstance(prm.get("required"), bool)):
                bad("a parameter is malformed")


# Set by `harvest(use_cache=False)` (`--no-cache`) for the length of one harvest:
# probe results are recomputed (and rewritten) instead of read (#32 review).
BYPASS_CACHE = False

# Set by `vexds seed recipe` for the length of one run: the seed's `library.extra_reqs`
# (terminal-controller's `mcp<2`), installed in the probe image as the build installs
# them. Part of the image and of the cache key, so pinned and unpinned answers never mix
# (#57 review: without them the sink did not import).
EXTRA_REQS: tuple[str, ...] = ()


def _cache_file(purl: str, version: str, probe: str, script: str, args: tuple[str, ...]) -> Path:
    env = f"{_dist(purl).lower()}-{version}-py{effective_pyver(None)}".replace("/", "_")
    if EXTRA_REQS:
        env += "-x" + hashlib.sha256("\n".join(sorted(EXTRA_REQS)).encode()).hexdigest()[:8]
    # The probe script is part of the key: fixing a probe must not keep old answers.
    key = hashlib.sha256("\0".join((script, *args)).encode()).hexdigest()[:16]
    return CACHE / IMAGE_VERSION / env / f"{probe}-{key}.json"


def _probe(purl: str, version: str, probe: str, script: str, *args: str, timeout: int = 180,
           shape: type = dict):
    """One probe's JSON result, from the cache or a container run (then cached).
    A result that is not of the expected `shape` (dict, or list) is an error."""
    cf = _cache_file(purl, version, probe, script, args)
    if not BYPASS_CACHE and cf.exists():
        try:
            cached = json.loads(cf.read_text())
            _check_shape(probe, cached)
            return cached
        except (ValueError, ResolveError):
            pass                                     # unreadable or malformed: run again
    out = _run_in_container(_image(purl, version), script, args, timeout)
    result = json.loads(out.strip().splitlines()[-1])
    if not isinstance(result, shape):
        raise ResolveError(f"probe {probe} returned a {type(result).__name__}, not a {shape.__name__}")
    _check_shape(probe, result)
    try:
        cf.parent.mkdir(parents=True, exist_ok=True)
        cf.write_text(json.dumps(result))
    except OSError:
        pass
    return result


def resolve(purl: str, version: str, name: str) -> dict:
    """{found, module, defining_module, qualname, via_class, file, roots} when the
    probe ran (`via_class`: the class a bare name was found in, step 3, else None);
    {found: False, roots} when it ran and the name is not there; {found: False,
    probe_failed: True, error} when it could not run, which says nothing about the
    name."""
    try:
        return _probe(purl, version, "resolve", _RESOLVE, name, _dist(purl))
    except SandboxUnavailable:
        raise
    except (ResolveError, subprocess.TimeoutExpired, ValueError) as e:
        return {"found": False, "probe_failed": True, "error": str(e)[:300]}


def public_api(purl: str, version: str) -> list[str] | None:
    """The package's public callables; None when the probe could not run."""
    try:
        return _probe(purl, version, "public_api", _PUBLIC_API, _dist(purl), timeout=240, shape=list)
    except SandboxUnavailable:
        raise
    except (ResolveError, subprocess.TimeoutExpired, ValueError):
        return None


def signature(purl: str, version: str, name: str) -> str | None:
    """A one-line signature for the judge, e.g. `async load(path) [construct Foo(cfg) first]`."""
    info = resolve(purl, version, name)
    if not info.get("found") or not info.get("module"):
        return None
    qual = info.get("qualname") or name.split(".")[-1]
    try:
        s = _probe(purl, version, "shape", _SHAPE, info["module"], qual)
    except SandboxUnavailable:
        raise
    except (ResolveError, subprocess.TimeoutExpired, ValueError):
        return None
    if not s.get("ok") or s.get("params") is None:
        return None
    ps = s["params"]
    req = [p["name"] for p in ps if p["required"] and p["kind"] not in ("var_positional", "var_keyword")]
    kw = [f"{p['name']}=" for p in ps if p["kind"] == "keyword_only"][:4]
    sig = f"{'async ' if s.get('is_coroutine') else ''}{qual.split('.')[-1]}({', '.join(req + kw)})"
    init = [p["name"] for p in (s.get("owner_init_params") or []) if p["required"]]
    if s.get("owner_class") and init:
        sig += f"  [construct {s['owner_class']}({', '.join(init)}) first]"
    return sig
