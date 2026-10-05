"""Ground c.api candidates in the installed library.

Installs the pinned library into a throwaway venv and asks it, in a subprocess:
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
and CLI modules that call sys.exit at import. Venvs are cached under
$VEXDS_RESOLVE_CACHE (default ~/.cache/vexds-seedmin, the old tools' cache, so
their venvs are reused).

SECURITY: this runs untrusted code on the host, as the invoking user. Installing
a package can run its build scripts, and the probes import it, which runs its
module code; the packages are, by construction, versions with known
vulnerabilities, chosen from advisory data. A venv isolates dependencies, not
code. Use `--resolve` only on a machine where that is acceptable, until the
probes run inside the project's Docker sandbox (follow-up to PR #27).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

CACHE = Path(os.environ.get("VEXDS_RESOLVE_CACHE")
             or os.environ.get("SEEDMIN_CACHE")
             or Path.home() / ".cache" / "vexds-seedmin")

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
obj = None; modname = None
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
                    obj = probe; modname = name; break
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
       "roots": _import_roots(dist)}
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


def venv_for(purl: str, version: str) -> Path:
    """A venv with purl==version installed (cached; reused only when complete)."""
    dist = _dist(purl)
    env = CACHE / f"{dist}-{version}".replace("/", "_")
    marker = env / ".seedmin-installed"
    want = f"{dist}=={version}"
    if marker.exists() and marker.read_text().strip() in (want, want + "+closure"):
        return env
    if env.exists():
        shutil.rmtree(env, ignore_errors=True)
    CACHE.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run([sys.executable, "-m", "venv", str(env)], check=True, capture_output=True)
        subprocess.run([str(env / "bin" / "pip"), "install", "-q", want],
                       check=True, capture_output=True, timeout=900)
    except subprocess.CalledProcessError as e:
        raise ResolveError(f"install {want} failed: {(e.stderr or b'').decode()[-300:]}") from e
    except subprocess.TimeoutExpired as e:
        raise ResolveError(f"install {want} timed out") from e
    marker.write_text(want)
    return env


def _probe(purl: str, version: str, script: str, *args: str, timeout: int = 180):
    env = venv_for(purl, version)
    r = subprocess.run([str(env / "bin" / "python"), "-c", script, *args],
                       capture_output=True, text=True, timeout=timeout)
    lines = r.stdout.strip().splitlines()
    if not lines:
        raise ResolveError(f"probe produced no output: {r.stderr.strip()[-200:]}")
    return json.loads(lines[-1])


def resolve(purl: str, version: str, name: str) -> dict:
    """{found, module, defining_module, qualname, file, roots} or {found: False, error}."""
    try:
        return _probe(purl, version, _RESOLVE, name, _dist(purl))
    except (ResolveError, subprocess.TimeoutExpired, ValueError) as e:
        return {"found": False, "error": str(e)[:300]}


def public_api(purl: str, version: str) -> list[str]:
    cf = CACHE / "_public_api" / f"{_dist(purl)}-{version}.json"
    if cf.exists():
        try:
            return json.loads(cf.read_text())
        except ValueError:
            pass
    try:
        names = _probe(purl, version, _PUBLIC_API, _dist(purl), timeout=240)
    except (ResolveError, subprocess.TimeoutExpired, ValueError):
        return []
    try:
        cf.parent.mkdir(parents=True, exist_ok=True)
        cf.write_text(json.dumps(names))
    except OSError:
        pass
    return names


def signature(purl: str, version: str, name: str) -> str | None:
    """A one-line signature for the judge, e.g. `async load(path) [construct Foo(cfg) first]`."""
    info = resolve(purl, version, name)
    if not info.get("found") or not info.get("module"):
        return None
    qual = info.get("qualname") or name.split(".")[-1]
    try:
        s = _probe(purl, version, _SHAPE, info["module"], qual)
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
