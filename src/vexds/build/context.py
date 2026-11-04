"""What the PoC prompt is shown of the installed code (decision:
wiki/decisions/2026-11-03-poc-context.md).

The PoC model used to see the app's own files and the sink's name, nothing of the code
between them. For a staged real app that hides the step the exploit depends on:
titiler-eopf calls titiler.xarray's `TilerFactory`, whose `xarray_open_dataset` hands the
client's `url` to zarr's `FsspecStore.from_url`, which calls `fsspec.url_to_fs`; the
vulnerable `_process_gen` is in a module fsspec imports only when a URL names it. Eleven
PoCs without that code either guessed at the payload or sent the wrong URL.

Two texts, both read from the sandbox's own image (the installed closure, so what the
prompt shows is what the app runs):

- `library_source`: the sink's source, its class's `__init__`, the seed's reach function
  (`v_dyn.library_reach_function`) and the library functions the sink calls, from the
  same probe `vexds seed recipe` uses (harvest/recipe.py `_SOURCE`).
- `dependency_path`: for a staged app (its files given), the functions in its installed
  dependencies that call the sink, and the functions in the packages the app imports that
  call those, read statically (ast; nothing is imported). A generated app has no such
  layer: its wrapper M is one of its own files, which the prompt already shows.

Either is None when it cannot be read; the prompt then goes without it. Both are untrusted
text (a library's source): the prompt fences them and says they are data.
"""

from __future__ import annotations

import ast
import json
import logging
import subprocess
from dataclasses import dataclass

log = logging.getLogger(__name__)

#: The longest library source shown to the PoC model (the recipe prompt's budget, so the
#: two models see the same amount of the library).
LIBRARY_CAP = 14500
#: The longest dependency path shown, and the most of it one function may take.
PATH_CAP = 8000
PATH_FUNCTION_CAP = 3000
#: How long one read of the image may take.
TIMEOUT_S = 300


#: A staged app whose files add up to more than this is shown to the PoC prompt only
#: along the route's call path (`app_files_on_path`); a smaller one is shown whole.
APP_FILES_CAP = 150_000
#: How many calls deep the path is followed from the route's handler.
APP_PATH_DEPTH = 6


@dataclass(frozen=True)
class PocContext:
    library_source: str | None = None
    dependency_path: str | None = None
    #: The staged app's files the PoC prompt shows, when not all of them (None: all).
    app_files: dict[str, str] | None = None

    def sizes(self) -> dict[str, int]:
        return {"library_source": len(self.library_source or ""),
                "dependency_path": len(self.dependency_path or ""),
                "app_files": sum(len(v) for v in (self.app_files or {}).values())}


def _cap(text: str, cap: int) -> str:
    return text if len(text) <= cap else text[:cap - 3].rstrip() + "..."


def format_library_source(module: str, qual: str, src: dict) -> str | None:
    """The probe's answer as one text: the sink, its class's __init__, the reach function
    and the callees, each under a `# name` line."""
    parts = [f"# {module}.{qual}\n{src.get('source') or ''}"]
    if src.get("owner_init_source"):
        parts.append(f"# {src.get('owner_class')}.__init__\n{src['owner_init_source']}")
    if src.get("reach_source") and src["reach_source"] != src.get("source"):
        parts.append(f"# {src['reach_name']}\n{src['reach_source']}")
    parts += [f"# {k}\n{v}" for k, v in (src.get("callees") or {}).items()]
    text = "\n\n".join(p for p in parts if p.strip())
    return _cap(text, LIBRARY_CAP) if text.strip() else None


def _in_image(image: str, script: str, *args: str) -> dict:
    from vexds.harvest import resolve as R
    out = R._run_in_container(image, script, tuple(args), TIMEOUT_S)
    result = json.loads(out.strip().splitlines()[-1])
    if not isinstance(result, dict):
        raise ValueError(f"expected a JSON object, got {type(result).__name__}")
    return result


def library_source(seed, image: str) -> str | None:
    from vexds.harvest import recipe as RC
    from vexds.harvest import resolve as R
    loc = seed.cve.location
    try:
        info = _in_image(image, R._RESOLVE, loc.fq_call, R._dist(seed.library.purl))
        if not info.get("found"):
            return None
        module = info.get("defining_module") or info.get("module")
        qual = info.get("qualname") or loc.fq_call.split(".")[-1]
        reach = seed.verification.v_dyn.library_reach_function or ""
        src = _in_image(image, RC._SOURCE, module, qual, str(RC.SOURCE_CHARS),
                        str(RC.INIT_CHARS), str(RC.CALLEE_CHARS), reach)
    except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as e:
        log.warning("  PoC context: library source not read: %s", str(e)[:200])
        return None
    return format_library_source(module, qual, src) if src.get("ok") else None


def app_imports(app_files: dict[str, str]) -> list[str]:
    """The modules the app's own files import (absolute imports), minus the app's own:
    an import is the app's when one of its files lives at that path. A namespace package
    is shared (titiler-eopf ships titiler/eopf/, titiler.xarray is installed), so
    `titiler.xarray.factory` stays and `titiler.eopf.reader` goes."""
    def own(m: str) -> bool:
        path = m.replace(".", "/")
        return any(p == path + ".py" or p.startswith(path + "/") for p in app_files)

    found: set[str] = set()
    for name, text in app_files.items():
        if not name.endswith(".py"):
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                found.add(node.module)
    return sorted(m for m in found if not own(m))


#: Run in the image (stdlib only, nothing imported from site-packages): the functions that
#: call the sink outside its library (level 1), and the functions in the app's imported
#: packages that call a level-1 function (level 2). argv: sink name, library top module,
#: per-function cap, total cap, then the app's imports.
_PATH_SCRIPT = r'''
import ast, json, os, site, sys
sink, lib_top, fcap, cap = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
imports = sys.argv[5:]
packages = {i.rsplit(".", 1)[0] if "." in i else i for i in imports} | set(imports)
# VEXDS_CONTEXT_SITE: other directories to read instead (the unit tests' fake packages).
bases = [p for p in (os.environ.get("VEXDS_CONTEXT_SITE") or "").split(os.pathsep) if p] \
    or [p for p in site.getsitepackages() if os.path.isdir(p)]

def facing(mod):
    return any(mod == p or mod.startswith(p + ".") for p in packages)

def modules():
    for base in bases:
        for d, subs, files in os.walk(base):
            rel = os.path.relpath(d, base)
            top = rel.split(os.sep)[0]
            if top == lib_top or top.endswith((".dist-info", ".egg-info")) or "__pycache__" in rel:
                subs[:] = []
                continue
            subs[:] = sorted(s for s in subs if s.isidentifier() and s not in ("tests", "test"))
            for f in sorted(files):
                if not f.endswith(".py"):
                    continue
                parts = ([] if rel == "." else rel.split(os.sep)) + [f[:-3]]
                if parts[-1] == "__init__":
                    parts = parts[:-1]
                if parts:
                    yield ".".join(parts), os.path.join(d, f)

def callers(names, mods):
    out = []
    for mod, path in mods:
        try:
            if os.path.getsize(path) > 400000:
                continue
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        if not any(n + "(" in text for n in names):
            continue
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            continue
        lines = text.splitlines()
        def visit(node, prefix):
            for ch in ast.iter_child_nodes(node):
                if isinstance(ch, ast.ClassDef):
                    visit(ch, prefix + ch.name + ".")
                elif isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    called = set()
                    for c in ast.walk(ch):
                        if isinstance(c, ast.Call):
                            f = c.func
                            n = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
                            if n in names:
                                called.add(n)
                    if called:
                        start = min([d.lineno for d in ch.decorator_list] + [ch.lineno])
                        src = "\n".join(lines[start - 1:ch.end_lineno])
                        out.append({"name": f"{mod}.{prefix}{ch.name}", "short": ch.name,
                                    "calls": sorted(called), "source": src[:fcap]})
                    visit(ch, prefix + ch.name + ".")
        visit(tree, "")
    return out

mods = list(modules())
level1 = callers({sink}, mods)
# A level-1 function named like half the stdlib (open, read, get) would make every call
# of that name in the app's packages look like a path: those are not followed.
GENERIC = {"open", "read", "write", "get", "set", "run", "call", "load", "dump", "main", "close",
           "start", "stop", "send", "fetch", "update", "init", "setup", "parse", "process"}
names = {f["short"] for f in level1 if not f["short"].startswith("__") and f["short"] not in GENERIC}
level2 = [f for f in callers(names, [m for m in mods if facing(m[0])]) if f["name"] not in {g["name"] for g in level1}] if names else []
used = {n for f in level2 for n in f["calls"]}
chain = level2 + [f for f in level1 if f["short"] in used]
chain += [f for f in level1 if facing(f["name"].rsplit(".", 1)[0]) and f not in chain]
picked, total = [], 0
for f in chain:
    if total + len(f["source"]) > cap:
        continue
    picked.append(f)
    total += len(f["source"])
print(json.dumps({"ok": True, "functions": picked, "level1": len(level1), "level2": len(level2)}))
'''


def format_dependency_path(functions: list[dict]) -> str | None:
    parts = [f"# {f['name']}  (calls {', '.join(f['calls'])})\n{f['source']}" for f in functions]
    return "\n\n".join(parts) or None


def dependency_path(seed, image: str, app_files: dict[str, str]) -> str | None:
    loc = seed.cve.location
    sink = loc.fq_call.rsplit(".", 1)[-1]
    try:
        out = _in_image(image, _PATH_SCRIPT, sink, loc.module.split(".")[0],
                        str(PATH_FUNCTION_CAP), str(PATH_CAP), *app_imports(app_files))
    except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as e:
        log.warning("  PoC context: dependency path not read: %s", str(e)[:200])
        return None
    return format_dependency_path(out.get("functions") or [])


def _functions(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def _called_names(fn) -> set[str]:
    out = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name):
                out.add(f.id)
            elif isinstance(f, ast.Attribute):
                out.add(f.attr)
    return out


def app_files_on_path(seed, files: dict[str, str], cap: int = APP_FILES_CAP,
                      depth: int = APP_PATH_DEPTH) -> dict[str, str] | None:
    """The staged app's files on the path from the PoC's route to the sink, for an app
    too big to show whole (text-generation-webui: 97 files, 867,000 characters, which
    buried the library source). None when the app fits under `cap` (shown whole, as
    before) or no function names the route. Read with ast, nothing run: the functions
    whose source (decorators included) holds the route's path, then every app function
    they call by name, `depth` calls deep; whole files, app.py first, the files nearest
    the route next, while they fit under `cap`."""
    if sum(len(v) for v in files.values()) <= cap:
        return None
    poc = getattr(getattr(seed, "synth", None), "poc", None)
    route = getattr(poc, "path", None) if getattr(poc, "transport", None) == "http" else None
    if not route or route == "/":
        return None
    defs: dict[str, set[str]] = {}
    calls: dict[tuple[str, str], set[str]] = {}
    starts = []
    for path, text in files.items():
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            continue
        for fn in _functions(tree):
            defs.setdefault(fn.name, set()).add(path)
            calls[(path, fn.name)] = _called_names(fn)
            seg = "".join(ast.get_source_segment(text, d) or "" for d in fn.decorator_list)
            if route in seg + (ast.get_source_segment(text, fn) or ""):
                starts.append((path, fn.name))
    if not starts:
        return None
    order, seen, frontier = [], set(starts), list(starts)
    for _ in range(depth + 1):
        nxt = []
        for path, name in frontier:
            if path not in order:
                order.append(path)
            for callee in sorted(calls.get((path, name), ())):
                for p in sorted(defs.get(callee, ())):
                    if (p, callee) not in seen:
                        seen.add((p, callee))
                        nxt.append((p, callee))
        frontier = nxt
    loc = getattr(getattr(seed, "cve", None), "location", None)
    for wrapper in getattr(loc, "reach_via", None) or []:
        order += sorted(p for p in defs.get(wrapper.split(".")[-1], ()) if p not in order)
    shown, used = {}, 0
    for path in (["app.py"] if "app.py" in files else []) + order:
        if path in shown or used + len(files[path]) > cap:
            continue
        shown[path] = files[path]
        used += len(files[path])
    return shown


def gather(seed, sandbox, app_files: dict[str, str] | None = None) -> PocContext:
    """The PoC context for `seed` from `sandbox`'s image; empty without a Docker image
    (the host backend: the tests, the in-container driver). The dependency path is read
    only for a staged app, given as `app_files`: a generated app's wrapper is one of its
    own files, already in the prompt."""
    image = getattr(sandbox, "docker_image", None)
    if not image:
        return PocContext()
    ctx = PocContext(
        library_source=library_source(seed, image),
        dependency_path=dependency_path(seed, image, app_files) if app_files else None,
        app_files=app_files_on_path(seed, app_files) if app_files else None)
    log.info("  PoC context: %s", ctx.sizes())
    return ctx


__all__ = ["LIBRARY_CAP", "PATH_CAP", "PocContext", "app_imports", "dependency_path",
           "format_dependency_path", "format_library_source", "gather", "library_source"]
