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
import textwrap
from dataclasses import dataclass
from pathlib import Path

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


_URLCONF_CALLS = {"url", "path", "re_path"}


def _view_name(node) -> str | None:
    """The function a URLconf entry routes to: `views.f`, `f`, or `views.C.as_view()`."""
    if isinstance(node, ast.Call):
        node = node.func.value if isinstance(node.func, ast.Attribute) else node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _route_tail(decorator, route: str) -> bool:
    """A decorator call whose first argument is a literal path that is the tail of `route`
    at a segment boundary (`@bp.route("/upload")`, `@router.post("/analyze")`)."""
    if not (isinstance(decorator, ast.Call) and decorator.args
            and isinstance(decorator.args[0], ast.Constant) and isinstance(decorator.args[0].value, str)):
        return False
    pat, want = decorator.args[0].value.strip("/"), route.strip("/")
    return bool(pat) and "<" not in pat and "{" not in pat and (want == pat or want.endswith("/" + pat))


def _django_views_for(route: str, files: dict[str, str]) -> set[str]:
    """Views of url()/path()/re_path() entries whose literal pattern (anchors stripped, no
    regex group) is the tail of `route`, at a segment boundary. Include prefixes are not
    resolved, so a short pattern may match in several apps: every match is kept."""
    want = route.strip("/")
    out: set[str] = set()
    for text in files.values():
        if "url(" not in text and "path(" not in text:
            continue
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            continue
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and len(node.args) >= 2
                    and _view_name(node.func) in _URLCONF_CALLS
                    and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
                continue
            pat = node.args[0].value.lstrip("^").rstrip("$").strip("/")
            if not pat or any(c in pat for c in "()[]*+?\\|{}"):
                continue
            if want == pat or want.endswith("/" + pat):
                name = _view_name(node.args[1])
                if name:
                    out.add(name)
    return out


#: Attribute-call names too common to follow on the route's walk: `x.get(...)` would pull
#: in every app function named get (#104 review). The same list as _PATH_SCRIPT's GENERIC.
_GENERIC_CALLS = frozenset({"open", "read", "write", "get", "set", "run", "call", "load", "dump", "main",
                            "close", "start", "stop", "send", "fetch", "update", "init", "setup", "parse",
                            "process"})


def app_files_on_path(seed, files: dict[str, str], cap: int = APP_FILES_CAP,
                      depth: int = APP_PATH_DEPTH) -> dict[str, str] | None:
    """The staged app's files on the path from the PoC's route to the sink, for an app
    too big to show whole (text-generation-webui: 97 files, 867,000 characters, which
    buried the library source). None when the app fits under `cap` (shown whole, as
    before) or no function names the route. Read with ast, nothing run: the functions
    whose source (decorators included) holds the route's path, then every app function
    they call by name, `depth` calls deep. Whole files while they fit under `cap`, in
    this order (#104 review): app.py, the route's own files, the files defining a
    `reach_via` wrapper, the files calling the sink by name, then the rest of the walk.
    A file too big to show whole becomes an excerpt of its functions on the route and
    its wrappers."""
    if sum(len(v) for v in files.values()) <= cap:
        return None
    starts, reached = _path_walk(seed, files, depth)
    if not reached:
        poc = getattr(getattr(seed, "synth", None), "poc", None)
        route = getattr(poc, "path", None) if getattr(poc, "transport", None) == "http" else None
        if route and route != "/":   # a CLI app or route "/" has no route to look for (#104 review)
            log.warning("  PoC context: a big staged app (%d files) and no function names the route: "
                        "the prompt shows it whole", len(files))
        return None
    loc = getattr(getattr(seed, "cve", None), "location", None)
    wrappers = {w.split(".")[-1] for w in (getattr(loc, "reach_via", None) or [])}
    fq_call = getattr(loc, "fq_call", "") or ""
    module = getattr(loc, "module", "") or ""
    wrapper_fns: list[tuple[str, str]] = []
    sink_files: list[str] = []
    for path, text in sorted(files.items()):
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            continue
        bound = _import_bindings(tree)
        for fn in _functions(tree):
            if fn.name in wrappers:
                wrapper_fns.append((path, fn.name))
            if fq_call and path not in sink_files and _calls_sink(fn, bound, fq_call, module):
                sink_files.append(path)
    order: list[str] = []
    for path in ((["app.py"] if "app.py" in files else []) + [p for p, _ in starts]
                 + [p for p, _ in wrapper_fns] + sink_files + [p for p, _ in reached]):
        if path not in order:
            order.append(path)
    shown, used = {}, 0
    for path in order:
        if used + len(files[path]) <= cap:
            shown[path] = files[path]
            used += len(files[path])
            continue
        # Too big to show whole (dtale/views.py, 166,607 characters, holds the route): its
        # functions on the route and its wrappers only, so neither the route's own file
        # nor a wrapper's is the one left out.
        mine = [(p, n) for p, n in reached + wrapper_fns if p == path]
        excerpt = "\n\n".join(dict.fromkeys(s for s in _function_sources(files, mine) if s))
        if excerpt and used + len(excerpt) <= cap:
            shown[f"{path} (excerpt: its functions on the route)"] = excerpt
            used += len(excerpt)
    return shown


def _walk_calls(fn) -> set[str]:
    """The names `fn` calls, for the route's walk: a plain call by name (`load(r)`) always,
    an attribute call (`x.get(...)`) unless its name is generic, since `requests.get` or
    `dict.get` would otherwise pull in every app function named get (#104 review)."""
    out = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name):
                out.add(f.id)
            elif isinstance(f, ast.Attribute) and f.attr not in _GENERIC_CALLS:
                out.add(f.attr)
    return out


def _import_bindings(tree: ast.AST) -> dict[str, str]:
    """Names a module's imports bind, to what they name: `import torch as t` -> t: torch,
    `import a.b` -> a: a, `from pdfminer import high_level as hl` -> hl: pdfminer.high_level."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    out[a.asname] = a.name
                else:
                    out[a.name.split(".")[0]] = a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                out[a.asname or a.name] = f"{node.module}.{a.name}"
    return out


def _dotted(node, bound: dict[str, str]) -> str | None:
    """`a.b.c` as written, its first name resolved through the file's imports."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join([bound.get(node.id, node.id)] + parts[::-1])


def _calls_sink(fn, bound: dict[str, str], fq_call: str, module: str) -> bool:
    """`fn` calls the sink: by its bare name (`load(r)`, as from `from torch import load`),
    or as an attribute whose receiver is the sink's module or owner (`torch.load`,
    `t.load` after `import torch as t`). `json.load(f)` or `x.load()` with fq_call
    `torch.load` does not count (#104 review)."""
    owner, _, name = fq_call.rpartition(".")
    if not name:
        return False
    for node in ast.walk(fn):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if isinstance(f, ast.Name) and f.id == name:
            return True
        if isinstance(f, ast.Attribute) and f.attr == name and owner:
            recv = _dotted(f.value, bound)
            if recv and (recv in (owner, module) or recv.endswith("." + owner)):
                return True
    return False


def _route_in(route: str, text: str) -> bool:
    """`route` in `text` as a whole path: `/upload` is not in "/upload_file" (#104 review)."""
    i = text.find(route)
    while i >= 0:
        nxt = text[i + len(route): i + len(route) + 1]
        if not nxt or not (nxt.isalnum() or nxt in "_-./"):
            return True
        i = text.find(route, i + 1)
    return False


def path_functions(seed, files: dict[str, str], depth: int = APP_PATH_DEPTH) -> list[tuple[str, str]]:
    """The app functions on the PoC's route, (file, name) in the order reached: the ones whose
    source or decorators hold the route (else the Django views routed to it), then every app
    function they call by name, `depth` calls deep. Empty when the seed has no http route or
    nothing names it. Read with ast, nothing run."""
    return _path_walk(seed, files, depth)[1]


def _path_walk(seed, files: dict[str, str], depth: int) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """(the route's own functions, every function reached), for `path_functions`."""
    poc = getattr(getattr(seed, "synth", None), "poc", None)
    route = getattr(poc, "path", None) if getattr(poc, "transport", None) == "http" else None
    if not route or route == "/":
        return [], []
    defs: dict[str, set[str]] = {}
    calls: dict[tuple[str, str], set[str]] = {}
    starts, tails = [], []
    for path, text in files.items():
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            continue
        for fn in _functions(tree):
            defs.setdefault(fn.name, set()).add(path)
            # Two methods of one name in a file (UploadView.post, OtherView.post): both
            # callee sets are followed, not the last one's only (#104 review).
            calls.setdefault((path, fn.name), set()).update(_walk_calls(fn))
            seg = "".join(ast.get_source_segment(text, d) or "" for d in fn.decorator_list)
            if _route_in(route, seg + (ast.get_source_segment(text, fn) or "")):
                if (path, fn.name) not in starts:
                    starts.append((path, fn.name))
            elif any(_route_tail(d, route) for d in fn.decorator_list):
                if (path, fn.name) not in tails:
                    tails.append((path, fn.name))
    if not starts:
        # A blueprint/router prefix keeps the full route out of the source (dtale:
        # @dtale.route("/upload") under /dtale; FastAPI @router.post("/analyze") under /api/v1).
        starts = tails
    if not starts:
        # A Django URLconf names the view apart from its function, by a regex or path piece
        # under include() prefixes (lnldb: url(r'^checkout/$', views.snipe_checkout) under
        # ^db/equipment/): start from every view whose pattern is the route's tail.
        views = _django_views_for(route, files)
        starts = [(p, v) for v in sorted(views) for p in sorted(defs.get(v, ()))]
    if not starts:
        return [], []
    reached, seen, frontier = [], set(starts), list(starts)
    for _ in range(depth + 1):
        nxt = []
        for path, name in frontier:
            reached.append((path, name))
            for callee in sorted(calls.get((path, name), ())):
                for p in sorted(defs.get(callee, ())):
                    if (p, callee) not in seen:
                        seen.add((p, callee))
                        nxt.append((p, callee))
        frontier = nxt
    return starts, reached


def _function_sources(files: dict[str, str], fns: list[tuple[str, str]]) -> list[str]:
    """The source of each (file, name) in `fns`, in that order; every definition of that
    name in the file, so a same-named method elsewhere in it does not replace the one on
    the route (#104 review)."""
    by_file: dict[str, dict[str, list[str]]] = {}
    out = []
    for path, name in fns:
        if path not in by_file:
            by_file[path] = {}
            try:
                tree = ast.parse(files[path])
                lines = files[path].splitlines()
                # Whole lines, decorators included (they hold the route), comments kept.
                for fn in sorted(_functions(tree), key=lambda f: f.lineno):
                    start = min([fn.lineno] + [d.lineno for d in fn.decorator_list])
                    by_file[path].setdefault(fn.name, []).append("\n".join(lines[start - 1:fn.end_lineno]))
            except (KeyError, SyntaxError, ValueError):
                pass
        out.append("\n\n".join(by_file[path].get(name, [])))
    return out


def gather(seed, sandbox, app_files: dict[str, str] | None = None) -> PocContext:
    """The PoC context for `seed` from `sandbox`'s image; empty without a Docker image
    (the host backend: the tests, the in-container driver). The dependency path is read
    only for a staged app, given as `app_files`: a generated app's wrapper is one of its
    own files, already in the prompt."""
    image = getattr(sandbox, "docker_image", None)
    if not image:
        return PocContext()
    shown = app_files_on_path(seed, app_files) if app_files else None
    if app_files and getattr(sandbox, "workdir", None):
        # Templates named on the route's own functions first (lnldb's generate_receipt names
        # the PDF template), then those named anywhere in the shown files.
        on_path = _function_sources(app_files, path_functions(seed, app_files))
        templates = referenced_templates(Path(sandbox.workdir), shown or app_files, first=on_path)
        if templates:
            shown = {**(shown or app_files), **templates}
    ctx = PocContext(
        library_source=library_source(seed, image),
        dependency_path=dependency_path(seed, image, app_files) if app_files else None,
        app_files=shown)
    log.info("  PoC context: %s", ctx.sizes())
    return ctx


#: Templates the PoC prompt adds to a staged app's .py files, and their caps.
TEMPLATE_SUFFIXES = (".html", ".htm", ".jinja", ".jinja2", ".j2")
TEMPLATE_CAP, TEMPLATE_TOTAL_CAP = 8000, 30000


def referenced_templates(workdir: Path, py_files: dict[str, str], first: list[str] = (),
                         cap: int = TEMPLATE_CAP, total: int = TEMPLATE_TOTAL_CAP) -> dict[str, str]:
    """The app's template files that a string literal in `py_files` names, by path suffix
    (lnldb: 'pdf_templates/checkout_receipt.html' -> site_tmpl/pdf_templates/checkout_receipt.html,
    where `{{ asset_info.name|safe }}` decides what reaches xhtml2pdf). The .py files alone
    never show how a field is rendered. Read as text, each cut at `cap`, `total` in all."""
    names: list[str] = []          # `first` (the route's functions), then the shown files
    for text in [*first, *py_files.values()]:
        try:
            tree = ast.parse(textwrap.dedent(text))
        except (SyntaxError, ValueError):
            continue
        for node in ast.walk(tree):
            if (isinstance(node, ast.Constant) and isinstance(node.value, str)
                    and node.value.endswith(TEMPLATE_SUFFIXES) and len(node.value) < 200
                    and node.value.lstrip("/") not in names):
                names.append(node.value.lstrip("/"))
    if not names:
        return {}
    found = sorted(p.relative_to(workdir).as_posix() for p in workdir.rglob("*")
                   if p.is_file() and p.suffix in TEMPLATE_SUFFIXES)
    out, used = {}, 0
    for n in names:
        for rel in (r for r in found if (r == n or r.endswith("/" + n)) and r not in out):
            try:
                text = (workdir / rel).read_text(encoding="utf-8", errors="replace")[:cap]
            except OSError:
                continue
            if used + len(text) > total:
                return out
            out[rel], used = text, used + len(text)
    return out


__all__ = ["LIBRARY_CAP", "PATH_CAP", "PocContext", "app_imports", "dependency_path",
           "format_dependency_path", "format_library_source", "gather", "library_source"]
