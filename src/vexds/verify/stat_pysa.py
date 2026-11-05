"""V_stat's second reachability engine: Pysa (Meta's Pyre taint analysis), beside CodeQL (#78).

Per sample, Pysa gets:
  * the program: app.py, plus the local wrapper packages M for a transitive seed
    (`source_directories`);
  * the installed library, for types and call resolution (`search_path`): only the
    top-level packages the program imports, from the image's site-packages, which
    keeps a run at a few seconds instead of minutes over the whole site-packages;
  * the models: `resources/rules/pysa/taint.config` and `sources.pysa` (the same for
    every seed), and a `seed.pysa` generated from the seed: the sink query, which
    taints every argument of the call, and the Xi_cwe sanitizers of its CWEs
    (`resources/xi_cwe.yaml`, as V_spec and Mut use), through which taint stops.

The result is the number of rule-5001 issues (request input reaches the sink), or
None when Pysa could not give a verdict: pyre is missing, could not start, failed (a
non-zero exit or output that is not a list of issues) or timed out, or the sink query
matched nothing (the sink name did not resolve). A run with no verdict never counts
as "no path". Matching the sink does not mean every call site resolved: with the
library uninstalled (component_not_present), Pyre's bundled stubs still match
`yaml.load` while a guarded import loses the call, so Pysa reports 0. That is why its
"no path" never overrides a CodeQL path (`stat._v_stat_reach`).
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

#: The rule code in resources/rules/pysa/taint.config.
RULE_CODE = 5001
#: The name every generated sink query starts with (checked in the query dump).
SINK_QUERY = "vexds_seed_sink"
ANALYZE_TIMEOUT = int(os.environ.get("VEXDS_PYSA_TIMEOUT", "300"))

# Run with the app's interpreter (the one the library is installed for), not the
# pipeline's venv: prints where the sink is defined, so a re-exported name
# (`pkg.f` defined in `pkg.core`) still matches Pysa's fully qualified name.
_RESOLVER = r"""
import importlib, json, sys
module, fq_call = sys.argv[1], sys.argv[2]
out = {"ok": False}
try:
    mod = importlib.import_module(module)
    # `fq_call` under `module` (yaml.load), or relative to it: a class path first
    # (banks `Prompt.text`), then the last name (ply.yacc `yacc.yacc`).
    rests = ([fq_call[len(module) + 1:]] if fq_call.startswith(module + ".")
             else [fq_call, fq_call.split(".")[-1]])
    for rest in rests:
        obj = mod
        try:
            for part in rest.split("."):
                obj = getattr(obj, part)
            break
        except AttributeError:
            if rest == rests[-1]:
                raise
    defmod, qual = getattr(obj, "__module__", None), getattr(obj, "__qualname__", None)
    if defmod and qual:
        out = {"ok": True, "fqn": defmod + "." + qual}
        init = getattr(obj, "__init__", None) if isinstance(obj, type) else None
        if init is not None and getattr(init, "__qualname__", "").endswith(".__init__"):
            out["init_fqn"] = init.__module__ + "." + init.__qualname__
except Exception as exc:
    out = {"ok": False, "err": "%s: %s" % (type(exc).__name__, exc)}
print(json.dumps(out))
"""


@dataclass
class PysaRun:
    issues: int | None      # None: no verdict (see the module docstring)
    detail: str


def pyre_bin() -> str | None:
    return os.environ.get("VEXDS_PYRE_BIN") or shutil.which("pyre")


def _rules_dir() -> Path:
    from vexds.paths import RESOURCES
    return RESOURCES / "rules" / "pysa"


def resolve_sink(python: Path | None, module: str | None, fq_call: str) -> list[str]:
    """The fully qualified names the sink query matches: where the sink is defined
    (and its `__init__` for a class), plus `fq_call` itself as written."""
    names = [fq_call]
    if python is None or not module or not Path(python).exists():
        return names
    try:
        proc = subprocess.run([str(python), "-c", _RESOLVER, module, fq_call],
                              capture_output=True, text=True, timeout=60)
        out = json.loads((proc.stdout or "").strip().splitlines()[-1])
    except (subprocess.TimeoutExpired, OSError, IndexError, json.JSONDecodeError):
        return names
    if out.get("ok"):
        names += [n for n in (out.get("fqn"), out.get("init_fqn")) if n and n not in names]
    return names


def sink_models(fq_names: list[str]) -> str:
    """One query per kind (function, method) over the sink's names: every argument
    of the call is a SeedSink, like CodeQL's sink (any argument of the call)."""
    where = ", ".join(f'fully_qualified_name.equals("{n}")' for n in fq_names)
    where = where if len(fq_names) == 1 else f"AnyOf({where})"
    return "".join(
        f'ModelQuery(\n  name = "{SINK_QUERY}_{kind}",\n  find = "{kind}",\n'
        f'  where = [{where}],\n  model = [Parameters(TaintSink[SeedSink])]\n)\n\n'
        for kind in ("functions", "methods"))


def sanitizer_models(symbols: list[str]) -> str:
    """The Xi_cwe sanitizers as queries: taint does not pass through their arguments
    (`shlex.quote(body)` is no longer request input). A query that matches nothing,
    a class name such as `yaml.SafeLoader` say, is not an error."""
    if not symbols:
        return ""
    where = ", ".join(f'fully_qualified_name.equals("{s}")' for s in symbols)
    where = where if len(symbols) == 1 else f"AnyOf({where})"
    return "".join(
        f'ModelQuery(\n  name = "vexds_xi_cwe_{kind}",\n  find = "{kind}",\n'
        f'  where = [{where}],\n  model = [AllParameters(Sanitize[TaintInTaintOut])]\n)\n\n'
        for kind in ("functions", "methods"))


def _imported_roots(project: Path) -> set[str]:
    """The top-level module names the program's files import (absolute imports)."""
    names: set[str] = set()
    for p in project.rglob("*.py"):
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                names.add(node.module.split(".")[0])
    return names


def search_path(project: Path, site_packages: Path | None, fq_names: list[str]) -> list[dict]:
    """Pyre search-path entries for the installed packages the program needs: what it
    imports, the sink's own package, and werkzeug under Flask (sources.pysa's
    Request). Local packages are in the project, not here."""
    if site_packages is None or not site_packages.is_dir():
        return []
    roots = _imported_roots(project) | {n.split(".")[0] for n in fq_names}
    if "flask" in roots:
        roots.add("werkzeug")
    local = {p.name for p in project.iterdir()} | {p.stem for p in project.glob("*.py")}
    entries = []
    for r in sorted(roots - local):
        # A package is named by its directory, a single-module library by its file.
        src = r if (site_packages / r).is_dir() else f"{r}.py"
        if (site_packages / src).exists():
            entries.append({"import_root": str(site_packages), "source": src})
    return entries


def stage_project(dst: Path, source_path: Path, *, with_local_packages: bool) -> None:
    """The program Pysa analyzes: a staged app's files (a directory), or app.py plus,
    for a transitive seed, the local wrapper packages next to it -- the same files
    CodeQL's database is built from."""
    if source_path.is_dir():
        shutil.copytree(source_path, dst, ignore=shutil.ignore_patterns("__pycache__"))
        return
    dst.mkdir(parents=True)
    shutil.copy(source_path, dst / "app.py")
    if with_local_packages:
        for entry in source_path.parent.iterdir():
            if entry.is_dir() and entry.name != "__pycache__" and (entry / "__init__.py").exists():
                shutil.copytree(entry, dst / entry.name, ignore=shutil.ignore_patterns("__pycache__"))


def _sink_matched(dump: Path) -> bool:
    """Did a generated sink query match a callable? pyre 0.9.25 writes
    `--dump-model-query-results` as a list of `{"<models file>/<query name>": [match, ...]}`,
    and `[]` when nothing matched."""
    try:
        data = json.loads(dump.read_text() or "[]")
    except (OSError, json.JSONDecodeError):
        return False
    groups = data if isinstance(data, list) else [data]
    return any(SINK_QUERY in name and matches
               for g in groups if isinstance(g, dict) for name, matches in g.items())


def run_pysa(source_path: Path, fq_call: str, *, module: str | None = None,
             cwe: list | None = None, site_packages: Path | None = None,
             python: Path | None = None, with_local_packages: bool = False) -> PysaRun:
    from vexds.verify.spec import sanitizers_for
    binp = pyre_bin()
    if binp is None:
        return PysaRun(None, "pyre is not on PATH (pip install pyre-check)")
    fq_names = resolve_sink(python, module, fq_call)
    with tempfile.TemporaryDirectory(prefix="vexds-pysa-") as td:
        wd = Path(td)
        proj, models = wd / "proj", wd / "models"
        stage_project(proj, source_path, with_local_packages=with_local_packages)
        models.mkdir()
        shutil.copy(_rules_dir() / "taint.config", models / "taint.config")
        shutil.copy(_rules_dir() / "sources.pysa", models / "sources.pysa")
        (models / "seed.pysa").write_text(
            sink_models(fq_names) + sanitizer_models(sanitizers_for(list(cwe or []))))
        (proj / ".pyre_configuration").write_text(json.dumps({
            "source_directories": ["."],
            "search_path": search_path(proj, site_packages, fq_names),
            "taint_models_path": [str(models)],
        }))
        dump = wd / "queries.json"
        try:
            proc = subprocess.run(
                [binp, "--noninteractive", "analyze", "--dump-model-query-results", str(dump)],
                cwd=proj, capture_output=True, text=True, timeout=ANALYZE_TIMEOUT)
        except subprocess.TimeoutExpired:
            return PysaRun(None, "pysa timed out")
        except OSError as exc:
            return PysaRun(None, f"pysa could not start ({binp}): {exc}")
        try:
            issues = json.loads(proc.stdout or "")
        except json.JSONDecodeError:
            issues = None
        # A failed run never counts as "no path": only a list from a clean exit does.
        if proc.returncode != 0 or not isinstance(issues, list):
            tail = (proc.stdout or proc.stderr or "").strip()[-200:]
            return PysaRun(None, f"pysa failed (exit {proc.returncode}): {tail!r}")
        if not _sink_matched(dump):
            return PysaRun(None, f"pysa: no callable matched the sink {fq_names} "
                                 "(library not in the image?)")
    n = sum(1 for i in issues if isinstance(i, dict) and i.get("code") == RULE_CODE)
    return PysaRun(n, f"pysa: {n} path(s) to `{fq_call}`")
