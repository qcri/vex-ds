"""chain-check's two analysers beside its own ast call graph: CodeQL and Pysa.

Both run over the library release's own files (nothing is installed or imported):

  CodeQL  a database over the release; `resources/rules/chaincheck/CallEdges.ql` exports the call
          graph CodeQL resolves (type tracking through self, cls, super, imports), and
          chain-check walks it hop by hop as it walks its own graph. A hop is a call path.
  Pysa    taint, per hop: the entry point's arguments are a source and any argument of a root-cause
          function a sink (rule 6001); a root-cause function's arguments are a source and any
          argument of the sink, a def or an outside call such as `pickle.load`, a sink (rule 6002).
          A hop is a data path, so Pysa's "found" is the stronger claim.

Each engine gives True (found), False (searched, not found) or None (no verdict: the tool is
missing, failed, timed out, or a query matched no callable). None never counts as "not found".
A hop whose source functions (the entry point, or the root cause for hop 2) take no argument
besides self or cls (a property, `handle(self)`) has no source for Pysa: its data reaches them
through the object. Pysa's query then matches no callable, and the note says why.

Tools: `VEXDS_CODEQL_BIN` (else `codeql` on PATH) and `VEXDS_PYRE_BIN` (else `pyre`), the
versions the harness image pins (CodeQL bundle 2.25.6, pyre-check 0.9.25). `VEXDS_PYRE_WRAP`
names a wrapper that runs its arguments with the work folder at /work, for a host whose glibc is
older than pyre.bin needs (2.34): the wrapper gets the folder in `WORK`. `VEXDS_CHAINCHECK_CACHE`
keeps CodeQL's call rows per release between runs (the database itself is built per seed in a
temporary folder under `VEXDS_CHAINCHECK_TMP`, and goes with it).
"""
from __future__ import annotations

import ast
import csv
import fcntl
import hashlib
import io
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

CODEQL_TIMEOUT = int(os.environ.get("VEXDS_CHAINCHECK_CODEQL_TIMEOUT", "1800"))
PYSA_TIMEOUT = int(os.environ.get("VEXDS_CHAINCHECK_PYSA_TIMEOUT", "1200"))
RULE_ENTRY, RULE_SINK = 6001, 6002
QUERY_PREFIX = "vexds_chain"
THREADS = int(os.environ.get("VEXDS_CHAINCHECK_THREADS", "0"))      # CodeQL: 0 = one per core
RAM_MB = int(os.environ.get("VEXDS_CHAINCHECK_RAM_MB", "16000"))
DISK_CACHE_MB = int(os.environ.get("VEXDS_CHAINCHECK_DISK_CACHE_MB", "4000"))


@dataclass
class EngineRun:
    """One engine on one release: per hop True/False/None, and why."""
    hop1: bool | None = None
    hop2: bool | None = None
    detail: str = ""
    paths: dict = field(default_factory=dict)       # hop -> what the engine showed (path, issue)


def _rules() -> Path:
    from vexds.paths import RESOURCES
    return RESOURCES / "rules" / "chaincheck"


def stage(files: dict[str, str], dst: Path) -> Path:
    """The release's files under dst/src, as installed (site-packages paths)."""
    src = dst / "src"
    for p, text in files.items():
        f = src / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    return src


def files_key(files: dict[str, str]) -> str:
    h = hashlib.sha256()
    for p in sorted(files):
        h.update(p.encode() + b"\0" + files[p].encode() + b"\0")
    return h.hexdigest()[:16]


# ------------------------------------------------------------------ CodeQL

def codeql_bin() -> str | None:
    return os.environ.get("VEXDS_CODEQL_BIN") or shutil.which("codeql")


def codeql_edges(files: dict[str, str], work: Path) -> tuple[list[tuple[str, str, str, str, str]] | None, str]:
    """The call rows (caller path, caller qualname, kind, target path, target qualname), or None
    and why when CodeQL gave none. The database is built in `work` (gone with the seed's
    scratch folder); only the rows are kept in `VEXDS_CHAINCHECK_CACHE`, one file per release,
    under a lock so two seeds of the same release build it once."""
    cq = codeql_bin()
    if cq is None:
        return None, "codeql is not on PATH (VEXDS_CODEQL_BIN)"
    cache = os.environ.get("VEXDS_CHAINCHECK_CACHE")
    if not cache:
        return _codeql_build(cq, files, work)
    out = Path(cache) / f"codeql-{files_key(files)}.edges.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(str(out) + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if out.is_file():
            return _read_edges(out.read_text()), f"codeql: cached {out.name}"
        rows, why = _codeql_build(cq, files, work)
        if rows is not None:
            out.write_text(_CSV_HEAD + "".join(_csv_row(r) for r in rows))
        return rows, why


_CSV_HEAD = "caller_path,caller_qual,kind,target_path,target_qual\n"


def _csv_row(r) -> str:
    b = io.StringIO()
    csv.writer(b, lineterminator="\n").writerow(r)
    return b.getvalue()


def _codeql_build(cq: str, files: dict[str, str], work: Path):
    base = work / "codeql"
    base.mkdir(parents=True, exist_ok=True)
    src, db, bqrs = stage(files, base), base / "db", base / "edges.bqrs"
    limits = [f"--threads={THREADS}", f"--ram={RAM_MB}"]
    try:
        r = subprocess.run([cq, "database", "create", str(db), "--language=python",
                            f"--source-root={src}", "--overwrite", "-q", *limits],
                           capture_output=True, text=True, timeout=CODEQL_TIMEOUT)
        if r.returncode != 0:
            return None, f"codeql database create failed: {r.stderr.strip()[-200:]!r}"
        r = subprocess.run([cq, "query", "run", str(_rules() / "CallEdges.ql"), "-d", str(db),
                            "-o", str(bqrs), "-q", *limits, f"--max-disk-cache={DISK_CACHE_MB}"],
                           capture_output=True, text=True, timeout=CODEQL_TIMEOUT)
        if r.returncode != 0:
            return None, f"codeql query failed: {r.stderr.strip()[-200:]!r}"
        r = subprocess.run([cq, "bqrs", "decode", "--format=csv", str(bqrs)],
                           capture_output=True, text=True, timeout=CODEQL_TIMEOUT)
        if r.returncode != 0:
            return None, f"codeql bqrs decode failed: {r.stderr.strip()[-200:]!r}"
    except subprocess.TimeoutExpired:
        return None, f"codeql timed out ({CODEQL_TIMEOUT} s)"
    except OSError as e:
        return None, f"codeql could not start ({cq}): {e}"
    return _read_edges(r.stdout), "codeql: ran"


def _read_edges(text: str) -> list[tuple[str, str, str, str, str]]:
    rows = list(csv.reader(io.StringIO(text)))
    return [tuple(r) for r in rows[1:] if len(r) == 5]           # first row: the column names


def edge_index(edges, defs: dict[tuple[str, str], str]):
    """CodeQL's rows on chain-check's def ids. A nested function, lambda or comprehension
    (`f.inner`, `f.listcomp`) is credited to the def that holds it, as the ast graph does.
    -> (forward: id -> [(id, kind)], api: id -> {outside call names})"""
    def to_id(path: str, qual: str) -> str | None:
        parts = qual.split(".")
        while parts:
            did = defs.get((path, ".".join(parts)))
            if did:
                return did
            parts.pop()
        return None

    fwd: dict[str, list[tuple[str, str]]] = {}
    api: dict[str, set[str]] = {}
    for cpath, cqual, kind, tpath, tqual in edges:
        a = to_id(cpath, cqual)
        if a is None:
            continue
        if kind == "api":
            api.setdefault(a, set()).add(tqual)
            continue
        b = defs.get((tpath, tqual + ".__init__")) if kind == "class" else None
        b = b or to_id(tpath, tqual)
        if b and b != a:
            fwd.setdefault(a, []).append((b, kind))
    return fwd, api


# ------------------------------------------------------------------ Pysa

def pyre_bin() -> str | None:
    return os.environ.get("VEXDS_PYRE_BIN") or shutil.which("pyre") or (
        "pyre" if os.environ.get("VEXDS_PYRE_WRAP") else None)


def fqn(did: str) -> str:
    """A def id (`pkg.mod:Cls.meth`) as Pysa names it (`pkg.mod.Cls.meth`)."""
    return did.replace(":", ".")


def call_fqns(name: str) -> list[str]:
    """An outside call name as Pysa may name it: `open` is `builtins.open`."""
    return [name] if "." in name else [name, f"builtins.{name}"]


def _query(name: str, names: list[str], model: str) -> str:
    where = ", ".join(f'fully_qualified_name.equals("{n}")' for n in names)
    where = where if len(names) == 1 else f"AnyOf({where})"
    return "".join(f'ModelQuery(\n  name = "{QUERY_PREFIX}_{name}_{kind}",\n  find = "{kind}",\n'
                   f'  where = [{where}],\n  model = [{model}]\n)\n\n' for kind in ("functions", "methods"))


def pysa_models(entry: list[str], root_cause: list[str], sink_defs: list[str], sink_calls: list[str]) -> str:
    src = 'Parameters(TaintSource[{}], where=[Not(name.equals("self")), Not(name.equals("cls"))])'
    out = ""
    if entry and root_cause:
        out += _query("entry", [fqn(e) for e in entry], src.format("ChainEntry"))
        out += _query("rc_sink", [fqn(r) for r in root_cause], "Parameters(TaintSink[ChainRootCauseSink])")
    sinks = [fqn(s) for s in sink_defs] + [n for c in sink_calls for n in call_fqns(c)]
    if root_cause and sinks:
        out += _query("rc_source", [fqn(r) for r in root_cause], src.format("ChainRootCause"))
        out += _query("sink", sinks, "Parameters(TaintSink[ChainSink])")
    return out


def _def_node(files: dict[str, str], did: str):
    """The ast def of a def id (`pkg.mod:Cls.meth`) in the release's files, or None."""
    mod, _, qual = did.partition(":")
    base = mod.replace(".", "/")
    text = files.get(f"{base}.py", files.get(f"{base}/__init__.py"))
    if text is None or not qual:
        return None
    try:
        body = ast.parse(text).body
    except (SyntaxError, ValueError):
        return None
    node = None
    for part in qual.split("."):
        node = next((n for n in body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                     and n.name == part), None)
        if node is None:
            return None
        body = node.body
    return node if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else None


def only_self(files: dict[str, str], dids: list[str]) -> bool:
    """Whether every def of `dids` was found and takes no parameter besides self or cls: Pysa's
    source (the non-self parameters) has nothing to taint there."""
    nodes = [_def_node(files, d) for d in dids]
    if not nodes or any(n is None for n in nodes):
        return False
    for n in nodes:
        a = n.args
        params = [p.arg for p in (*a.posonlyargs, *a.args, *a.kwonlyargs)]
        params += [p.arg for p in (a.vararg, a.kwarg) if p is not None]
        if [p for p in params if p not in ("self", "cls")]:
            return False
    return True


def _matched(dump: Path) -> set[str]:
    """The generated queries that matched a callable (pyre 0.9.25's --dump-model-query-results)."""
    try:
        data = json.loads(dump.read_text() or "[]")
    except (OSError, json.JSONDecodeError):
        return set()
    groups = data if isinstance(data, list) else [data]
    hit = set()
    for g in groups:
        if isinstance(g, dict):
            for name, matches in g.items():
                if matches:
                    q = name.rsplit("/", 1)[-1]
                    hit.add(q.rsplit("_", 1)[0])                    # drop _functions / _methods
    return hit


def run_pysa(files: dict[str, str], work: Path, entry: list[str], root_cause: list[str],
             sink_defs: list[str], sink_calls: list[str]) -> EngineRun:
    pb = pyre_bin()
    if pb is None:
        return EngineRun(detail="pyre is not on PATH (VEXDS_PYRE_BIN, or VEXDS_PYRE_WRAP)")
    models = pysa_models(entry, root_cause, sink_defs, sink_calls)
    if not models:
        return EngineRun(detail="pysa: nothing to check (no entry point, root cause or sink)")
    w = work / "pysa"
    w.mkdir(parents=True, exist_ok=True)
    stage(files, w)
    (w / "models").mkdir(exist_ok=True)
    shutil.copy(_rules() / "chain_taint.config", w / "models" / "taint.config")
    (w / "models" / "chain.pysa").write_text(models)
    wrap = os.environ.get("VEXDS_PYRE_WRAP")
    root = "/work" if wrap else str(w)
    (w / ".pyre_configuration").write_text(json.dumps(
        {"source_directories": ["src"], "taint_models_path": [f"{root}/models"]}))
    cmd = [pb, "--noninteractive", "analyze", "--dump-model-query-results", f"{root}/queries.json"]
    try:
        proc = subprocess.run([wrap, *cmd] if wrap else cmd, cwd=w, capture_output=True, text=True,
                              timeout=PYSA_TIMEOUT, env={**os.environ, "WORK": str(w)})
    except subprocess.TimeoutExpired:
        return EngineRun(detail="pysa timed out")
    except OSError as e:
        return EngineRun(detail=f"pysa could not start ({pb}): {e}")
    try:
        issues = json.loads(proc.stdout or "")
    except json.JSONDecodeError:
        issues = None
    if proc.returncode != 0 or not isinstance(issues, list):
        tail = (proc.stderr or proc.stdout or "").strip()[-200:]
        return EngineRun(detail=f"pysa failed (exit {proc.returncode}): {tail!r}")
    hit = _matched(w / "queries.json")
    run = EngineRun(detail="pysa: ran")

    sources = {"entry": ("the entry point", entry), "rc_source": ("the root cause", root_cause)}

    def verdict(code: int, need: tuple[str, ...], hop: str) -> bool | None:
        missing = [q for q in need if f"{QUERY_PREFIX}_{q}" not in hit]
        if missing:
            src = sources.get(missing[0])
            if len(missing) == 1 and src and only_self(files, src[1]):
                run.detail += (f"; {hop}: {src[0]} takes no argument besides self or cls "
                               "(its data comes through the object): no source for Pysa")
            else:
                run.detail += f"; {hop}: no callable matched {', '.join(missing)}"
            return None
        found = [i for i in issues if isinstance(i, dict) and i.get("code") == code]
        if found:
            run.paths[hop] = [{"in": i.get("define"), "line": i.get("line")} for i in found[:5]]
        return bool(found)

    if entry and root_cause:
        run.hop1 = verdict(RULE_ENTRY, ("entry", "rc_sink"), "hop1")
    if root_cause and (sink_defs or sink_calls):
        run.hop2 = verdict(RULE_SINK, ("rc_source", "sink"), "hop2")
    return run


def scratch() -> tempfile.TemporaryDirectory:
    base = os.environ.get("VEXDS_CHAINCHECK_TMP")
    if base:
        Path(base).mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="vexds-chaincheck-", dir=base)
