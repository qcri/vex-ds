#!/usr/bin/env python3
r"""Tool-disjoint independent re-labeler for the TRANSITIVE cohort -- Pysa.

Paper Sec 6.2 check (1), transitive edition. The Semgrep/CodeQL re-labeler
(`run_relabel.py`) is inadequate for the transitive `app -> M -> L` fixtures:
Semgrep CE cannot trace cross-file interprocedural taint (Pro-only) and Joern's
Python dataflow returns 0 flows (see rq4/SECOND-OBSERVER-pysa-joern.md). The only
open, reproducible, engine-disjoint tool that traces interprocedural Python taint
is **Pysa** (Meta's Pyre taint engine). This driver runs Pysa as the
construction-disjoint re-labeler over an LLM-synthesized transitive dataset and
reports kappa vs the construction labels, reusing all of `run_relabel.py`'s
statistics, caching, and DB write-path.

Per sample (a materialized closure `app.py` + wrapper package M):
  1. Resolve the program's code dir via the DB (samples -> programs -> repo_path/code).
  2. Cache check on (program_id, 'pysa', version, ruleset_hash); hit => skip.
  3. Stage the closure as a Pyre project; point `search_path` at the cached
     per-CVE venv (the REAL library L); model the `reach_via` wrapper entry as a
     taint SOURCE (name.equals) and the library `c.loc` as a SINK (resolved
     definition FQN, constructors handled). Run `pyre analyze`.
  4. A source->sink issue => `affected` (attacker data reaches L's c.loc). No
     issue => `not_affected`, with the justification inferred by a structural
     AST presence/dead-guard scan of the WRAPPER file M -- the file the
     status-changing mutations rewrite post-A1 (app.py stays byte-identical);
     see `infer_label`. Independence scope (paper Sec 6.2 / RQ1 point (i)):
     the not_present / not_in_path cells are construction-FIDELITY checks;
     only affected / cannot_be_controlled are engine-derived. If Pysa could
     not MODEL the sink (library unresolved / timeout) the sample is
     `unresolved` -- logged + counted + EXCLUDED from kappa (never silently
     scored as agreement).
  5. record_relabel(...).
Then kappa (binary + per-justification) + teeth-rate from stored rows.

Which tool re-checks which label, and how independent it is, is documented in
`wiki/raw/v3-docs/RELABELER-TOOLS.md` and encoded in `vexds/relabel/independence.py`
(rendered by `vexds/relabel/validity_table.py`). Pysa is the disjoint
V_stat engine for the transitive cohort (engine-disjoint vs the CodeQL
construction); the not_present / not_in_path cells are a structural `ast`
re-scan (structural-disjoint only) -- see `infer_label`.

Running: no host pyre install is needed -- the unified re-labeler image
(`docker/relabel.Dockerfile`, `vexds-relabel:all`) pins pyre-check + semgrep and
sets $VEXDS_PYRE_BIN. `_resolve_pyre_bin()` prefers $VEXDS_PYRE_BIN, then `pyre`
on PATH, then the author's `.venv-host/bin/pyre`.

Usage:
    # in the container (recommended; mounts the per-CVE venvs for sink modeling)
    docker run --rm -v "$PWD/datasets/<name>:/data" \
        -v "$PWD/.venvs:/work/.venvs:ro" \
        vexds-relabel:all vexds.relabel.pysa --dataset /data
    # on the author's host
    vexds relabel pysa --dataset datasets/<name>
    vexds relabel pysa --dataset datasets/<name> --seeds pyyaml
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from vexds.paths import REPO_ROOT  # noqa: E402

from vexds.store import db as dbmod  # noqa: E402
from vexds.store import progstore  # noqa: E402
from vexds.spec.models import load_stored_seed  # noqa: E402
from vexds.verify import resolve_wrapper_file  # noqa: E402  (mutation-invariant M locator)
from vexds.relabel import direct as rr  # noqa: E402  (reuse stats, frozen_samples, run_tool, compute_metrics)
from vexds.relabel import structural_scan as structural_scan  # noqa: E402  (V_spec disjoint leg: tree-sitter / ast backends)

log = logging.getLogger("pysa-relabel")

def _resolve_pyre_bin() -> str:
    """Locate the `pyre` binary, in priority order:

      1. $VEXDS_PYRE_BIN  -- explicit override (the unified relabel Docker image
         sets this to the in-image install).
      2. `pyre` on PATH   -- how it resolves inside docker/relabel.Dockerfile,
         where `pip install pyre-check` puts pyre on PATH.
      3. .venv-host/bin/pyre -- the author's host layout (kept for back-compat).

    Returning a bare "pyre" when nothing else is found lets `--report-only`
    (which never execs pyre) run in a bare env, while a real analysis pass
    still fails loudly with a clear FileNotFoundError.
    """
    env = os.environ.get("VEXDS_PYRE_BIN")
    if env:
        return env
    on_path = shutil.which("pyre")
    if on_path:
        return on_path
    host = REPO_ROOT / ".venv-host" / "bin" / "pyre"
    return str(host) if host.exists() else "pyre"


PYRE_BIN = _resolve_pyre_bin()
VENVS = REPO_ROOT / ".venvs"
RULE_CODE = 9100
# Bump when the model-generation strategy OR the justification-inference logic
# changes (invalidates cache -- stale pre-wrapper-aware justifications must
# never be reused against a post-A1 dataset).
MODEL_STRATEGY_VERSION = "pysa-transitive-v3-wrapper-justification"
ANALYZE_TIMEOUT = int(os.environ.get("PYSA_ANALYZE_TIMEOUT", "360"))

S_AFFECTED = rr.S_AFFECTED
S_NOT_AFFECTED = rr.S_NOT_AFFECTED
S_UNRESOLVED = rr.S_UNRESOLVED
J_NOT_PRESENT = rr.J_NOT_PRESENT
J_NOT_IN_PATH = rr.J_NOT_IN_PATH
J_NOT_CONTROLLED = rr.J_NOT_CONTROLLED


# --------------------------------------------------------------------------
# Sink definition-FQN resolution (run inside the library's own venv)
# --------------------------------------------------------------------------

_RESOLVER = r"""
import importlib, sys, json
mod_name, symbol = sys.argv[1], sys.argv[2]
leaf = symbol.split(".")[-1]
try:
    m = importlib.import_module(mod_name)
except Exception as e:
    print(json.dumps({"ok": False, "stage": "import", "err": "%s: %s" % (type(e).__name__, e)})); sys.exit(0)
try:
    obj = getattr(m, leaf)
except Exception as e:
    print(json.dumps({"ok": False, "stage": "getattr", "err": "%s: %s" % (type(e).__name__, e)})); sys.exit(0)
kind = "class" if isinstance(obj, type) else ("function" if callable(obj) else type(obj).__name__)
defmod = getattr(obj, "__module__", None)
qual = getattr(obj, "__qualname__", leaf)
out = {"ok": True, "kind": kind, "leaf": leaf,
       "fqn": ("%s.%s" % (defmod, qual)) if defmod else ("%s.%s" % (mod_name, qual))}
if kind == "class":
    init = getattr(obj, "__init__", None)
    im, iq = getattr(init, "__module__", None), getattr(init, "__qualname__", None)
    out["init_fqn"] = ("%s.%s" % (im, iq)) if (im and iq) else None
print(json.dumps(out))
"""


def _venv_python(venv_dir: Path) -> Path | None:
    for cand in ("python", "python3", "python3.11"):
        p = venv_dir / "bin" / cand
        if p.exists():
            return p
    return None


def _site_packages(venv_dir: Path) -> Path | None:
    for p in sorted(venv_dir.glob("lib/python*/site-packages")):
        return p
    return None


def _find_venv(purl: str, version: str, pyver: str) -> Path | None:
    name = purl.split("/")[-1]
    cands = sorted(VENVS.glob(f"pkg_pypi_{name}@{version}*"))
    py = [c for c in cands if c.name.endswith(f"+py{pyver}")]
    chosen = (py or cands)
    return chosen[0] if chosen else None


def _resolve_sink(venv_dir: Path, module: str, symbol: str) -> dict:
    py = _venv_python(venv_dir)
    if py is None:
        return {"ok": False, "stage": "venv", "err": "no venv python"}
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
        fh.write(_RESOLVER)
        rpath = fh.name
    try:
        proc = subprocess.run([str(py), rpath, module, symbol],
                              capture_output=True, text=True, timeout=120)
        line = (proc.stdout or "").strip().splitlines()
        return json.loads(line[-1]) if line else {"ok": False, "stage": "empty",
                                                   "err": proc.stderr[-200:]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "stage": "exc", "err": str(exc)}
    finally:
        Path(rpath).unlink(missing_ok=True)


# --------------------------------------------------------------------------
# Model / config generation
# --------------------------------------------------------------------------


def _mk_models(sink: dict, sink_leaf: str) -> tuple[str, list[str], list[str]]:
    """Return (models.pysa text, source_query_names, sink_query_names).

    SOURCE = the app's attacker carrier. Every fixture reads the HTTP body via
    `self.rfile.read(...)` (http.server), so we taint the RETURN of `.read()`
    (a ModelQuery avoids signature matching). This is the app-side attacker
    input; the mutations perturb whether/how the app routes it to the sink, so
    the source must be the app carrier -- NOT the wrapper param (which is always
    present regardless of whether the app invokes the vulnerable path).

    SINK = the real library c.loc. Prefer the resolved definition FQN (handles
    re-export + inherited constructors); add a leaf-name fallback for functions.
    """
    src_names, sink_names, blocks = [], [], []

    src_names.append("src_read")
    blocks.append(
        'ModelQuery(name="src_read", find="methods",\n'
        '  where=[name.equals("read")],\n'
        '  model=[Returns(TaintSource[HttpBody])])'
    )

    def add_sink(nm, kind, pred):
        sink_names.append(nm)
        blocks.append(
            f'ModelQuery(name="{nm}", find="{kind}",\n'
            f'  where=[{pred}],\n'
            f'  model=[Parameters(TaintSink[Cloc])])'
        )

    if sink.get("ok"):
        if sink.get("kind") == "class":
            init_fqn = sink.get("init_fqn")
            if init_fqn:
                add_sink("sink_ctor", "methods", f'fully_qualified_name.equals("{init_fqn}")')
            add_sink("sink_cls_fn", "functions", f'fully_qualified_name.equals("{sink["fqn"]}")')
        else:
            add_sink("sink_fqn_fn", "functions", f'fully_qualified_name.equals("{sink["fqn"]}")')
    if sink.get("kind") != "class":
        add_sink("sink_leaf_fn", "functions", f'name.equals("{sink_leaf}")')
        add_sink("sink_leaf_m", "methods", f'name.equals("{sink_leaf}")')

    return "\n\n".join(b for b in blocks if b) + "\n", src_names, sink_names


_TAINT_CONFIG = json.dumps({
    "sources": [{"name": "HttpBody", "comment": "app attacker carrier (rfile.read HTTP body)"}],
    "sinks": [{"name": "Cloc", "comment": "library c.loc (the CVE sink)"}],
    "features": [],
    "rules": [{
        "name": "httpbody_to_cloc",
        "code": RULE_CODE,
        "sources": ["HttpBody"],
        "sinks": ["Cloc"],
        "message_format": "attacker-controlled data reaches the transitive library c.loc",
    }],
}, indent=2)


# --------------------------------------------------------------------------
# Justification inference (tool-disjoint AST check on the wrapper, no Bandit)
# --------------------------------------------------------------------------


def _app_calls(py_file: Path, names: set[str]) -> tuple[int, int]:
    """Count calls in a Python file whose callee leaf-name is in `names`.

    Returns (present, dead) where dead = # of those calls dominated by a
    statically-false guard (`if False:` / `if 0:`). File-agnostic: the caller
    points it at the file the construction's mutations actually rewrite -- the
    WRAPPER M for transitive seeds (post-A1 / commit 4026c71 app.py stays
    byte-identical), app.py for direct seeds. See `infer_label`.

    The scan is the V_spec disjoint (structural) leg. It runs on tree-sitter-
    python -- an independent grammar, maximally disjoint from the construction's
    libcst -- via `structural_scan.scan_file`, which falls back to CPython's
    stdlib `ast` if the tree-sitter wheel is absent. The two backends are
    corpus-verified to agree (structural_scan.cross_check), so tree-sitter is a
    strictly stronger disjointness witness at identical labels.
    """
    return structural_scan.scan_file(py_file, names)


def infer_label(prog: Path, seed_raw: dict, issues: int) -> tuple[str, str | None, dict]:
    """Decision tree over (structural scan, Pysa issue count) -- pure, no pyre.

    Pysa provides the interprocedural taint leg (affected vs
    cannot_be_controlled); a tool-disjoint AST presence/dead-guard scan
    provides not_present / not_in_path. The dead-guard test runs BEFORE the
    taint conclusion because Pysa taint is flow-insensitive to `if False:`.

    The scan targets the file the construction's mutations actually rewrite.
    Post-A1 (commit 4026c71) transitive P->M->L mutations rewrite the WRAPPER
    package M and leave app.py byte-identical, so the sink presence/dead-guard
    discrimination is scoped to M -- located with the same mutation-invariant
    anchor the construction's V_spec uses (`verify.resolve_wrapper_file`: the
    reach_via `def`, which no mutation touches). A transitive seed whose
    wrapper cannot be located is `unresolved`, never silently rescoped to
    app.py. Direct seeds (no wrapper) keep the app.py-scoped scan. app.py
    counts ride along in the trace as an anomaly signal only.

    Independence scope (paper Sec 6.2 / RQ1 point (i)): the not_present /
    not_in_path cells returned here are construction-FIDELITY checks -- a
    structural scan agreeing with a structural mutation -- NOT the
    engine-independent leg. Only the issues-driven affected /
    cannot_be_controlled split exercises the Pysa engine.
    `run_relabel.compute_metrics` reports the cells separately
    (justification_confusion, kappa_binary_taint_scope).
    """
    loc = seed_raw["cve"]["location"]
    reach_via = loc.get("reach_via") or []
    symbol = loc.get("symbol") or loc.get("fq_call") or ""
    sink_leaf = symbol.split(".")[-1]
    call_names = {rv.split(".")[-1] for rv in reach_via} | {sink_leaf}
    app_present, app_dead = _app_calls(prog / "app.py", call_names)
    trace: dict = {"app_present": app_present, "app_dead": app_dead}

    is_transitive = bool(loc.get("transitive")) and bool(reach_via) and seed_raw.get("app") is not None
    if is_transitive:
        try:
            wrapper = resolve_wrapper_file(load_stored_seed(seed_raw), prog)
        except Exception as exc:  # noqa: BLE001  (seed.json predating a schema change)
            return rr.S_UNRESOLVED, None, {
                **trace, "reason": f"transitive seed.json failed Seed validation: {exc}"}
        if wrapper is None:
            return rr.S_UNRESOLVED, None, {
                **trace, "reason": f"transitive seed but wrapper M not resolvable under {prog}"}
        trace["justification_scan_target"] = wrapper[0]
        present, dead = _app_calls(prog / wrapper[0], {sink_leaf})
    else:
        trace["justification_scan_target"] = "app.py"
        present, dead = app_present, app_dead
    trace["scan_present"], trace["scan_dead"] = present, dead

    if present == 0:
        return S_NOT_AFFECTED, J_NOT_PRESENT, trace
    if dead >= present:
        return S_NOT_AFFECTED, J_NOT_IN_PATH, trace
    if issues > 0:
        return S_AFFECTED, None, trace
    return S_NOT_AFFECTED, J_NOT_CONTROLLED, trace


def _count_issues_in_closure(tout: Path, site_packages: str) -> int:
    """Count source->sink issues whose sink call-site is INSIDE the closure.

    Mirrors the construction's boundary V_stat: we only accept a c.loc hit that
    occurs at the app/wrapper's own call, not one Pysa reaches by tracing INTO
    the library (e.g. `yaml.safe_load` internally calling `yaml.load`).
    """
    n = 0
    with tout.open() as f:
        for ln in f:
            ln = ln.strip()
            if not ln:
                continue
            try:
                o = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if o.get("kind") != "issue" or o.get("data", {}).get("code") != RULE_CODE:
                continue
            fn = o["data"].get("filename", "") or ""
            if site_packages in fn or "site-packages" in fn:
                continue  # deep library-internal hit; not the boundary call
            n += 1
    return n


# --------------------------------------------------------------------------
# The Pysa rater
# --------------------------------------------------------------------------


class PysaRater:
    tool = "pysa"
    # This rater analyzes the whole app+M closure (Pyre project staging), so
    # run_tool's transitive guard for app.py-scoped raters must not refuse it.
    app_scoped = False

    def __init__(self):
        self.version = self._pyre_version()
        self.ruleset_hash = "sha256:" + hashlib.sha256(
            (MODEL_STRATEGY_VERSION + "|" + self.version).encode()).hexdigest()[:32]

    @staticmethod
    def _pyre_version() -> str:
        try:
            p = subprocess.run([PYRE_BIN, "--version"], capture_output=True, text=True, timeout=30)
            txt = (p.stdout or p.stderr or "").strip().splitlines()
            for ln in txt:
                if "version" in ln.lower():
                    return "pyre " + ln.split(":")[-1].strip()
            return "pyre " + (txt[0] if txt else "unknown")
        except Exception:  # noqa: BLE001
            return "pyre unknown"

    def relabel(self, app_py: Path, fq_call: str) -> dict:
        prog = app_py.parent                      # the program's code/ dir
        seed_json = progstore.seed_file_for(prog.parent)
        if not app_py.exists() or not seed_json.exists():
            return _u(f"closure missing: {prog}")
        seed = json.loads(seed_json.read_text())
        loc = seed["cve"]["location"]
        lib = seed["library"]
        reach_via = loc.get("reach_via") or []
        module = loc.get("module")
        symbol = loc.get("symbol") or loc.get("fq_call") or fq_call
        sink_leaf = symbol.split(".")[-1]
        # Call names whose presence in app.py marks the vulnerable path being
        # invoked: the reach_via wrapper entry(ies) or a direct c.loc call.
        call_names = {rv.split(".")[-1] for rv in reach_via} | {sink_leaf}

        venv = _find_venv(lib["purl"], lib["version"], lib.get("python_version", "3.11"))
        if venv is None:
            return _u(f"no venv for {lib['purl']}@{lib['version']}")
        sp = _site_packages(venv)
        if sp is None:
            return _u(f"no site-packages in {venv}")
        sp_str = str(sp.resolve())

        sink = _resolve_sink(venv, module, symbol)
        models_txt, src_names, sink_names = _mk_models(sink, sink_leaf)

        with tempfile.TemporaryDirectory(prefix="pysa_") as td:
            proj = Path(td) / "proj"
            proj.mkdir()
            _stage_closure(prog, proj)
            (proj / "taint.config").write_text(_TAINT_CONFIG)
            (proj / "models.pysa").write_text(models_txt)
            (proj / ".pyre_configuration").write_text(json.dumps({
                "source_directories": ["."],
                "taint_models_path": ["."],
                "search_path": [sp_str],
            }))
            out_dir = Path(td) / "out"
            out_dir.mkdir()
            try:
                proc = subprocess.run(
                    [PYRE_BIN, "--noninteractive", "analyze", "--no-verify",
                     "--save-results-to", str(out_dir)],
                    cwd=str(proj), capture_output=True, text=True, timeout=ANALYZE_TIMEOUT)
            except subprocess.TimeoutExpired:
                return _u(f"pyre analyze timeout ({ANALYZE_TIMEOUT}s) on heavy dep tree", sink=sink)
            stderr = proc.stderr or ""
            no_model = {q for q in (src_names + sink_names)
                        if f"`{q}` output no models" in stderr}
            src_modeled = any(q not in no_model for q in src_names)
            sink_modeled = any(q not in no_model for q in sink_names)

            tout = out_dir / "taint-output.json"
            if not tout.exists():
                return _u("pyre produced no taint-output.json",
                          sink=sink, stderr=stderr[-400:])
            issues = _count_issues_in_closure(tout, sp_str)

        trace = {"sink_resolution": sink, "reach_via": reach_via, "sink_leaf": sink_leaf,
                 "call_names": sorted(call_names), "src_modeled": src_modeled,
                 "sink_modeled": sink_modeled, "issues_9100_in_closure": issues,
                 "no_model_queries": sorted(no_model), "search_path": sp_str}

        # Unresolved: Pysa could not attach the sink (library unmodelable) or the
        # attacker source. Excluded from kappa + counted (never scored as agreement).
        if not sink_modeled:
            return _u2(S_UNRESOLVED, None, 0, {**trace, "reason": "sink not modeled (library unresolved)"})
        if not src_modeled:
            return _u2(S_UNRESOLVED, None, 0, {**trace, "reason": "attacker source not modeled"})

        # Decision tree lives in infer_label (pure, unit-tested): the wrapper-
        # scoped presence/dead-guard leg + the Pysa-issue taint leg.
        status, just, jtrace = infer_label(prog, seed, issues)
        return _u2(status, just, issues if status == S_AFFECTED else 0,
                   {**trace, **jtrace})


def _u(reason: str, **extra) -> dict:
    return {"status": S_UNRESOLVED, "justification": None, "finding_count": 0,
            "trace": {"reason": reason, **extra}}


def _u2(status: str, just: str | None, fc: int, trace: dict) -> dict:
    return {"status": status, "justification": just, "finding_count": fc, "trace": trace}


def _stage_closure(prog: Path, proj: Path) -> None:
    """Copy app.py + first-party wrapper packages into the Pyre project.

    Skips .git / __pycache__ (and, implicitly, Dockerfile / harness / poc /
    requirements / seed artifacts -- only app.py and package dirs are copied).
    Justification inference does NOT read the staged copy: `infer_label`
    locates the wrapper in the archived program dir itself.
    """
    if (prog / "app.py").exists():
        shutil.copy(prog / "app.py", proj / "app.py")
    for child in sorted(prog.iterdir()):
        if child.is_dir() and (child / "__init__.py").exists() and child.name != ".git":
            shutil.copytree(child, proj / child.name,
                            ignore=shutil.ignore_patterns(".git", "__pycache__"))


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dataset", required=True, type=Path)
    ap.add_argument("--seeds", default=None,
                    help="comma-separated substrings; only relabel matching seeds")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--out", default=None, help="metrics JSON path (default: <dataset>/pysa_relabel_metrics.json)")
    ap.add_argument("--report-only", action="store_true",
                    help="No pyre needed: recompute kappa/teeth/confusion from the "
                         "relabels already cached in the DB, reusing the tool_version "
                         "+ ruleset_hash recorded in the existing metrics JSON. Use "
                         "after compute_metrics gains fields, to refresh the artifact "
                         "without re-analysis.")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    db_path = args.dataset / "vexds.db"
    conn = dbmod.connect(str(db_path))
    out = Path(args.out) if args.out else (args.dataset / "pysa_relabel_metrics.json")

    if args.report_only:
        # Identify the run to report on from the frozen artifact, NOT from a
        # live `pyre --version` (a missing/different pyre would silently hash
        # to a different ruleset and report on nothing).
        if not out.exists():
            raise SystemExit(f"--report-only needs an existing {out} to source "
                             f"tool_version + ruleset_hash from")
        from types import SimpleNamespace
        prev = json.loads(out.read_text())
        rater = SimpleNamespace(tool="pysa", version=prev["tool_version"],
                                ruleset_hash=prev["ruleset_hash"])
        run = prev["run"]  # provenance of the original analysis pass
        model_strategy = prev.get("model_strategy", MODEL_STRATEGY_VERSION)
        log.info("report-only: recomputing metrics from cached relabels "
                 "(%s | ruleset=%s)", rater.version, rater.ruleset_hash)
    else:
        samples = rr.frozen_samples(conn, args.dataset)
        # program_id -> seed_id (frozen_samples doesn't surface the seed)
        prog2seed = {r["program_id"]: r["seed_id"] for r in conn.execute(
            "SELECT p.program_id, ru.seed_id FROM programs p JOIN runs ru ON p.run_id=ru.run_id")}
        for s in samples:
            s["seed_id"] = prog2seed.get(s["program_id"], "")
        if args.seeds:
            subs = [s.strip() for s in args.seeds.split(",")]
            samples = [s for s in samples if any(sub in s["seed_id"] for sub in subs)]
        if args.limit:
            samples = samples[:args.limit]

        rater = PysaRater()
        model_strategy = MODEL_STRATEGY_VERSION
        log.info("Pysa re-labeler: %s | ruleset=%s | %d samples",
                 rater.version, rater.ruleset_hash, len(samples))

        run = rr.run_tool(rater, conn, samples)
        log.info("analysis pass: %d new, %d cached, %d unresolved",
                 run["n_new"], run["n_cached"], len(run["unresolved"]))

    canonical = rr.compute_metrics(conn, rater, include_held_out=False)
    combined = rr.compute_metrics(conn, rater, include_held_out=True)

    metrics = {
        "dataset": str(args.dataset),
        "tool": rater.tool,
        "tool_version": rater.version,
        "ruleset_hash": rater.ruleset_hash,
        "model_strategy": model_strategy,
        "kappa_definition": ("Cohen's kappa; binary affected/not_affected over "
                             "canonical (non-held-out) samples; secondary 3-cat "
                             "justification kappa on the not_affected subset. Pysa "
                             "witnesses interprocedural taint reach_via -> c.loc across "
                             "app -> M -> L. unresolved (library unmodelable / timeout) "
                             "logged + EXCLUDED + counted. Independence scope (paper "
                             "Sec 6.2 / RQ1 point (i)): only the affected / "
                             "cannot_be_controlled discrimination is engine-derived; "
                             "not_present / not_in_path are structural construction-"
                             "fidelity re-scans of the mutated wrapper M -- see "
                             "justification_confusion and kappa_binary_taint_scope "
                             "in each scope block."),
        "run": run,
        "canonical": canonical,
        "canonical_plus_held_out": combined,
    }
    out.write_text(json.dumps(metrics, indent=2))
    log.info("\n=== Pysa transitive re-labeler ===")
    for scope in (canonical, combined):
        b = scope["kappa_binary_status"]
        t = scope["teeth_control"]
        ts = scope.get("kappa_binary_taint_scope") or {}
        log.info("[%s] binary kappa=%s (%s) p_o=%s | teeth=%s | n=%d resolved=%d unresolved=%d",
                 scope["scope"], b.get("kappa"), b.get("band", "n/a"), b.get("p_o_raw"),
                 t.get("rate_raw"), scope["n_evaluated"], scope["n_resolved"],
                 scope["n_unresolved_excluded"])
        log.info("     taint-scope kappa=%s (%s) over n=%s engine-derived rows "
                 "(teeth + ccbc; review A3 scoping -- see justification_confusion)",
                 ts.get("kappa"), ts.get("band", "n/a"), scope.get("n_taint_scope"))
    log.info("wrote %s", out)


if __name__ == "__main__":
    main()
