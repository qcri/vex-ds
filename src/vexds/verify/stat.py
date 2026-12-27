"""V_stat: static reachability via CodeQL (with the c.loc boundary query) and Pysa.

A seed on the "codeql" or "semgrep" engine runs both reachability engines (#78). When
a path is expected, either engine finding one is enough; when no path is expected,
CodeQL decides whenever it gives a verdict (see `_v_stat_reach`). Bandit stays for the
pyyaml CLI fixtures.

Split out of the former single verify.py; see vexds.verify for the full contract.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from vexds.spec.models import VStatSpec, VexJustification
from vexds.sandbox import Sandbox


# --------------------------------------------------------------------------
# V_stat -- Bandit static check
# --------------------------------------------------------------------------


@dataclass
class VStatResult:
    ok: bool
    rule: str
    issues_for_rule: int
    raw: dict
    detail: str


#: The engines whose seeds run the two reachability engines, CodeQL and Pysa (#78).
#: "semgrep" seeds used to get a sink-presence check; they now get reachability too.
REACH_ENGINES = frozenset({"codeql", "semgrep"})


def rule_label(engine: str, bandit_rule: str | None, fq_call: str | None) -> str | None:
    """The rule a V_stat result is recorded under: Bandit's rule id, or the label of
    the two reachability engines for the seed's sink. The Docker path records it for
    its result too (#58 follow-up)."""
    if engine in REACH_ENGINES:
        return f"codeql+pysa:{fq_call}" if fq_call else "codeql+pysa:?"
    return bandit_rule


def _codeql_bin() -> str | None:
    return shutil.which("codeql")


def _sandbox_site_packages(sandbox: Sandbox) -> Path | None:
    """The sandbox venv's site-packages dir (where the app's `M`/`L` deps live),
    or None if it can't be located. Used only in transitive mode to widen the
    CodeQL source-root beyond app.py. Host backend: <venv>/lib/python*/site-packages.
    The docker backend never reaches this (it runs the oracle in-container)."""
    for cand in sorted((sandbox.venv_dir / "lib").glob("python*/site-packages")):
        if cand.is_dir():
            return cand
    return None


def _vstat_codeql_rules_dir() -> Path:
    """Locate resources/rules/codeql (the CONSTRUCTION-owned query dir).

    verify.py lives at <repo>/vexds/verify/, so the repo root is
    parents[2]. VstatTaint.ql used to be shared with the CodeQL re-labeler as
    resources/rules/codeql/RelabelTaint.ql (retired); PR #7 review A4 flagged the
    dual use (the construction engine must never double as the "independent"
    rater), so the query is now construction-owned and the CodeQL rater is
    retired -- Pysa (vexds/relabel/pysa.py) is the transitive
    re-labeler.
    """
    from vexds.paths import RESOURCES
    return RESOURCES / "rules" / "codeql"


def _local_installs(site_packages: Path) -> set[str]:
    """Top-level names of the packages installed from a local folder (pip's
    `direct_url.json` with `dir_info`): the app's packaged first-party M
    (sandbox.docker.deps_install), not a package from an index."""
    names: set[str] = set()
    for info in site_packages.glob("*.dist-info"):
        try:
            if "dir_info" not in json.loads((info / "direct_url.json").read_text()):
                continue
        except (OSError, ValueError):
            continue
        try:
            names.update(n.strip() for n in (info / "top_level.txt").read_text().splitlines()
                         if n.strip())
        except OSError:
            # top_level.txt is optional: the installed files' first parts (#108 review).
            try:
                for line in (info / "RECORD").read_text().splitlines():
                    first = line.split(",", 1)[0].split("/", 1)[0]
                    if first and not first.endswith((".dist-info", ".data")) and first not in (
                            "..", "__pycache__"):
                        names.add(first.removesuffix(".py"))
            except OSError:
                continue
    return names


def _stage_transitive_source_root(dst: Path, source_path: Path, site_packages: Path) -> None:
    """Stage a CodeQL source-root that holds app.py AND the app's installed
    dependency closure, so a taint path can cross the `app.py -> M -> L` package
    boundary (transitive handoff, Option B).

    app.py is copied in; each top-level entry of the sandbox's `site-packages`
    (the packages `M` and `L` live in) is symlinked into the same root. CodeQL's
    Python extractor walks the source-root tree, so with `M`/`L` present the
    RemoteFlowSource -> seedSink query can follow the wrapper into the library.
    Symlinks (not copies) keep staging cheap for a large closure; the extractor
    resolves them during `database create`.
    """
    if source_path.is_dir():
        # A provided app's own files (`staged_app_files`, mutated for a mutant): all of
        # them, wherever they sit. Only app.py and the packages beside it would miss a
        # real app whose code is in a plain folder or a top-level module (C3 audit M2).
        shutil.copytree(source_path, dst, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("__pycache__"))
    else:
        dst.mkdir(parents=True, exist_ok=True)
        shutil.copy(source_path, dst / "app.py")
    # Copy the app's LOCAL first-party packages (the wrapper `M`) that live next to
    # app.py. An LLM-generated transitive wrapper is a local package (e.g.
    # `config_ingest/`), NOT installed in site-packages, so without this the taint
    # path app.py -> M -> L.c.loc cannot be seen and the query wrongly returns 0.
    # (The shipped seed's M was a real pip package, so it came in via site-packages;
    # this handles the synthesized-wrapper case.)
    app_dir = source_path.parent
    for entry in ([] if source_path.is_dir() else app_dir.iterdir()):
        if (entry.is_dir() and entry.name != "__pycache__"
                and (entry / "__init__.py").exists()):
            link = dst / entry.name
            if not (link.exists() or link.is_symlink()):
                shutil.copytree(entry, link,
                                ignore=shutil.ignore_patterns("__pycache__"))
    if site_packages.is_dir():
        # An installed M is copied like a local one: the path runs through M's own
        # code, and through a symlink out of the source root CodeQL lost it (0 paths
        # on the pyyaml seed with M installed, 2026-11-08; the same app with M next
        # to app.py: 1). L's entry API is matched by name, so L stays a symlink.
        local = _local_installs(site_packages)
        for entry in site_packages.iterdir():
            # Skip dist-info / pycache noise; symlink real package dirs and modules.
            if entry.name.endswith((".dist-info", ".egg-info")) or entry.name == "__pycache__":
                continue
            link = dst / entry.name
            if link.exists() or link.is_symlink():
                continue
            if entry.name.removesuffix(".py") in local:
                if entry.is_dir():
                    shutil.copytree(entry, link, ignore=shutil.ignore_patterns("__pycache__"))
                else:
                    shutil.copy(entry, link)
                continue
            try:
                link.symlink_to(entry, target_is_directory=entry.is_dir())
            except OSError:
                pass


def _v_stat_codeql(
    source_path: Path, fq_call: str, *, expect_alert: bool,
    source_root: Path | None = None,
    module: str | None = None, cwe: list | None = None,
) -> VStatResult:
    """Reachability-based V_stat via CodeQL taint tracking.

    Creates a CodeQL database from a source-root, then runs the c.loc-boundary
    query (`verify/boundary.py`: a RemoteFlowSource -> seed-sink taint query with
    the sink inline). The finding count is the number of source->sink taint paths.
    This is a genuine call-graph/taint REACHABILITY check (paper §2.4 / Table 2 ζ),
    not the presence proxy bandit and semgrep provide.

    Direct-dep (default, `source_root=None`): the DB is built from a copy of
    app.py alone, and the query gets the direct steps (`boundary_query(direct=True)`).

    Transitive (`source_root` = the sandbox's site-packages): the DB is built
    over app.py PLUS the app's whole installed closure (`M` and `L`), so the
    query can find a cross-package path `app.py -> M -> L.c.loc`. This is the
    "recurse over the deps in between" case -- CodeQL does the interprocedural
    recursion once `M`/`L` are in the DB. Requires the full-closure sandbox
    (companion handoff); a single-purl install has no `M` to analyze.

    If the `codeql` CLI is not on PATH we return ok=False with a clear detail
    (do NOT crash); likewise for a db-build or query error.
    """
    import tempfile

    label = f"codeql:boundary({fq_call})"
    binp = _codeql_bin()
    if binp is None:
        return VStatResult(
            ok=False, rule=label, issues_for_rule=0, raw={},
            detail="codeql is not on PATH; install the CodeQL CLI to run the "
                   "reachability V_stat",
        )
    try:
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td)
            src = wd / "src"
            if source_root is not None:
                # Transitive mode: stage app.py + the installed dep closure so the
                # taint path can cross package boundaries.
                _stage_transitive_source_root(src, source_path, source_root)
            else:
                src.mkdir(parents=True, exist_ok=True)
                if source_path.is_dir():       # a staged app's files (#63 point 5)
                    shutil.copytree(source_path, src, dirs_exist_ok=True)
                else:
                    shutil.copy(source_path, src / "app.py")
            db_dir = wd / "cqldb"
            create = subprocess.run(
                [binp, "database", "create", str(db_dir), "--language=python",
                 f"--source-root={src}", "--overwrite"],
                capture_output=True, text=True, timeout=600,
            )
            if create.returncode != 0:
                return VStatResult(
                    ok=False, rule=label, issues_for_rule=0, raw={},
                    detail=f"codeql db build failed: {create.stderr[:200]!r}",
                )
            bqrs = wd / "vstat.bqrs"
            # The c.loc-BOUNDARY query (proves app -> the library's vulnerable ENTRY
            # API), for transitive and direct seeds alike. VstatTaint.ql's sink read
            # `Prompt.text` as module `Prompt`, so 6 of the 10 paper10 direct parents
            # had no path (#103 review); a direct seed's query gets the steps that stand
            # in for the library code its app-only database lacks (`direct=True`).
            from vexds.verify.boundary import boundary_query
            qdir = wd / "bq"
            qdir.mkdir(parents=True, exist_ok=True)
            (qdir / "qlpack.yml").write_text(
                'name: vexds/boundary\nversion: 0.0.1\n'
                'dependencies:\n  codeql/python-all: "*"\n')
            (qdir / "boundary.ql").write_text(
                boundary_query(fq_call, module or "", cwe or [], direct=source_root is None))
            run = subprocess.run(
                [binp, "query", "run", str(qdir / "boundary.ql"),
                 f"--database={db_dir}", f"--output={bqrs}"],
                capture_output=True, text=True, timeout=600,
            )
            if run.returncode != 0:
                return VStatResult(
                    ok=False, rule=label, issues_for_rule=0, raw={},
                    detail=f"codeql query failed: {run.stderr[:200]!r}",
                )
            info = subprocess.run(
                [binp, "bqrs", "info", "--format=json", str(bqrs)],
                capture_output=True, text=True, timeout=120,
            )
            try:
                meta = json.loads(info.stdout)
                rs = meta.get("result-sets", [])
                n = int(rs[0]["rows"]) if rs else 0
            except (json.JSONDecodeError, KeyError, IndexError, ValueError):
                return VStatResult(
                    ok=False, rule=label, issues_for_rule=0, raw={},
                    detail=f"could not parse codeql bqrs info: {info.stdout[:200]!r}",
                )
    except subprocess.TimeoutExpired:
        # Fail-closed, not fail-crash: a db-build/query/bqrs timeout is a clean
        # not-ok V_stat for this sample, never an exception out of verify().
        return VStatResult(
            ok=False, rule=label, issues_for_rule=0, raw={},
            detail="codeql timed out",
        )
    scope = "whole-closure (app+M+L)" if source_root is not None else "app.py"
    if expect_alert:
        ok = n > 0
        detail = f"expected CodeQL taint path to `{fq_call}` over {scope}; saw {n} path(s)"
    else:
        ok = n == 0
        detail = f"expected NO CodeQL taint path to `{fq_call}` over {scope}; saw {n} path(s)"
    return VStatResult(ok=ok, rule=label, issues_for_rule=n, raw={"n_taint": n}, detail=detail)


#: The per-engine fields `_v_stat_reach` puts in `raw`, the ones that are stored
#: (Bandit's `raw` is its whole report, which is not).
ENGINE_FIELDS = ("n_taint", "codeql_ok", "pysa_issues", "pysa_ok", "engines_agree")


def engine_verdicts(raw: dict) -> dict:
    return {k: raw[k] for k in ENGINE_FIELDS if k in raw}


def _v_stat_reach(
    source_path: Path, fq_call: str, *, expect_alert: bool,
    source_root: Path | None, module: str | None, cwe: list | None,
    site_packages: Path | None, python: Path | None,
) -> VStatResult:
    """CodeQL and Pysa on the same program (#78). Both verdicts are recorded, and so is
    a disagreement. An engine with no verdict (CodeQL failed or timed out; Pysa, see
    `stat_pysa`) never decides.

    The rule is asymmetric, because Pysa's "no path" is cheap: it also comes from a
    call Pysa lost (a `try: import yaml / except ImportError` guard) or a source it
    does not model (FastAPI).
      * A path is expected (an affected parent, a component_not_present mutant): ok
        when either engine finds one.
      * No path is expected (the other not_affected mutants): CodeQL decides when it
        gives a verdict; Pysa's "no path" counts only when CodeQL gave none.

    Examples, not_affected mutants: a dead guard (`if False: yaml.full_load(body)`),
    CodeQL finds no path and Pysa ignores the guard and finds one: ok, Pysa disagrees.
    A missed call behind a guarded import, CodeQL finds the path and Pysa loses it:
    refused, CodeQL's path holds the mutant back."""
    from vexds.verify.stat_pysa import run_pysa
    cq = _v_stat_codeql(source_path, fq_call, expect_alert=expect_alert,
                        source_root=source_root, module=module, cwe=cwe)
    py = run_pysa(source_path, fq_call, module=module, cwe=cwe, site_packages=site_packages,
                  python=python, with_local_packages=source_root is not None)
    # Every CodeQL failure returns raw={}; a verdict carries the path count.
    cq_ok = cq.ok if "n_taint" in cq.raw else None
    py_ok = None if py.issues is None else ((py.issues > 0) == expect_alert)
    if expect_alert or cq_ok is None:
        ok = bool(cq_ok) or bool(py_ok)
    else:
        ok = cq_ok
    agree = None if cq_ok is None or py_ok is None else (py_ok == cq_ok)
    detail = f"{cq.detail}; {py.detail}"
    if agree is False:
        detail += (f"; the engines disagree, {'codeql' if cq_ok else 'pysa'} follows the label"
                   if ok else "; the engines disagree, codeql's path holds the mutant back")
    raw = {"n_taint": cq.issues_for_rule, "codeql_ok": cq_ok,
           "pysa_issues": py.issues, "pysa_ok": py_ok, "engines_agree": agree}
    return VStatResult(ok=ok, rule=rule_label("codeql", None, fq_call),
                       issues_for_rule=cq.issues_for_rule, raw=raw, detail=detail)


def v_stat(
    source_path: Path,
    spec: VStatSpec,
    *,
    expect_alert: bool,
    justification: VexJustification | None = None,
    fq_call: str | None = None,
    source_root: Path | None = None,
    module: str | None = None,
    cwe: list | None = None,
    site_packages: Path | None = None,
    python: Path | None = None,
) -> VStatResult:
    """V_stat for one program.

    Reachability engines (`spec.engine` in REACH_ENGINES): CodeQL and Pysa, see
    `_v_stat_reach`. The expected verdict follows the label (a path for affected,
    no path for not_affected), except component_not_present: its change is in the
    image (the library is uninstalled) and the app keeps its call, so a path is
    expected (#78 point 2; VCNP's call-kept case is set by the caller).

    Bandit (the pyyaml CLI fixtures) is presence-based: it fires on every call to
    the unsafe location, so for the justifications that leave the call in the AST
    its alert is expected, and V_spec tells presence from reachability.
    """
    presence_only_justifications = {
        VexJustification.vulnerable_code_not_in_execute_path,
        VexJustification.vulnerable_code_cannot_be_controlled_by_adversary,
        VexJustification.inline_mitigations_already_exist,
        # component_not_present belongs here too: the CNP transform guards the
        # import and the call, but the call site STAYS in the AST, so a presence
        # analyzer alerts exactly as it does for the other three.
        VexJustification.component_not_present,
    }
    if spec.engine in REACH_ENGINES:
        if fq_call is None:
            return VStatResult(
                ok=False, rule=rule_label(spec.engine, None, None), issues_for_rule=0, raw={},
                detail="the reachability V_stat requires fq_call (seed.cve.location.fq_call)",
            )
        if justification == VexJustification.component_not_present:
            expect_alert = True
        return _v_stat_reach(
            source_path, fq_call, expect_alert=expect_alert, source_root=source_root,
            module=module, cwe=cwe, site_packages=site_packages, python=python,
        )

    # Bandit: presence semantics, so the call-keeping justifications expect the alert.
    if justification in presence_only_justifications:
        expect_alert = True

    # Prefer the bandit installed in the same venv as the current Python,
    # then fall back to whatever's on PATH. Use sys.prefix (venv-aware) rather
    # than sys.executable (which can resolve out of the venv via symlink).
    sibling = Path(sys.prefix) / "bin" / "bandit"
    bandit = str(sibling) if sibling.exists() else shutil.which("bandit")
    if bandit is None:
        return VStatResult(
            ok=False,
            rule=spec.bandit_rule,
            issues_for_rule=0,
            raw={},
            detail="bandit is not on PATH; install with `pip install bandit`",
        )
    proc = subprocess.run(
        [bandit, "-q", "-f", "json", *(["-r"] if source_path.is_dir() else []), str(source_path)],
        capture_output=True,
        text=True,
    )
    try:
        report = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return VStatResult(
            ok=False,
            rule=spec.bandit_rule,
            issues_for_rule=0,
            raw={},
            detail=f"bandit produced non-JSON output: {proc.stdout[:200]!r}",
        )
    issues = [i for i in report.get("results", []) if i.get("test_id") == spec.bandit_rule]
    n = len(issues)
    if expect_alert:
        ok = n > 0
        detail = f"expected Bandit rule {spec.bandit_rule} to alert; saw {n} issue(s)"
    else:
        ok = n == 0
        detail = f"expected Bandit rule {spec.bandit_rule} to be silent; saw {n} issue(s)"
    return VStatResult(ok=ok, rule=spec.bandit_rule, issues_for_rule=n, raw=report, detail=detail)
