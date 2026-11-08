"""V_stat: static reachability via Semgrep or CodeQL (with the c.loc boundary query).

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

from vexds.verify.spec import _GATED_SINKS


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


def _semgrep_bin() -> str | None:
    sib = Path(sys.prefix) / "bin" / "semgrep"
    return str(sib) if sib.exists() else shutil.which("semgrep")


def _sink_pattern_block(fq_call: str) -> list[dict]:
    """Semgrep pattern-either matching the sink in dotted + bare form.

    Identical construction to the re-labeler's `sink_pattern_block`, so the
    Semgrep V_stat sees the sink the same way the independent re-labeler does.
    The dotted form covers `import X as Y; Y.f(...)` (Semgrep resolves aliases);
    the bare form covers `from mod import f`.

    faithful-verifiers addition: when the sink is a `Class.method` (the head is
    capitalized, i.e. a class rather than a module), also emit `$X.<method>(...)`
    so an INSTANCE-method call like `Prompt(body).text()` is detected -- the same
    gap the V_spec matcher `_all_location_calls` was extended for. This extra
    pattern is NOT added for module sinks (`yaml.load`), so their behaviour is
    unchanged.
    """
    last = fq_call.rsplit(".", 1)[-1]
    head = fq_call.rsplit(".", 1)[0] if "." in fq_call else None
    # Keyword-gated sink: the sink is dangerous ONLY with the gate keyword present
    # (`yacc.yacc(picklefile=...)`). Require it in the pattern so a vcnp mutant
    # that DROPS the keyword (`yacc.yacc()`) no longer matches -> V_stat goes
    # silent for the not_affected twin, exactly like Bandit's shell=True rule.
    gate = _GATED_SINKS.get(fq_call)
    if gate:
        pats = [{"pattern": f"{fq_call}(..., {gate}=$V, ...)"}]
        if last != fq_call:
            pats.append({"pattern": f"{last}(..., {gate}=$V, ...)"})
        return pats
    pats = [{"pattern": f"{fq_call}(...)"}]
    if last != fq_call:
        pats.append({"pattern": f"{last}(...)"})
    if head and head[:1].isupper():
        pats.append({"pattern": f"$X.{last}(...)"})
    return pats


def rule_label(engine: str, bandit_rule: str | None, fq_call: str | None) -> str | None:
    """The rule a V_stat result is recorded under: Bandit's rule id, or the label the
    semgrep / codeql engine reports for the seed's sink. The Docker path records it
    for its result too (it used to record `bandit_rule`, None for semgrep and codeql
    seeds; #58 follow-up)."""
    if engine == "codeql":
        return f"codeql:VstatTaint({fq_call})" if fq_call else "codeql:?"
    if engine == "semgrep":
        return f"semgrep:{fq_call}(...)" if fq_call else "semgrep:?"
    return bandit_rule


def _v_stat_semgrep(
    source_path: Path, fq_call: str, *, expect_alert: bool
) -> VStatResult:
    """Presence-based V_stat via Semgrep, for sinks Bandit cannot detect.

    Runs a seed-parameterized sink-presence pattern over `fq_call`. Like the
    Bandit path this is presence-based (fires on every sink call site), so the
    expected-polarity handling for presence-preserving justifications is applied
    by the caller before we get here.
    """
    label = rule_label("semgrep", None, fq_call)
    binp = _semgrep_bin()
    if binp is None:
        return VStatResult(
            ok=False, rule=label, issues_for_rule=0, raw={},
            detail="semgrep is not on PATH; install with `pip install semgrep`",
        )
    rule = {
        "rules": [{
            "id": "vexds-vstat-presence",
            "languages": ["python"],
            "message": "seed sink call site present",
            "severity": "INFO",
            "patterns": [{"pattern-either": _sink_pattern_block(fq_call)}],
        }]
    }
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as fh:
        json.dump(rule, fh)  # JSON is valid YAML; avoids a yaml dependency here
        rule_path = fh.name
    try:
        proc = subprocess.run(
            [binp, "scan", "--config", rule_path, "--json", "--quiet",
             "--disable-version-check", "--no-git-ignore", str(source_path)],
            capture_output=True, text=True, timeout=120,
        )
        try:
            data = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            return VStatResult(
                ok=False, rule=label, issues_for_rule=0, raw={},
                detail=f"semgrep produced non-JSON output: {proc.stderr[:200]!r}",
            )
    except subprocess.TimeoutExpired:
        # Fail-closed, not fail-crash: a V_stat timeout is a clean not-ok result
        # for this sample, never an exception that aborts verify().
        return VStatResult(
            ok=False, rule=label, issues_for_rule=0, raw={},
            detail="semgrep timed out",
        )
    finally:
        Path(rule_path).unlink(missing_ok=True)
    n = len(data.get("results", []))
    if expect_alert:
        ok = n > 0
        detail = f"expected Semgrep sink-presence for `{fq_call}`; saw {n} finding(s)"
    else:
        ok = n == 0
        detail = f"expected Semgrep sink-presence for `{fq_call}` to be silent; saw {n} finding(s)"
    return VStatResult(ok=ok, rule=label, issues_for_rule=n, raw=data, detail=detail)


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
    dst.mkdir(parents=True, exist_ok=True)
    shutil.copy(source_path, dst / "app.py")
    # Copy the app's LOCAL first-party packages (the wrapper `M`) that live next to
    # app.py. An LLM-generated transitive wrapper is a local package (e.g.
    # `config_ingest/`), NOT installed in site-packages, so without this the taint
    # path app.py -> M -> L.c.loc cannot be seen and the query wrongly returns 0.
    # (The shipped seed's M was a real pip package, so it came in via site-packages;
    # this handles the synthesized-wrapper case.)
    app_dir = source_path.parent
    for entry in app_dir.iterdir():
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

    Creates a CodeQL database from a source-root, then runs VstatTaint.ql (a
    RemoteFlowSource -> seed-sink taint query, construction-owned under
    resources/rules/codeql -- see review A4 note there) with the sink SYMBOL
    bound through the external `seedSink` predicate (a one-line CSV). The
    finding count is the number of source->sink taint paths. This is a genuine
    call-graph/taint REACHABILITY check (paper §2.4 / Table 2 ζ), not the
    presence proxy bandit and semgrep provide.

    Direct-dep (default, `source_root=None`): the DB is built from a copy of
    app.py alone -- unchanged from before, so 1=2 seeds are byte-identical.

    Transitive (`source_root` = the sandbox's site-packages): the DB is built
    over app.py PLUS the app's whole installed closure (`M` and `L`), so the
    query can find a cross-package path `app.py -> M -> L.c.loc`. This is the
    "recurse over the deps in between" case -- CodeQL does the interprocedural
    recursion once `M`/`L` are in the DB. Requires the full-closure sandbox
    (companion handoff); a single-purl install has no `M` to analyze.

    If the `codeql` CLI is not on PATH we return ok=False with a clear detail
    (do NOT crash); likewise for a db-build/query error or a missing query file.
    """
    import tempfile

    label = rule_label("codeql", None, fq_call)
    binp = _codeql_bin()
    if binp is None:
        return VStatResult(
            ok=False, rule=label, issues_for_rule=0, raw={},
            detail="codeql is not on PATH; install the CodeQL CLI to run the "
                   "reachability V_stat",
        )
    ql = _vstat_codeql_rules_dir() / "VstatTaint.ql"
    if not ql.exists():
        return VStatResult(
            ok=False, rule=label, issues_for_rule=0, raw={},
            detail=f"codeql taint query not found at {ql}",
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
            if source_root is not None:
                # Transitive: the c.loc-BOUNDARY query (proves app -> the library's
                # vulnerable ENTRY API). This is the query that makes all classes pass
                # V_stat -- VstatTaint's narrower sink misses deserialization. Sink is
                # inline (arg-agnostic), so no --external seedSink is needed.
                from vexds.verify.boundary import boundary_query
                qdir = wd / "bq"
                qdir.mkdir(parents=True, exist_ok=True)
                (qdir / "qlpack.yml").write_text(
                    'name: vexds/boundary\nversion: 0.0.1\n'
                    'dependencies:\n  codeql/python-all: "*"\n')
                (qdir / "boundary.ql").write_text(
                    boundary_query(fq_call, module or "", cwe or []))
                run = subprocess.run(
                    [binp, "query", "run", str(qdir / "boundary.ql"),
                     f"--database={db_dir}", f"--output={bqrs}"],
                    capture_output=True, text=True, timeout=600,
                )
            else:
                sink_file = wd / "sink.csv"
                sink_file.write_text(f'"{fq_call}"\n')
                run = subprocess.run(
                    [binp, "query", "run", str(ql), f"--database={db_dir}",
                     f"--external=seedSink={sink_file}", f"--output={bqrs}"],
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
) -> VStatResult:
    """Bandit-based V_stat.

    The paper §2.4 describes V_stat as a *reachability* analyzer. Bandit
    is presence-based (it fires on every call to the unsafe location), so for
    justifications that leave the location call in the AST
    (not_in_execute_path, cannot_be_controlled_by_adversary) Bandit
    correctly still alerts. We treat that alert as expected for those
    justifications: V_spec is the oracle that distinguishes presence from
    reachability in the reference implementation. A future CodeQL-based
    V_stat would resolve the distinction natively.
    """
    presence_only_justifications = {
        VexJustification.vulnerable_code_not_in_execute_path,
        VexJustification.vulnerable_code_cannot_be_controlled_by_adversary,
        VexJustification.inline_mitigations_already_exist,
        # component_not_present belongs here too: the CNP transform guards the
        # import and the call, but the call site STAYS in the AST, so a presence
        # analyzer alerts exactly as it does for the other three. Without this a
        # CNP mutant can never pass V_stat on bandit/semgrep -- not because the
        # claim is false, but because the oracle was asking the wrong question.
        # (The codeql path below is unaffected and stays label-following.)
        VexJustification.component_not_present,
    }
    # For these justifications the call site remains; a PRESENCE analyzer
    # (bandit/semgrep) alerts as expected, so admission should treat the alert as
    # agreement. This override is presence semantics ONLY -- the CodeQL engine is
    # a reachability analyzer, where a dead-guarded / constant-arg / removed sink
    # correctly yields NO taint path, so for codeql expect_alert must follow the
    # proposed label (False for not_affected) and the override must NOT apply.
    if justification in presence_only_justifications and spec.engine != "codeql":
        expect_alert = True

    # CodeQL engine: genuine taint reachability (RemoteFlowSource -> fq_call).
    # Needs the seed's sink symbol (fq_call), not the Bandit rule id.
    if spec.engine == "codeql":
        if fq_call is None:
            return VStatResult(
                ok=False, rule="codeql:?", issues_for_rule=0, raw={},
                detail="codeql V_stat requires fq_call (seed.cve.location.fq_call)",
            )
        return _v_stat_codeql(
            source_path, fq_call, expect_alert=expect_alert, source_root=source_root,
            module=module, cwe=cwe,
        )

    # Semgrep engine: for sinks Bandit has no rule for. Needs the seed's sink
    # symbol (fq_call), not the Bandit rule id.
    if spec.engine == "semgrep":
        if fq_call is None:
            return VStatResult(
                ok=False, rule="semgrep:?", issues_for_rule=0, raw={},
                detail="semgrep V_stat requires fq_call (seed.cve.location.fq_call)",
            )
        return _v_stat_semgrep(source_path, fq_call, expect_alert=expect_alert)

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
