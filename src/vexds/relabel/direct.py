#!/usr/bin/env python3
r"""Tool-disjoint independent re-labeler -- paper Sec 6.2 check (1).

Re-verifies every admitted sample in a FROZEN dataset D with a static analyzer
that shares no engine and no rule ids with the construction V_stat (Bandit),
and reports the label-agreement statistic kappa (Cohen's kappa).

  * semgrep  -- pip-installed taint-mode engine; the rater for the LEGACY
               direct-dep cohort (app.py-scoped scans).
  * opengrep -- the maintained LGPL Semgrep fork (restored interprocedural
               taint); a drop-in, better-maintained stand-in for semgrep on the
               direct cohort. Same "semgrep" engine family, so it is refused on
               semgrep-constructed samples (a fork is not disjoint from its
               parent) but stays disjoint from the Bandit-built cohort.
  * pysa     -- the transitive cohort's rater of record, driven by
               vexds/relabel/pysa.py, which reuses this module's
               frozen_samples / run_tool / compute_metrics plumbing.
  * codeql   -- REMOVED as a rater (PR #7 review A4): CodeQL is the
               construction-side V_stat engine for the transitive cohort, and
               an engine must never rate its own labels (kappa would be
               tautological). Its taint query now lives with the construction
               (verify/boundary.py). run_tool additionally refuses ANY rater whose
               engine family built the sample's V_stat verdict: since #78 that is
               CodeQL and Pysa for a reachability seed (`_construction_families`).

The re-labeler is an AUDITOR: its verdict lands in the `relabels` table and
NEVER gates admission. D and the construction verdicts are never mutated.

Per sample:
  1. Resolve the program source via the DB (samples -> programs -> repo_path/code/app.py).
  2. Cache check on (program_id, tool, tool_version, ruleset_hash); hit => skip.
  3. Run the tool's per-sink templates and apply the decision tree:
        presence == 0                       -> not_affected / vulnerable_code_not_present
        every presence match dead-guarded   -> not_affected / vulnerable_code_not_in_execute_path
        taint fires                         -> affected
        else (present, live, taint-negative)-> not_affected / vulnerable_code_cannot_be_controlled_by_adversary
     Affected samples are the teeth control (is_teeth_control=1) AND the
     `affected` cells of the binary kappa.
  4. record_relabel(...).
Then compute kappa (binary + per-justification) with Landis-Koch bands, raw n/d,
and Wilson 95% CIs from stored rows, and write relabel_metrics.json.

Usage:
    vexds relabel direct --dataset datasets/<name> --tool semgrep
    vexds relabel direct --dataset datasets/<name> --check-disjoint
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


from vexds.store import db as dbmod  # noqa: E402

# Shared stats (single implementation; re-exported so importers keep using
# rr.wilson_ci / rr.cohens_kappa / rr.landis_koch).
from vexds.evaluate.stats import cohens_kappa, landis_koch, wilson_ci  # noqa: E402,F401

log = logging.getLogger("relabel")

from vexds.paths import RESOURCES  # noqa: E402
SEMGREP_RULES = RESOURCES / "rules" / "semgrep"

# Statuses / justifications this re-labeler emits.
S_AFFECTED = "affected"
S_NOT_AFFECTED = "not_affected"
S_UNRESOLVED = "unresolved"
J_NOT_PRESENT = "vulnerable_code_not_present"
J_NOT_IN_PATH = "vulnerable_code_not_in_execute_path"
J_NOT_CONTROLLED = "vulnerable_code_cannot_be_controlled_by_adversary"

# Engine LINEAGE for the disjointness guard: engines in the same family share
# analysis code and cannot independently rate each other's labels. OpenGrep is a
# Semgrep fork, so both map to "semgrep"; everything else is its own family.
_ENGINE_FAMILY = {
    "semgrep": "semgrep",
    "opengrep": "semgrep",
    "bandit": "bandit",
    "codeql": "codeql",
    "pysa": "pysa",
}


def _engine_family(name: str | None) -> str | None:
    if not name:
        return None
    return _ENGINE_FAMILY.get(name, name)


# --------------------------------------------------------------------------
# Sink pattern construction (seed-parameterized; Bandit-rule-free)
# --------------------------------------------------------------------------


def sink_pattern_block(fq_call: str) -> list[dict]:
    """A Semgrep `pattern-either` list matching the seed sink in dotted and
    bare-name form. Built ONLY from the seed's `cve.location.fq_call` symbol --
    the Bandit rule id is never read (disjointness invariant).

    Semgrep resolves `import X as Y; Y.loads(...)` back to `X.loads(...)`, so the
    dotted form alone covers the `alias_imports` obfuscator. The bare form is
    added for symbols commonly imported as `from mod import name`
    (e.g. `from urllib.request import urlopen`) and for builtins (`eval`,`exec`).
    """
    last = fq_call.rsplit(".", 1)[-1]
    pats = [{"pattern": f"{fq_call}(...)"}]
    if last != fq_call:
        pats.append({"pattern": f"{last}(...)"})
    return pats


def _fill_template(template_path: Path, fq_call: str) -> str:
    """Substitute the __SINK__ marker in a rule template with the sink block."""
    import yaml

    text = template_path.read_text()
    block = sink_pattern_block(fq_call)
    doc = yaml.safe_load(text)

    def replace(node):
        if isinstance(node, list):
            out = []
            for item in node:
                if item == "__SINK__" or (
                    isinstance(item, dict) and item.get("__SINK__") is None and "__SINK__" in item
                ):
                    out.append({"pattern-either": block})
                else:
                    out.append(replace(item))
            return out
        if isinstance(node, dict):
            return {k: replace(v) for k, v in node.items()}
        return node

    return yaml.safe_dump(replace(doc), sort_keys=False)


# --------------------------------------------------------------------------
# Ruleset hashing / tool versioning
# --------------------------------------------------------------------------


def _hash_dir(d: Path) -> str:
    h = hashlib.sha256()
    for f in sorted(d.rglob("*")):
        if f.is_file():
            h.update(f.relative_to(d).as_posix().encode())
            h.update(f.read_bytes())
    return "sha256:" + h.hexdigest()


def semgrep_bin() -> str | None:
    sib = Path(sys.prefix) / "bin" / "semgrep"
    if sib.exists():
        return str(sib)
    return shutil.which("semgrep")


def semgrep_version(bin_path: str) -> str:
    out = subprocess.run([bin_path, "--version"], capture_output=True, text=True, timeout=60)
    # semgrep --version can print an upgrade nag first; take the last x.y.z token.
    for line in reversed((out.stdout or "").strip().splitlines()):
        m = re.search(r"\d+\.\d+\.\d+", line)
        if m:
            return "semgrep " + m.group(0)
    return "semgrep unknown"


# --------------------------------------------------------------------------
# Semgrep rater
# --------------------------------------------------------------------------


class SemgrepRater:
    tool = "semgrep"
    # Engine FAMILY for the disjointness guard: raters in the same family share
    # analysis lineage and must not rate each other's construction labels. Bare
    # tool name for the base engines; OpenGrep declares "semgrep" (it is a fork).
    engine_family = "semgrep"

    def __init__(self, bin_path: str):
        self.bin = bin_path
        self.version = semgrep_version(bin_path)
        self.ruleset_hash = _hash_dir(SEMGREP_RULES)

    def _scan(self, rule_yaml: str, app_py: Path) -> tuple[int, dict]:
        """Run one rule against one file; return (n_findings, raw_json)."""
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as fh:
            fh.write(rule_yaml)
            rule_path = fh.name
        try:
            proc = subprocess.run(
                [self.bin, "scan", "--config", rule_path, "--json", "--quiet",
                 "--disable-version-check", "--no-git-ignore", str(app_py)],
                capture_output=True, text=True, timeout=120,
            )
            try:
                data = json.loads(proc.stdout or "{}")
            except json.JSONDecodeError:
                return -1, {"error": "non-json", "stderr": proc.stderr[:500]}
            return len(data.get("results", [])), data
        finally:
            Path(rule_path).unlink(missing_ok=True)

    def relabel(self, app_py: Path, fq_call: str) -> dict:
        """Apply the decision tree; return a dict with status/justification/trace."""
        if not app_py.exists():
            return {"status": S_UNRESOLVED, "justification": None, "finding_count": 0,
                    "trace": {"reason": f"source missing: {app_py}"}}
        try:
            taint_rule = _fill_template(SEMGREP_RULES / "taint.template.yaml", fq_call)
            presence_rule = _fill_template(SEMGREP_RULES / "presence.template.yaml", fq_call)
            deadguard_rule = _fill_template(SEMGREP_RULES / "deadguard.template.yaml", fq_call)
        except Exception as exc:  # noqa: BLE001
            return {"status": S_UNRESOLVED, "justification": None, "finding_count": 0,
                    "trace": {"reason": f"rule fill error: {exc}"}}

        n_taint, taint_raw = self._scan(taint_rule, app_py)
        n_present, _ = self._scan(presence_rule, app_py)
        n_dead, _ = self._scan(deadguard_rule, app_py)

        trace = {"fq_call": fq_call, "n_taint": n_taint,
                 "n_present": n_present, "n_dead": n_dead}

        if n_taint < 0 or n_present < 0 or n_dead < 0:
            return {"status": S_UNRESOLVED, "justification": None,
                    "finding_count": 0, "trace": {**trace, "reason": "semgrep error"}}

        # Decision tree. Dead-guard is tested BEFORE the taint conclusion because
        # Semgrep taint mode is flow-insensitive to `if False:` (verified).
        if n_present == 0:
            status, just = S_NOT_AFFECTED, J_NOT_PRESENT
        elif n_dead >= n_present:
            status, just = S_NOT_AFFECTED, J_NOT_IN_PATH
        elif n_taint > 0:
            status, just = S_AFFECTED, None
        else:
            status, just = S_NOT_AFFECTED, J_NOT_CONTROLLED

        return {"status": status, "justification": just,
                "finding_count": n_taint, "trace": trace}


def opengrep_bin() -> str | None:
    """Locate the `opengrep` binary: $VEXDS_OPENGREP_BIN, then PATH.

    OpenGrep is not on PyPI (it ships a standalone binary from
    github.com/opengrep/opengrep/releases -- `opengrep_manylinux_x86`); the
    unified relabel image installs it and sets $VEXDS_OPENGREP_BIN.
    """
    env = os.environ.get("VEXDS_OPENGREP_BIN")
    if env and Path(env).exists():
        return env
    return shutil.which("opengrep")


def opengrep_version(bin_path: str) -> str:
    out = subprocess.run([bin_path, "--version"], capture_output=True, text=True, timeout=60)
    for line in reversed((out.stdout or "").strip().splitlines()):
        m = re.search(r"\d+\.\d+\.\d+", line)
        if m:
            return "opengrep " + m.group(0)
    return "opengrep unknown"


class OpenGrepRater(SemgrepRater):
    """OpenGrep re-labeler -- the maintained LGPL-2.1 Semgrep fork (Jan 2025)
    that restores the interprocedural/cross-function taint Semgrep moved behind
    its paid tier.

    It reuses the semgrep rule TEMPLATES verbatim (identical rule format) and the
    inherited `_scan` / `relabel` decision tree; only the binary, the tool label,
    and the version string differ. It declares `engine_family = "semgrep"`, so
    run_tool refuses it on samples whose construction V_stat was semgrep (a fork
    is NOT engine-disjoint from its parent) while it stays disjoint from the
    Bandit-constructed direct cohort -- a strictly better-maintained stand-in for
    the plain Semgrep rater there.
    """
    tool = "opengrep"
    engine_family = "semgrep"

    def __init__(self, bin_path: str):
        self.bin = bin_path
        self.version = opengrep_version(bin_path)
        # Same ruleset dir hash as Semgrep: the RULES are shared; the ENGINE
        # (captured by tool + version) is what differs.
        self.ruleset_hash = _hash_dir(SEMGREP_RULES)


# --------------------------------------------------------------------------
# Sample resolution from the DB
# --------------------------------------------------------------------------


def _seed_relabel_meta(raw_yaml: str | None) -> tuple[bool, str]:
    """(transitive?, construction V_stat engine) from the seed's stored YAML.

    Drives run_tool's two refusal guards. Defaults (False, "bandit") mirror the
    model defaults, so legacy direct-cohort DBs behave exactly as before.
    """
    import yaml

    transitive, engine = False, "bandit"
    if raw_yaml:
        try:
            y = yaml.safe_load(raw_yaml) or {}
            loc = (y.get("cve") or {}).get("location") or {}
            transitive = bool(loc.get("transitive")) or bool(loc.get("reach_via"))
            engine = (((y.get("verification") or {}).get("v_stat") or {})
                      .get("engine")) or "bandit"
        except Exception:  # noqa: BLE001  (malformed legacy YAML: keep defaults)
            pass
    return transitive, engine


def _construction_families(engine: str | None, evidence: str | None) -> set[str]:
    """The engine families that built a sample's V_stat verdict. Since #78 a reachability
    seed's V_stat runs CodeQL and Pysa, whatever its seed's engine name says ("semgrep"
    included); its verdict's rule reads `codeql+pysa:<fq_call>`. Earlier verdicts were
    built by the seed's engine alone."""
    try:
        rule = (json.loads(evidence or "{}").get("v_stat") or {}).get("rule") or ""
    except (ValueError, AttributeError):
        rule = ""
    if rule.startswith("codeql+pysa"):
        return {"codeql", "pysa"}
    return {_engine_family(engine)}


def frozen_samples(conn, dataset: Path) -> list[dict]:
    """Every sample joined to its program source path + seed sink, from the DB."""
    rows = conn.execute(
        "SELECT s.sample_id, s.program_id, s.vex_status, s.justification, s.held_out, "
        "p.repo_path, se.location_fq_call, se.raw_yaml, "
        "(SELECT v.evidence FROM verdicts v WHERE v.program_id = s.program_id "
        " ORDER BY v.verdict_id DESC LIMIT 1) AS v_evidence "
        "FROM samples s "
        "JOIN programs p ON s.program_id = p.program_id "
        "JOIN runs ru ON p.run_id = ru.run_id "
        "JOIN seeds se ON ru.seed_id = se.seed_id "
        "ORDER BY s.sample_id"
    ).fetchall()
    out = []
    for r in rows:
        transitive, engine = _seed_relabel_meta(r["raw_yaml"])
        out.append({
            "sample_id": r["sample_id"],
            "program_id": r["program_id"],
            "construction_status": r["vex_status"],
            "construction_justification": r["justification"],
            "held_out": bool(r["held_out"]),
            "app_py": dataset / r["repo_path"] / "code" / "app.py",
            "fq_call": r["location_fq_call"],
            "transitive": transitive,
            "v_stat_engine": engine,
            "v_stat_families": _construction_families(engine, r["v_evidence"]),
        })
    return out


# --------------------------------------------------------------------------
# Analysis pass (with caching) + aggregation
# --------------------------------------------------------------------------


def run_tool(rater, conn, samples: list[dict]) -> dict:
    recorder = dbmod.Recorder(conn, Path("."))
    n_cached = n_new = 0
    unresolved = []
    for s in samples:
        cached = dbmod.cached_relabel(
            conn, s["program_id"], rater.tool, rater.version, rater.ruleset_hash)
        if cached is not None:
            n_cached += 1
            if cached["relabel_status"] == S_UNRESOLVED:
                unresolved.append(s["sample_id"])
            continue
        # Refusal guards (recorded as `unresolved` so they are logged + counted
        # + EXCLUDED from kappa, never silently scored as agreement):
        #  1. engine identity (review A4) -- a rater must never share the
        #     engine that constructed the label it is auditing.
        #  2. app.py scope (review A3/A1) -- post-A1 transitive mutations
        #     rewrite the wrapper M; a rater that only scans app.py would put
        #     every transitive cell in the wrong bucket. Raters that analyze
        #     the whole closure declare `app_scoped = False` (PysaRater).
        rater_family = getattr(rater, "engine_family", rater.tool)
        families = s.get("v_stat_families") or {_engine_family(s.get("v_stat_engine"))}
        if rater_family in families:
            res = {"status": S_UNRESOLVED, "justification": None, "finding_count": 0,
                   "trace": {"reason": (
                       f"refused: construction V_stat engine(s) "
                       f"({', '.join(sorted(families))}) share the relabel engine "
                       f"family ({rater_family}); an engine must never rate its "
                       f"own labels, and a fork is not disjoint from its parent "
                       f"(review A4)")}}
        elif s.get("transitive") and getattr(rater, "app_scoped", True):
            res = {"status": S_UNRESOLVED, "justification": None, "finding_count": 0,
                   "trace": {"reason": (
                       "refused: transitive closure but this rater scans app.py "
                       "only -- post-A1 mutations rewrite the wrapper M; use "
                       "vexds relabel pysa")}}
        else:
            res = rater.relabel(s["app_py"], s["fq_call"])
        is_teeth = s["construction_status"] == S_AFFECTED
        recorder.record_relabel(
            s["program_id"],
            sample_id=s["sample_id"],
            tool=rater.tool,
            tool_version=rater.version,
            ruleset_hash=rater.ruleset_hash,
            construction_status=s["construction_status"],
            construction_justification=s["construction_justification"],
            relabel_status=res["status"],
            relabel_justification=res["justification"],
            finding_count=res["finding_count"],
            raw_output=res["trace"],
            is_teeth_control=is_teeth,
        )
        n_new += 1
        if res["status"] == S_UNRESOLVED:
            unresolved.append(s["sample_id"])
        log.info("  %-24s %s -> %s/%s", rater.tool, s["sample_id"][:22],
                 res["status"], res["justification"] or "")
    return {"n_cached": n_cached, "n_new": n_new, "unresolved": unresolved}


def compute_metrics(conn, rater, *, include_held_out: bool) -> dict:
    """Compute kappa (binary + per-justification) + teeth-rate from stored rows.

    Binary kappa: over the canonical (non-held-out) affected + not_affected
    samples; the affected rows come from the teeth-control set (include_teeth).
    under_investigation samples carry no admitted label and are excluded.
    unresolved re-labels are logged + EXCLUDED (reported count), so kappa is
    over resolved samples (Sec 8 pitfall 8; Q4 recommendation).
    """
    rows = dbmod.relabel_agreement(conn, rater.tool, rater.version, rater.ruleset_hash,
                                   include_teeth=True)

    def keep(r) -> bool:
        if not include_held_out and r["held_out"]:
            return False
        if r["construction_status"] not in (S_AFFECTED, S_NOT_AFFECTED):
            return False  # drop under_investigation
        return True

    kept = [r for r in rows if keep(r)]
    n_unresolved = sum(1 for r in kept if r["relabel_status"] == S_UNRESOLVED)
    resolved = [r for r in kept if r["relabel_status"] != S_UNRESOLVED]

    # Binary status axis (affected vs not_affected).
    a = [r["construction_status"] for r in resolved]
    b = [r["relabel_status"] for r in resolved]
    binary = cohens_kappa(a, b)

    # Justification axis: not_affected subset only, 3-category.
    na = [r for r in resolved if r["construction_status"] == S_NOT_AFFECTED]
    ja = [r["construction_justification"] or "" for r in na]
    jb = [r["relabel_justification"] or "" for r in na]
    just = cohens_kappa(ja, jb)

    # Per-cell agreement + independence scoping (PR #7 review A3; paper Sec 6.2
    # / RQ1 scope point (i)). The not_present / not_in_path cells are decided
    # by a structural re-scan of the file the mutation rewrote, so agreement
    # there is a construction-FIDELITY check, near-guaranteed by construction.
    # Only the affected / cannot_be_controlled discrimination exercises the
    # disjoint engine. The confusion table and the taint-scoped binary kappa
    # let the paper cite each leg separately instead of one blended number.
    confusion: dict[str, dict[str, int]] = {}
    for r in na:
        cj = r["construction_justification"] or ""
        rj = r["relabel_justification"] or (r["relabel_status"] or "")
        cell = confusion.setdefault(cj, {})
        cell[rj] = cell.get(rj, 0) + 1
    taint_rows = [r for r in resolved
                  if r["construction_status"] == S_AFFECTED
                  or (r["construction_justification"] or "") == J_NOT_CONTROLLED]
    taint_scope = cohens_kappa(
        [r["construction_status"] for r in taint_rows],
        [r["relabel_status"] for r in taint_rows])

    # Teeth control: fraction of known-affected flagged affected.
    teeth = [r for r in rows if r["is_teeth_control"] and (include_held_out or not r["held_out"])]
    teeth_resolved = [r for r in teeth if r["relabel_status"] != S_UNRESOLVED]
    teeth_flagged = sum(1 for r in teeth_resolved if r["relabel_status"] == S_AFFECTED)
    teeth_n = len(teeth_resolved)
    tlo, thi = wilson_ci(teeth_flagged, teeth_n)
    teeth_rate = (teeth_flagged / teeth_n) if teeth_n else None

    return {
        "tool": rater.tool,
        "tool_version": rater.version,
        "ruleset_hash": rater.ruleset_hash,
        "scope": "canonical+held_out" if include_held_out else "canonical_only",
        "n_evaluated": len(kept),
        "n_resolved": len(resolved),
        "n_unresolved_excluded": n_unresolved,
        "kappa_binary_status": binary,
        "kappa_justification_3cat": just,
        "justification_confusion": confusion,
        "kappa_binary_taint_scope": taint_scope,
        "n_taint_scope": len(taint_rows),
        "independence_scope": (
            "affected / cannot_be_controlled cells are engine-derived (taint); "
            "not_present / not_in_path cells are structural construction-"
            "fidelity checks, near-tautological by construction (paper Sec 6.2 "
            "/ RQ1 scope point (i))"),
        "teeth_control": {
            "flagged": teeth_flagged,
            "n": teeth_n,
            "rate": round(teeth_rate, 4) if teeth_rate is not None else None,
            "rate_raw": f"{teeth_flagged}/{teeth_n}",
            "wilson95": [round(tlo, 4), round(thi, 4)],
            "healthy": (teeth_rate is not None and teeth_rate >= 0.8),
        },
    }


def inter_tool_agreement(conn, raters: list) -> dict | None:
    """Cohen's kappa between two raters' binary re-verdicts on shared samples."""
    if len(raters) < 2:
        return None
    r1, r2 = raters[0], raters[1]
    q = ("SELECT sample_id, relabel_status FROM relabels "
         "WHERE tool=? AND tool_version=? AND ruleset_hash=? AND relabel_status!=?")
    m1 = {row["sample_id"]: row["relabel_status"]
          for row in conn.execute(q, (r1.tool, r1.version, r1.ruleset_hash, S_UNRESOLVED))}
    m2 = {row["sample_id"]: row["relabel_status"]
          for row in conn.execute(q, (r2.tool, r2.version, r2.ruleset_hash, S_UNRESOLVED))}
    shared = sorted(set(m1) & set(m2))
    if not shared:
        return {"tools": [r1.tool, r2.tool], "n": 0, "note": "no shared resolved samples"}
    a = [m1[s] for s in shared]
    b = [m2[s] for s in shared]
    return {"tools": [r1.tool, r2.tool], **cohens_kappa(a, b)}


# --------------------------------------------------------------------------
# Disjointness self-check (CI gate)
# --------------------------------------------------------------------------


def check_disjoint() -> int:
    """Fail if any Bandit rule id / bandit code reference leaks into the ruleset.

    Flags what would actually import Bandit's knowledge: a Bandit test id
    (B301/B602/...) or a `bandit.`/`bandit.plugins` code reference. A bare prose
    mention of "Bandit" in a disclaiming comment is NOT a violation (the rules
    document that they are disjoint FROM Bandit).

    Scope: with the CodeQL rater removed (review A4 -- its query is
    construction-owned under tools/vstat-rules/), the Semgrep templates ARE the
    whole relabel ruleset, so this sweep covers everything a rater can load.
    Engine identity is enforced separately at runtime by run_tool's
    engine==tool refusal guard."""
    bad = re.compile(r"\bB[0-9]{3}\b|bandit\.plugins|bandit\.core|import\s+bandit",
                     re.IGNORECASE)
    offenders = []
    for f in SEMGREP_RULES.rglob("*"):
        if f.is_file() and f.suffix in (".yaml", ".yml"):
            for i, line in enumerate(f.read_text().splitlines(), 1):
                if bad.search(line):
                    offenders.append(f"{f}:{i}: {line.strip()}")
    if offenders:
        print("DISJOINTNESS VIOLATION -- Bandit reference in ruleset:")
        for o in offenders:
            print("  " + o)
        return 1
    print("disjointness OK: no Bandit rule ids / references in the ruleset")
    return 0


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------


CODEQL_REMOVED_MSG = (
    "codeql was removed as a re-labeler (PR #7 review A4): CodeQL is the "
    "construction-side V_stat engine for the transitive cohort, and an engine "
    "must never rate its own labels -- kappa against itself is tautological. "
    "Its taint query is construction-owned at resources/rules/codeql/. Use "
    "--tool semgrep for the legacy direct cohort, or "
    "vexds/relabel/pysa.py for the transitive cohort of record."
)


def build_raters(tool: str) -> list:
    raters = []
    if tool == "semgrep":
        b = semgrep_bin()
        if b is None:
            log.error("semgrep not found; `pip install semgrep`")
        else:
            raters.append(SemgrepRater(b))
    elif tool == "opengrep":
        b = opengrep_bin()
        if b is None:
            log.error("opengrep not found; set $VEXDS_OPENGREP_BIN or install the "
                      "binary from github.com/opengrep/opengrep/releases "
                      "(the unified relabel image ships it)")
        else:
            raters.append(OpenGrepRater(b))
    return raters


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--tool", choices=["semgrep", "opengrep", "codeql", "both"],
                    default="semgrep",
                    help="semgrep (default) or opengrep (maintained fork, restored "
                         "interprocedural taint) for the direct cohort; codeql/both "
                         "are refused with an explanation (review A4)")
    ap.add_argument("--db", dest="db_path", type=Path, default=None,
                    help="DB path (default: <dataset>/vexds.db)")
    ap.add_argument("--out", type=Path, default=None,
                    help="metrics json path (default: <dataset>/relabel_metrics.json, "
                         "so κ lives WITH the dataset and is re-verifiable per the "
                         "paper's auditable-artifact promise -- not a global file that "
                         "the next run overwrites)")
    ap.add_argument("--check-disjoint", action="store_true",
                    help="grep the ruleset for Bandit references and exit")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)-5s %(name)s :: %(message)s")

    if args.check_disjoint:
        sys.exit(check_disjoint())
    if args.tool in ("codeql", "both"):
        raise SystemExit(CODEQL_REMOVED_MSG)

    db_path = args.db_path or (args.dataset / "vexds.db")
    if not db_path.exists():
        raise SystemExit(f"no DB at {db_path}; the dataset must be DB-backed")
    # Default output lives WITH the dataset (re-verifiable artifact), not in a
    # global experiments/ file that a later run on another dataset would clobber.
    out_path = args.out or (args.dataset / "relabel_metrics.json")

    conn = dbmod.connect(db_path)  # CREATE TABLE IF NOT EXISTS => migrates relabels
    samples = frozen_samples(conn, args.dataset)
    log.info("dataset %s: %d samples", args.dataset, len(samples))

    raters = build_raters(args.tool)
    if not raters:
        raise SystemExit("no runnable rater; aborting")

    per_tool = {}
    for rater in raters:
        log.info("=== rater %s (%s, ruleset %s) ===",
                 rater.tool, rater.version, rater.ruleset_hash[:19])
        run_info = run_tool(rater, conn, samples)
        log.info("  %s: %d new, %d cached, %d unresolved",
                 rater.tool, run_info["n_new"], run_info["n_cached"],
                 len(run_info["unresolved"]))
        m_canon = compute_metrics(conn, rater, include_held_out=False)
        m_all = compute_metrics(conn, rater, include_held_out=True)
        teeth = m_canon["teeth_control"]
        if not teeth["healthy"]:
            log.warning("!! TEETH-RATE LOW for %s: %s (%s) -- kappa on not_affected "
                        "is NOT trustworthy for this tool",
                        rater.tool, teeth["rate"], teeth["rate_raw"])
        per_tool[rater.tool] = {
            "run": run_info,
            "canonical": m_canon,
            "canonical_plus_held_out": m_all,
        }

    metrics = {
        "dataset": str(args.dataset),
        "kappa_definition": "Cohen's kappa; primary axis = binary affected/not_affected "
                            "over canonical (non-held-out) samples; secondary = 3-category "
                            "justification kappa on the not_affected canonical subset. "
                            "Held-out (obfuscated) variants reported as a separate "
                            "robustness scope. unresolved re-labels excluded + counted.",
        "reporting": "each rate as raw n/d + Wilson 95% CI; kappa with Landis-Koch band.",
        "tools": per_tool,
    }
    inter = inter_tool_agreement(conn, raters)
    if inter is not None:
        metrics["inter_tool_agreement"] = inter

    out_path.write_text(json.dumps(metrics, indent=2))
    conn.close()

    # Console summary.
    print("\n=== re-label metrics ===")
    for tool, d in per_tool.items():
        c = d["canonical"]
        kb = c["kappa_binary_status"]
        kj = c["kappa_justification_3cat"]
        t = c["teeth_control"]
        print(f"\n[{tool}] {c['tool_version']}  ruleset {c['ruleset_hash'][:19]}")
        print(f"  canonical N={c['n_evaluated']} resolved={c['n_resolved']} "
              f"unresolved(excl)={c['n_unresolved_excluded']}")
        print(f"  teeth-rate = {t['rate_raw']} = {t['rate']} "
              f"(Wilson95 {t['wilson95']}) {'OK' if t['healthy'] else 'LOW!!'}")
        print(f"  kappa BINARY  = {kb['kappa']} ({kb['band']})  "
              f"p_o={kb['p_o_raw']} Wilson95 {kb['p_o_wilson95']}")
        print(f"  kappa JUSTIF  = {kj['kappa']} ({kj['band']})  "
              f"p_o={kj['p_o_raw']} Wilson95 {kj['p_o_wilson95']}")
    if inter is not None and inter.get("n"):
        print(f"\n  inter-tool ({'+'.join(inter['tools'])}) kappa = "
              f"{inter['kappa']} ({inter['band']}) over n={inter['n']}")
    print(f"\nwrote {out_path}")


if __name__ == "__main__":
    main()
