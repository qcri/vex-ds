#!/usr/bin/env python3
r"""Paper tables and figures from built datasets: per-CVE results, dataset flow
(Sankey), app complexity and SYNTH failure causes.

Reads only what a build stored -- each seed's metrics.json, seed.json,
sample.json files and the D_rej rows of the part's vexds.db (rej_kind, rej_cause;
store/rejection.py), else each D_rej/synth.attempt-*'s rejection.json or verdict.json
-- and calls no LLM, analyzer or Docker. Every number written to a .tex file is also in
numbers.json, so a value in the paper can be traced to its sample.

Parts are named by kind; a kind may take several dataset dirs. Rows from a
`--separate` dir are marked with a dagger (a run apart from the main one). A dir whose
seeds are of several kinds (`vexds dataset merge` output) takes each seed's kind from
its seed: realworld when `app.consumer` is provided, transitive when
`cve.location.transitive`; its KIND is then only a placeholder, and `--separate` daggers
every row of it.
`--synth-from DATASET` takes the SYNTH facts of a seed (tries, cost, time, rejected
attempts) from the earlier build a `vexds build --reuse-app` reused its app and PoC
from: the rebuild's own SYNTH facts are those of a reuse (one try, no cost).

A real app whose seed says `app.disclosure: pending` (synth.yaml) is live and not yet
disclosed: the real-world table shows its `app.alias` ("App B") instead of its name, with
no flag; an `--anonymize` label wins over the alias. The marker is read from the seed's
spec in the repo when there is one (an app's disclosure can change after the build), else
from the seed the build stored.

    vexds report paper --out results/paper \
        --part synthetic-direct=datasets/freeze-2026-11/synthetic-direct \
        --part synthetic-transitive=datasets/freeze-2026-11/synthetic-transitive \
        --separate synthetic-transitive=../freeze-test/transitive10/run1 \
        --part realworld-direct=datasets/freeze-2026-11/realworld-direct \
        --part realworld-transitive=datasets/freeze-2026-11/realworld-transitive

Known pitfalls of the older report code, handled here:
  - the category is the seed's mutation profile (`profile_for`), not a guess
    from the CWE (rq1.py's `_category_from_sample`);
  - a seed admitted by SYNTH and then rejected by its fixed-version run (a build made
    before #186; the run is recorded only now) has no sample and counts as a failure
    (`synth.rejected_by`);
  - the fixed-version run's readings, where a build took them (`vexds build --fixed-run`,
    off by default; recorded only since #186): numbers.json `fixed_run` counts no effect,
    effect and no reading with each one's reason, and stdout prints "N of M parents that
    reached the fixed run had no fixed-version reading". The RQ's audit is `vexds audit
    fixed` and `vexds report fixed-audit`;
  - obfuscated variants are reported as kept / tried / planned, since an
    obfuscator that finds nothing to rewrite leaves no record; the refused ones are
    counted from D_rej (`obf_refused`), not from metrics.json, which lists them too;
  - `under_investigation` samples are counted apart and never as a label;
  - forms skipped by the seed are shown, apart from forms the mutation refused.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from vexds.build.mutate import profile_for
from vexds.build.obfuscate import supported_obfuscators
from vexds.evaluate.metrics import realism
from vexds.paths import REPO_ROOT
from vexds.spec.models import is_provided_app, is_transitive, load_seed, load_stored_seed
from vexds.spec.v2 import SeedBundle
from vexds.store import db as dbmod
from vexds.store import progstore
from vexds.store import rejection as rej
from vexds.verify.gate import fixed_run_summary
from vexds.verify.dyn import OldVerdict, is_old_v_dyn

KINDS = ["synthetic-direct", "synthetic-transitive", "realworld-direct", "realworld-transitive"]
PROFILES = ["sanitizable_input", "unsafe_parser"]
# The four built not_affected forms, in paper order. IMAE is never built.
FORMS = [("component_not_present", "CNP"), ("vulnerable_code_not_present", "VCNP"),
         ("vulnerable_code_not_in_execute_path", "VCNIEP"),
         ("vulnerable_code_cannot_be_controlled_by_adversary", "VCCA")]
LABELS = ["affected"] + [k for _, k in FORMS]
MARK = {"yes": r"\checkmark", "rejected": r"$\times$", "refused": "--", "skip": r"$\circ$"}

# Why a SYNTH attempt was rejected (its rej_cause): the first deciding check of V, in
# this order (rejection.SYNTH_CHECKS): V_spec, V_dyn's refusal or the affected row of Table
# 2 (`<run>:<predicate>`, Pass named by the step that failed: `rows.affected_causes`;
# wiki/decisions/2026-12-21-vdyn-chain-observations.md, 12-22), V_stat, then the checks
# outside V. (cause, blamed on, text for the table). Blamed on is `rejection.BLAMED_BY_CAUSE`;
# where the attack's chain stops inside the consumer it is the PoC's with no effect, the
# consumer's with one (`rejection.blamed_by`; the caption says so).
CAUSES = [
    ("v_spec", "consumer", r"$V_{\text{spec}}$ refused the consumer"),
    (rej.CHAIN_INCOMPLETE, "seed", "the seed's chain cannot be checked"),
    ("x_a:Pass_recv", "PoC", "the attack does not reach the consumer"),
    ("x_a:Client", "PoC", "the PoC acts itself instead of only delivering the attack"),
    ("x_a:Pass_c_P", "PoC", r"the attack does not reach the consumer's call $c_P$"),
    ("x_a:Pass_c_P_order", "PoC", r"$c_P$ runs, but not after the attack arrives"),
    ("x_a:Pass_c_P_unlocated", "seed", r"$c_P$ is not in the library"),
    ("x_a:Pass_api_c", "PoC", r"the attack does not call $api_c$"),
    ("x_a:Pass_api_c_order", "PoC", r"$api_c$ runs, but not after the attack arrives (and $c_P$)"),
    ("x_a:Pass_api_c_unlocated", "seed", r"$api_c$ is not in the library"),
    ("x_a:Pass_F_c", "PoC", r"the root cause $F_c$ does not run"),
    ("x_a:Pass_F_c_order", "PoC", r"the root cause $F_c$ runs, but not after $api_c$"),
    ("x_a:Pass_F_c_unlocated", "seed", r"the root cause $F_c$ is not in the library"),
    ("x_a:Pass_H_c", "PoC", r"no sink line of $H_c$ runs"),
    ("x_a:Pass_H_c_order", "PoC", r"a sink line runs, but not after the root cause $F_c$"),
    ("x_a:Pass_H_c_unlocated", "seed", r"the sink $H_c$ is not in the library"),
    ("x_a:Pass_eps", "PoC", "the attack causes no effect"),
    ("x_a:Pass_eps_order", "consumer", "the first effect comes before the sink runs"),
    ("x_h:Pass_recv", "PoC", "the harmless input does not reach the consumer"),
    ("x_h:Pass_c_P", "consumer", r"the harmless input does not reach $c_P$"),
    ("x_h:Pass_c_P_order", "consumer", r"$c_P$ runs, but not after the harmless input arrives"),
    ("x_h:Pass_c_P_unlocated", "seed", r"$c_P$ is not in the library (harmless input)"),
    ("x_h:Pass_api_c", "consumer", r"the harmless input does not call $api_c$"),
    ("x_h:Pass_api_c_order", "consumer", r"$api_c$ runs, but not after the harmless input arrives (and $c_P$)"),
    ("x_h:Pass_api_c_unlocated", "seed", r"$api_c$ is not in the library (harmless input)"),
    ("x_h:Pass_F_c", "PoC", r"the harmless input does not reach the root cause $F_c$"),
    ("x_h:Pass_F_c_order", "PoC", r"the root cause $F_c$ runs, but not after $api_c$ on the harmless input"),
    ("x_h:Pass_F_c_unlocated", "seed", r"the root cause $F_c$ is not in the library (harmless input)"),
    ("x_h:Pass_H_c", "PoC", r"the harmless input does not reach a sink line of $H_c$"),
    ("x_h:Pass_H_c_order", "PoC", r"a sink line runs, but not after $F_c$ on the harmless input"),
    ("x_h:Pass_H_c_unlocated", "seed", r"the sink $H_c$ is not in the library (harmless input)"),
    ("x_h:Ok", "consumer", "consumer fails on a harmless input"),
    ("x_h:notEff", "PoC", "the harmless input causes the effect"),
    ("v_stat", "consumer", r"$V_{\text{stat}}$ finds no path to the sink"),
    (rej.UNVERIFIED, "PoC", r"PoC does not take \texttt{--benign} (not verified)"),
    (rej.COMMENT_STRIP, "-", "comment strip changes the app"),
    (rej.OTHER, "-", "other"),
]


# ---- loading -----------------------------------------------------------------

def form_outcome(mutants: list[dict], justification: str) -> str:
    """yes (admitted) / rejected (built, an oracle disagreed) / refused (the
    mutation did not apply) / skip (the seed skips the form)."""
    xs = [x for x in mutants if x.get("justification") == justification]
    if not xs:
        return "skip"
    x = xs[0]
    if x.get("id", "").startswith("skip_"):
        return "skip"
    if not x.get("applied"):
        return "refused"
    return "yes" if x.get("admitted") else "rejected"


def rejection_cause(verdict: dict) -> str:
    """The first deciding check that failed in a rejected attempt's verdict.json
    (`rejection.synth_cause`): what an attempt with no rejection record is counted as."""
    return rej.synth_cause(verdict.get("verdict"), verdict.get("error"))


_REJ_ROWS: dict[tuple, dict[str, list[tuple[str, str, str]]] | None] = {}


def rejections_in_db(ds: Path) -> dict[str, list[tuple[str, str, str]]] | None:
    """seed_id -> its D_rej programs (folder name, rej_kind, rej_cause) from `<ds>/vexds.db`,
    opened read-only. None when the part has no DB with rejection kinds (then the
    folders are read). Read once per part and DB version."""
    db = Path(ds) / "vexds.db"
    st = db.stat() if db.is_file() else None
    key = (str(db.resolve()), st and st.st_mtime_ns, st and st.st_size)
    if key not in _REJ_ROWS:
        out = None
        if st is not None:
            conn = dbmod.open_readonly(db)
            try:
                if "rej_kind" in {r[1] for r in conn.execute("PRAGMA table_info(programs)")}:
                    out = defaultdict(list)
                    for r in conn.execute("SELECT repo_path, rej_kind, rej_cause FROM programs "
                                          "WHERE store = ? AND rej_kind IS NOT NULL",
                                          (progstore.STORE_REJ,)):
                        rel = Path(r["repo_path"])
                        out[rel.parts[0]].append((rel.name, r["rej_kind"], r["rej_cause"]))
            finally:
                conn.close()
        _REJ_ROWS[key] = out
    return _REJ_ROWS[key]


def _known(cause: str | None, where: str = "") -> str:
    """A cause the table has a row for. Any other one was written by a build made before
    V_dyn's chain trace (`fs_region`, `library_reach`, `fixed_run`, ...): such builds are
    rebuilt, not read (Jawed, 2026-12-21), so it raises OldVerdict rather than counting
    the attempt as `other`."""
    if cause in {c for c, _, _ in CAUSES}:
        return cause
    raise OldVerdict(f"{where}: rejection cause {cause!r}" if where else f"rejection cause {cause!r}")


def seed_rejections(seed_dir: Path) -> tuple[list[str], int]:
    """(the rej_cause of each rejected SYNTH attempt, by attempt number; the refused
    rewrites) of a seed, from its part's DB, else from its D_rej folders (rejection.json,
    or an attempt's verdict.json)."""
    rows = rejections_in_db(seed_dir.parent)
    if rows is not None:
        mine = rows.get(seed_dir.name, [])
        attempts = sorted((r for r in mine if r[1] == rej.SYNTH_REJECTED and ".attempt-" in r[0]),
                          key=lambda r: int(r[0].rsplit("-", 1)[1]))
        return ([_known(r[2], f"{seed_dir}/{r[0]}") for r in attempts],
                sum(1 for r in mine if r[1] == rej.OBF_REFUSED))
    causes = []
    for vj in sorted((seed_dir / progstore.STORE_REJ).glob("synth.attempt-*/verdict.json"),
                     key=lambda p: int(p.parent.name.rsplit("-", 1)[1])):
        try:
            found = rej.read(vj.parent)
            causes.append(_known(found["rej_cause"], str(vj.parent)) if found
                          else rejection_cause(json.loads(vj.read_text())))
        except (OSError, json.JSONDecodeError, KeyError, ValueError):
            causes.append(rej.OTHER)
    refused = 0
    for d in (seed_dir / progstore.STORE_REJ).glob("*.obf-*"):
        try:
            found = rej.read(d)
        except (OSError, json.JSONDecodeError, KeyError, ValueError):
            continue
        refused += bool(found and found["rej_kind"] == rej.OBF_REFUSED)
    return causes, refused


def app_name(seed_id: str) -> str:
    """A real app's name from its seed id: `openml.org-0961cb8-ghsa-...` -> `openml.org`."""
    m = re.match(r"^(.*?)-[0-9a-f]{7}-", seed_id) or re.match(r"^(.*?)-ghsa-", seed_id)
    return m.group(1) if m else seed_id


def _samples(seed_dir: Path) -> list[dict]:
    """Every sample record of a seed: D, D_obf and the rejected mutants and variants
    in D_rej (under_investigation). Refused rewrites (D_rej too) have none."""
    out = []
    for sj in sorted(p for store in (progstore.STORE_D, progstore.STORE_OBF, progstore.STORE_REJ)
                     for p in (seed_dir / store).glob("*/sample.json")):
        try:
            out.append(json.loads(sj.read_text()))
        except (OSError, json.JSONDecodeError):
            continue
    return out


def _label(sample: dict) -> str:
    st = sample["vex"]["statements"][0]
    if st["status"] == "not_affected":
        return dict(FORMS).get(st.get("justification"), st.get("justification") or "?")
    return st["status"]


def _vstat(sample: dict) -> tuple[str, str]:
    """(Pysa, CodeQL) on one sample: path / none / n/a (the engine did not finish).

    `codeql_ok` / `pysa_ok` say whether the engine agreed with the label (None: no verdict),
    so a finished run with no path on an affected sample is False, and still `none`."""
    alerts = (sample.get("evidence") or {}).get("v_stat_alerts") or []
    e = (alerts[0].get("engines") if alerts else None) or {}
    cq = "n/a" if e.get("codeql_ok") is None else ("path" if (e.get("n_taint") or 0) > 0 else "none")
    py = "n/a" if e.get("pysa_ok") is None else ("path" if (e.get("pysa_issues") or 0) > 0 else "none")
    return py, cq


def spec_seeds(dirs: list[Path]) -> dict[str, Path]:
    """seed_id -> its v2 spec dir, over every `<dir>/<seed_id>/seed.yaml`."""
    return {p.parent.name: p.parent for d in dirs for p in sorted(Path(d).glob("*/seed.yaml"))}


def _seed(seed_dir: Path, specs: dict[str, Path]):
    """The seed a build stored, else its spec: a seed whose SYNTH failed stores none."""
    stored = seed_dir / progstore.SEED_FILE
    if stored.is_file():
        return load_stored_seed(stored.read_text())
    if seed_dir.name in specs:
        return load_seed(specs[seed_dir.name])
    raise SystemExit(f"{seed_dir}: no {progstore.SEED_FILE} and no spec for {seed_dir.name} "
                     f"(pass the seeds dir with --seeds)")


def undisclosed_alias(seed_dir: Path, seed, specs: dict[str, Path]) -> str | None:
    """The alias of a live, undisclosed app (`app.disclosure: pending`), else None. Its spec
    says so when the repo has one, since the app may have been disclosed (or found live)
    after the build; else the seed the build stored. An unreadable spec stops the report."""
    app = SeedBundle.load(specs[seed_dir.name]).synth.app if seed_dir.name in specs else seed.app
    return app.alias if getattr(app, "disclosure", None) == "pending" else None


def anonymized(rows: list[dict], given: dict[str, str]) -> dict[str, str]:
    """seed_id -> the name the real-world table shows instead of the app's: the alias of every
    seed marked `app.disclosure: pending`, then every `--anonymize` (`given`), which wins."""
    return {**{r["seed_id"]: r["alias"] for r in rows if r.get("alias")}, **given}


def synth_facts(seed_dir: Path) -> dict:
    """What SYNTH spent on a seed: app and PoC tries, cost, the seed's wall time and why
    each rejected attempt failed. A build with no metrics.json recorded none of it."""
    mj = seed_dir / "metrics.json"
    m = json.loads(mj.read_text()) if mj.is_file() else {}
    synth = m.get("synth") or {}
    attempts = synth.get("attempts") or []
    causes, _ = seed_rejections(seed_dir)
    return dict(
        synth_crashed=not mj.is_file(),
        apps=max((a.get("app_try", 0) for a in attempts), default=-1) + 1, pocs=len(attempts),
        wall_min=round((m.get("wall_s") or 0) / 60, 1), cost_usd=round(synth.get("cost_usd") or 0.0, 4),
        rejection_causes=causes,
        failed_attempts=sum(1 for a in attempts if _in_d_rej(a)) + (1 if synth.get("rejected_by") else 0),
    )


def _in_d_rej(attempt: dict) -> bool:
    """A rejected attempt that made a program: verified and rejected, or a PoC without
    --benign. A model call or a staging that failed made none, and an attempt whose verify
    errored is not a rejection (rule 3 of 2026-11-26): metrics.json alone records them."""
    return not attempt.get("admitted") and (not attempt.get("error")
                                            or rej.is_unverified(attempt["error"]))


def fixed_run_facts(m: dict, parent: dict | None) -> tuple[str | None, str | None, str | None]:
    """(state, reason when unavailable, what the fixed image installed) of a seed's fixed
    run, from metrics.json. `parent`: the affected parent's sample.json, read only to refuse
    one stored before V_dyn's chain trace (rebuild it)."""
    for vd in ((parent or {}).get("evidence") or {}).get("v_dyn_runs") or []:
        if is_old_v_dyn(vd):
            raise OldVerdict(str((parent or {}).get("sample_id") or "sample.json"))
    state = m.get("fixed_run")
    return state, m.get("fixed_run_reason") if state == "unavailable" else None, m.get("fixed_run_installed")


def load_seed_row(seed_dir: Path, kind: str, separate: bool, specs: dict[str, Path] | None = None) -> dict:
    seed = _seed(seed_dir, specs or {})
    mj = seed_dir / "metrics.json"
    # No metrics.json: the build stopped after SYNTH admitted the app (the seed and synth/ are kept).
    crashed = not mj.is_file()
    m = json.loads(mj.read_text()) if not crashed else {"seed_id": seed.seed_id}
    synth = m.get("synth") or {}
    f = synth_facts(seed_dir)
    samples = _samples(seed_dir)
    by_id = {s["sample_id"]: s for s in samples}

    canonical = [s for s in samples if (s.get("provenance") or {}).get("origin") != "obfuscation"]
    labelled = [s for s in canonical if _label(s) != "under_investigation"]
    py = cq = "-"
    parent = None
    for s in labelled:
        if _label(s) == "affected":
            py, cq = _vstat(s)
            parent = s
    fixed_state, fixed_reason, fixed_installed = fixed_run_facts(m, parent)
    # Obfuscated variants by their parent's label: kept (label preserved) or broken.
    obf_kept, obf_broken = Counter(), Counter()
    for s in samples:
        prov = s.get("provenance") or {}
        if prov.get("origin") != "obfuscation":
            continue
        parent = by_id.get((prov.get("obfuscation") or {}).get("parent_sample_id"))
        plabel = _label(parent) if parent else "?"
        (obf_broken if _label(s) == "under_investigation" else obf_kept)[plabel] += 1

    return dict(
        kind=kind, separate=separate, run=str(seed_dir.parent), seed_id=m["seed_id"],
        cve=m.get("cve") or seed.cve.id,
        library=seed.library.purl.split("/")[-1].lower(), version=seed.library.version,
        profile=profile_for(seed), profile_set=seed.mutation_profile is not None,
        build="transitive" if kind.endswith("transitive") else "direct",
        admitted=bool(synth.get("admitted")) and not synth.get("rejected_by"),
        rejected_by=synth.get("rejected_by"), crashed=crashed, apps=f["apps"], pocs=f["pocs"],
        forms={k: form_outcome(m.get("mutants") or [], j) for j, k in FORMS},
        canonical_labelled=len(labelled),
        obf_kept=sum(obf_kept.values()), obf_tried=sum(obf_kept.values()) + sum(obf_broken.values()),
        obf_planned=len(supported_obfuscators()) * len(labelled),
        obf_refused=seed_rejections(seed_dir)[1],
        obf_kept_by_label=dict(obf_kept), obf_broken_by_label=dict(obf_broken),
        pysa=py, codeql=cq, wall_min=f["wall_min"], cost_usd=f["cost_usd"],
        n=(m.get("counts") or {}).get("n_samples", len(samples)),
        disagreements=(m.get("counts") or {}).get("disagreements", 0),
        labels=dict(Counter(_label(s) for s in labelled)),
        rejection_causes=f["rejection_causes"], failed_attempts=f["failed_attempts"],
        alias=undisclosed_alias(seed_dir, seed, specs or {}),
        fixed_run=fixed_state, fixed_run_reason=fixed_reason, fixed_run_installed=fixed_installed,
    )


def one_profile_per_cve(rows: list[dict]) -> list[str]:
    """Give the builds of one CVE one profile, so the CVE is counted once. A stored seed.json
    written before `mutation_profile` existed falls back to its CWEs; the profile a seed sets wins."""
    by_cve = defaultdict(list)
    for r in rows:
        by_cve[(r["library"], r["cve"])].append(r)
    out = []
    for (lib, cve), group in sorted(by_cve.items()):
        profiles = {r["profile"] for r in group}
        if len(profiles) < 2:
            continue
        chosen = sorted({r["profile"] for r in group if r.get("profile_set")} or profiles)[0]
        for r in group:
            r["profile"] = chosen
        out.append(f"{cve} ({lib}): builds disagree on the profile ({', '.join(sorted(profiles))}); "
                   f"all shown as {chosen}")
    return out


def seed_kind(seed) -> str:
    """A seed's own kind: realworld for a provided app (`app.consumer`), else synthetic;
    transitive when `cve.location.transitive`, else direct."""
    return (("realworld" if is_provided_app(seed) else "synthetic") + "-"
            + ("transitive" if is_transitive(seed) else "direct"))


def load_rows(parts: list[tuple[str, Path, bool]], specs: dict[str, Path] | None = None) -> list[dict]:
    """One row per seed dir: built (metrics.json), failed in SYNTH (metrics.json, no
    seed.json) or crashed after SYNTH (seed.json, no metrics.json).

    A part's seeds take its KIND, unless they are of several kinds (a folder made by
    `vexds dataset merge`): then each seed takes its own (`seed_kind`), and its row is
    marked `kind_from_seed`."""
    rows = []
    for kind, ds, separate in parts:
        dirs = [d for d in sorted(p for p in ds.iterdir() if p.is_dir())
                if (d / "metrics.json").is_file() or (d / progstore.SEED_FILE).is_file()]
        own = {d: seed_kind(_seed(d, specs or {})) for d in dirs}
        mixed = len(set(own.values())) > 1
        if mixed:
            print(f"part {ds}: seeds of several kinds, each seed's kind is read from its seed "
                  f"(--part {kind}=... names no kind here)")
        for d in dirs:
            row = load_seed_row(d, own[d] if mixed else kind, separate, specs)
            if mixed:
                row["kind_from_seed"] = True
            rows.append(row)
    return rows


def synth_sources(dirs: list[Path]) -> dict[str, Path]:
    """seed_id -> its seed dir in one of the --synth-from datasets; a seed in two is an error."""
    out: dict[str, Path] = {}
    for ds in dirs:
        for d in sorted(p for p in ds.iterdir() if p.is_dir()):
            if not ((d / "metrics.json").is_file() or (d / progstore.SEED_FILE).is_file()):
                continue
            if d.name in out:
                raise SystemExit(f"--synth-from: {d.name} is in both {out[d.name].parent} and {ds}")
            out[d.name] = d
    return out


def take_synth_from(rows: list[dict], sources: dict[str, Path]) -> None:
    """Replace the SYNTH facts of every row with a seed dir in `sources` by that dir's. The
    outcome (admitted, crashed, forms, OBF, V_stat, N) stays the row's own: a rebuild that
    reused its app re-verified it."""
    for r in rows:
        src = sources.get(r["seed_id"])
        r.update(synth_facts(src) if src else {})
        r["synth_from"] = str(src.parent) if src else "part"


# ---- per-CVE tables ------------------------------------------------------------

def _vs(x: str) -> str:
    return {"path": r"\checkmark", "none": r"$\times$", "n/a": "n/a", "-": ""}[x]


def _tex(s: str) -> str:
    return s.replace("_", r"\_")


def _obf(kept, built, refused, planned, refused_col: bool) -> str:
    return "/".join(map(str, (kept, built, refused, planned) if refused_col else (kept, built, planned)))


def _cells(r: dict, app_col: bool, refused_col: bool = False) -> list[str]:
    # A build that crashed recorded no SYNTH facts: --, not zero. With --synth-from, the
    # build they come from is not always the one the labels come from.
    synth = not r.get("synth_crashed", r["crashed"])
    tries = (([str(r["apps"])] if app_col else []) + [str(r["pocs"])]) if synth else ["--"] * (2 if app_col else 1)
    spent = [f'{r["wall_min"]:.1f}', f'{r["cost_usd"]:.2f}'] if synth else ["--", "--"]
    if r["crashed"]:
        return tries + [r"\multicolumn{7}{c}{\emph{build crashed after admission}}"] + spent + [str(r["n"])]
    if not r["admitted"]:
        why = "rejected by the fixed release" if r["rejected_by"] == "fixed_run" else "no affected sample"
        body = [r"\multicolumn{7}{c}{\emph{" + why + "}}"]
    else:
        body = [_flagged(MARK[r["forms"][k]], r.get("flags", {}).get(k)) for _, k in FORMS] + \
               [_obf(r["obf_kept"], r["obf_tried"], r.get("obf_refused", 0), r["obf_planned"], refused_col),
                _vs(r["pysa"]), _vs(r["codeql"])]
    return tries + body + spent + [str(r["n"])]


def _flagged(mark: str, note: str | None) -> str:
    """A cell whose label is known (or, with a trailing ?, likely) to be wrong: in red."""
    if not note:
        return mark
    return r"\textcolor{red}{" + mark + ("?" if note.endswith("?") else "") + "}"


def _flag_caption(rows: list[dict]) -> str:
    notes = sorted({n.replace("#", r"\#") for r in rows for n in (r.get("flags") or {}).values()})
    if not notes:
        return ""
    sure = sorted({n for n in notes if not n.endswith("?")})
    likely = sorted({n.rstrip("?") for n in notes if n.endswith("?")})
    text = r" \textcolor{red}{Red: the label is wrong and is being corrected (" + "; ".join(sure) + ")"
    if likely:
        text += r"; red with ?: the same cause, not checked (" + "; ".join(likely) + ")"
    return text + ".}"


def _key(refused_col: bool) -> str:
    obf = (r"\textsc{obf}: obfuscated variants that keep the label / variants built / refused / planned "
           r"(two obfuscators per admitted sample; an obfuscator with nothing to rewrite builds none; a refused "
           r"variant failed the rename-back check or did not run, and is kept in $D_{\text{rej}}$, not as a sample). "
           if refused_col else
           r"\textsc{obf}: obfuscated variants that keep the label / variants built / planned (two obfuscators "
           r"per admitted sample; an obfuscator with nothing to rewrite builds none). ")
    return KEY.replace("<OBF>", obf)


KEY = (r"\checkmark~admitted; $\times$~built, then rejected ($V$ rejected it; the rejected candidate "
       r"stays \textsf{under\_investigation}); --~the mutation does not apply to the program; $\circ$~skipped by "
       r"the seed. \emph{PoC} (and \emph{Consumer}): programs \textsc{synth} wrote until the first admission or "
       r"the end of the budget. <OBF>"
       r"$V_{\text{stat}}$: path found by each engine on the \textsf{affected} sample (n/a: the engine gave "
       r"no verdict). \emph{Time}: wall clock for the whole seed. \emph{Cost}: \textsc{synth} LLM calls.")


def _synth_caption(rows: list[dict], cols: str) -> str:
    """One sentence when some rows took their SYNTH facts from --synth-from."""
    if not any(r.get("synth_from", "part") != "part" for r in rows):
        return ""
    return " " + cols + r" come from the earlier build the consumers and PoCs were reused from."


def _totals(rows: list[dict], lead: list[str], app_col: bool, refused_col: bool = False) -> str:
    adm = [r for r in rows if r["admitted"]]
    cells = lead + ([str(sum(r["apps"] for r in rows))] if app_col else []) + \
        [str(sum(r["pocs"] for r in rows))] + \
        [str(sum(r["forms"][k] == "yes" for r in adm)) for _, k in FORMS] + \
        [_obf(*(sum(r.get(k, 0) for r in rows) for k in ("obf_kept", "obf_tried", "obf_refused", "obf_planned")),
              refused_col), "", "",
         f'{sum(r["wall_min"] for r in rows):.0f}', f'{sum(r["cost_usd"] for r in rows):.2f}',
         str(sum(r["n"] for r in rows))]
    return "    " + " & ".join(cells) + r" \\"


def per_cve_synthetic(rows: list[dict]) -> str:
    syn = [r for r in rows if r["kind"].startswith("synthetic")]
    by_cve = defaultdict(list)
    for r in syn:
        by_cve[(r["profile"], r["library"], r["cve"])].append(r)
    sep = any(r["separate"] for r in syn)
    rc = any(r.get("obf_refused") for r in syn)
    obf_head = "kept/built/refused/planned" if rc else "kept/built/planned"
    L = [r"% Generated by `vexds report paper`.",
         r"\begin{table*}[tbp]", r"  \centering", r"  \scriptsize", r"  \setlength{\tabcolsep}{3.2pt}",
         r"  \caption{Synthesized consumers, per CVE: one row per build, the library imported by the consumer "
         r"(direct) or through an intermediate package $M$ (transitive). " + _key(rc) +
         (r" $\dagger$~a transitive build from a separate run." if sep else "") +
         _synth_caption(syn, r"\emph{Consumer}, \emph{PoC}, \emph{Time} and \emph{Cost}") + _flag_caption(syn) + "}",
         r"  \label{tab:per-cve-synthetic}",
         r"  \begin{tabular}{@{}l l l rr cccc r cc rrr@{}}", r"    \toprule",
         r"    & & & \multicolumn{2}{c}{\textsc{synth}} & \multicolumn{4}{c}{\textsc{mut} "
         r"(\textsf{not\_affected})} & \textsc{obf} & \multicolumn{2}{c}{$V_{\text{stat}}$} & & & \\",
         r"    \cmidrule(lr){4-5}\cmidrule(lr){6-9}\cmidrule(lr){11-12}",
         r"    \textbf{Library} & \textbf{CVE} & \textbf{Build} & Consumer & PoC & CNP & VCNP & VCNIEP & VCCA & "
         + obf_head + r" & Pysa & CodeQL & Time (min) & Cost (\$) & $N$ \\", r"    \midrule"]
    for prof in PROFILES:
        keys = sorted(k for k in by_cve if k[0] == prof)
        if not keys:
            continue
        L.append(r"    \multicolumn{15}{@{}l}{\emph{\textsf{" + prof.replace("_", r"\vbu ") + "}} (" +
                 str(len(keys)) + r" CVEs)}\\")
        for k in keys:
            group = sorted(by_cve[k], key=lambda r: (r["build"], r["separate"]))
            for i, r in enumerate(group):
                lead = [r"\texttt{" + _tex(r["library"]) + "}" if i == 0 else "", r["cve"] if i == 0 else "",
                        r["build"] + (r"$^{\dagger}$" if r["separate"] else "")]
                L.append("    " + " & ".join(lead + _cells(r, True, rc)) + r" \\")
        L.append(r"    \midrule")
    L[-1] = r"    \midrule[\heavyrulewidth]"
    L.append(_totals(syn, [r"\textbf{Total}", "", f"{len(syn)} builds"], True, rc))
    L += [r"    \bottomrule", r"  \end{tabular}", r"\end{table*}", ""]
    return "\n".join(L)


def per_cve_realworld(rows: list[dict], anonymize: dict[str, str]) -> str:
    real = [r for r in rows if r["kind"].startswith("realworld")]
    by_cve = defaultdict(list)
    for r in real:
        by_cve[(r["cve"], r["library"])].append(r)
    rc = any(r.get("obf_refused") for r in real)
    obf_head = "kept/built/refused/planned" if rc else "kept/built/planned"
    L = [r"% Generated by `vexds report paper`." +
         (" Anonymized: " + ", ".join(sorted(anonymize.values())) + "." if anonymize else ""),
         r"\begin{table*}[tbp]", r"  \centering", r"  \scriptsize", r"  \setlength{\tabcolsep}{2.2pt}",
         r"  \caption{Real-world consumers, per CVE. The consumer is given, so \textsc{synth} writes only the PoC." +
         (r" Consumers that are live and unpatched are not named." if anonymize else "") + " " + _key(rc) +
         _synth_caption(real, r"\emph{PoC}, \emph{Time} and \emph{Cost}") + _flag_caption(real) + "}",
         r"  \label{tab:per-cve-realworld}",
         r"  \begin{tabular}{@{}l l l r cccc r cc rrr@{}}", r"    \toprule",
         r"    & & & \textsc{synth} & \multicolumn{4}{c}{\textsc{mut} (\textsf{not\_affected})} & "
         r"\textsc{obf} & \multicolumn{2}{c}{$V_{\text{stat}}$} & & & \\",
         r"    \cmidrule(lr){5-8}\cmidrule(lr){10-11}",
         r"    \textbf{CVE (library)} & \textbf{Consumer} & \textbf{Build} & PoC & CNP & VCNP & VCNIEP & VCCA & "
         + obf_head + r" & Pysa & CodeQL & Time (min) & Cost (\$) & $N$ \\", r"    \midrule"]
    for (cve, lib), group in sorted(by_cve.items()):
        for i, r in enumerate(sorted(group, key=lambda r: (r["build"], r["seed_id"]))):
            name = anonymize.get(r["seed_id"]) or r"\texttt{" + _tex(app_name(r["seed_id"])) + "}"
            lead = [f"{cve} (\\texttt{{{_tex(lib)}}})" if i == 0 else "", name, r["build"]]
            L.append("    " + " & ".join(lead + _cells(r, False, rc)) + r" \\")
        L.append(r"    \midrule")
    L[-1] = r"    \midrule[\heavyrulewidth]"
    L.append(_totals(real, [r"\textbf{Total}", f"{len(real)} consumers", ""], False, rc))
    L += [r"    \bottomrule", r"  \end{tabular}", r"\end{table*}", ""]
    return "\n".join(L)


# ---- Sankey: planned samples -> outcome -> obfuscated variants ---------------------

LOSSES = ["disagreement", "not applicable", "skipped by the seed", "no affected sample", "build crashed"]
_OUTCOME = {"yes": None, "rejected": "disagreement", "refused": "not applicable", "skip": "skipped by the seed"}
# The text a loss node shows; the key stays the data name (numbers.json, colour cdisagreement).
SHOWN = {"disagreement": "rejected"}
# Checked with the dataviz palette validator (light surface): every check passes; the
# orange is under 3:1 against the surface, so every node carries a direct label.
COLORS = {"affected": "D6604D", "CNP": "8C6BB1", "VCNP": "1B9E77", "VCNIEP": "2F5FB3", "VCCA": "E1963C",
          "disagreement": "6E6E6E", "not applicable": "A3A3A3", "skipped by the seed": "C4C4C4",
          "no affected sample": "8A8A8A", "build crashed": "5A5A5A"}


def sankey_flows(rows: list[dict], group_of) -> dict:
    """Every seed plans five candidates: affected, and one per built form."""
    flows, groups = Counter(), Counter()
    kept, broken = Counter(), Counter()
    for r in rows:
        g = group_of(r)
        groups[g] += 1
        if not r["admitted"]:
            flows[(g, "build crashed" if r["crashed"] else "no affected sample")] += 1 + len(FORMS)
            continue
        flows[(g, "affected")] += 1
        for _, k in FORMS:
            flows[(g, _OUTCOME[r["forms"][k]] or k)] += 1
        kept.update(r["obf_kept_by_label"])
        broken.update(r["obf_broken_by_label"])
    return {"flows": flows, "seeds": groups, "kept": kept, "broken": broken}


def _band(x1, t1, b1, x2, t2, b2, color) -> str:
    xm = (x1 + x2) / 2
    return (f"  \\fill[band,fill=c{color}] ({x1:.3f},{t1:.3f}) .. controls ({xm:.3f},{t1:.3f}) and "
            f"({xm:.3f},{t2:.3f}) .. ({x2:.3f},{t2:.3f}) -- ({x2:.3f},{b2:.3f}) .. controls "
            f"({xm:.3f},{b2:.3f}) and ({xm:.3f},{b1:.3f}) .. ({x1:.3f},{b1:.3f}) -- cycle;")


def sankey_tikz(sk: dict, groups: list[str], what: str, label: str) -> str:
    U, GAP, XL, XM, XR, W = 0.045, 0.30, 0.0, 6.0, 12.0, 0.3
    flows, kept, broken = sk["flows"], sk["kept"], sk["broken"]
    groups = [g for g in groups if sk["seeds"][g]]
    cname = {k: k.replace(" ", "") for k in COLORS}
    src_n = {g: sum(v for (a, _), v in flows.items() if a == g) for g in groups}
    mids = [m for m in LABELS + LOSSES if any(b == m for (_, b) in flows)]
    mid_n = {m: sum(v for (_, b), v in flows.items() if b == m) for m in mids}
    labels = [m for m in LABELS if m in mid_n]
    n_kept, n_broken = sum(kept.values()), sum(broken.values())

    def stack(names, size, gap_before=None):
        pos, y = {}, 0.0
        for n in names:
            if n == gap_before:
                y -= GAP
            h = size(n) * U
            pos[n] = [y, y - h]
            y -= h + GAP
        return pos

    left = stack(groups, src_n.get)
    first_loss = next((m for m in mids if m in LOSSES), None)
    mid = stack(mids, mid_n.get, gap_before=first_loss)
    right, y = {}, 0.0
    for n in labels:                                   # the kept variants: one block
        right[n] = [y, y - kept[n] * U]
        y -= kept[n] * U
    if n_broken:
        right["broken"] = [y - GAP, y - GAP - n_broken * U]
    for col in (left, mid, right):                     # centre each column
        if not col:                                    # no kept variant: every build failed
            continue
        lo = min(v[1] for v in col.values())
        for v in col.values():
            v[0] -= lo / 2
            v[1] -= lo / 2

    L = [r"% Generated by `vexds report paper`. Band width is proportional to candidate count.",
         r"\begin{figure*}[t]", r"\centering", r"\resizebox{\linewidth}{!}{%", r"\begin{tikzpicture}[",
         r"  band/.style={opacity=0.55, draw=none},",
         r"  nodebox/.style={fill=black!22, draw=black!45, line width=0.3pt},",
         r"  lbl/.style={font=\scriptsize, fill=white, fill opacity=0.85, text opacity=1, inner sep=1.5pt, "
         r"rounded corners=1pt}]"]
    L += [f"  \\definecolor{{c{cname[k]}}}{{HTML}}{{{v}}}" for k, v in COLORS.items()]
    s_off = {g: left[g][0] for g in groups}
    m_off = {m: mid[m][0] for m in mids}
    for g in groups:
        for m in mids:
            h = flows.get((g, m), 0) * U
            if h:
                L.append(_band(XL + W, s_off[g], s_off[g] - h, XM, m_off[m], m_off[m] - h, cname[m]))
                s_off[g] -= h
                m_off[m] -= h
    rb = right.get("broken", [0, 0])[0]
    for m in labels:
        top, bot = mid[m]
        tot = kept[m] + broken[m]
        if not tot:
            continue
        split = top - (top - bot) * kept[m] / tot
        if kept[m]:
            L.append(_band(XM + W, top, split, XR, right[m][0], right[m][1], cname[m]))
        if broken[m]:
            h = broken[m] * U
            L.append(_band(XM + W, split, bot, XR, rb, rb - h, cname[m]))
            rb -= h
    for g in groups:
        L.append(f"  \\fill[nodebox] ({XL},{left[g][0]:.3f}) rectangle ({XL + W},{left[g][1]:.3f});")
        L.append(f"  \\node[left,align=right,font=\\footnotesize] at ({XL - 0.1},{sum(left[g]) / 2:.3f}) "
                 f"{{\\textbf{{{g}}}\\\\\\scriptsize {sk['seeds'][g]} seeds, {src_n[g]} planned}};")
    for m in mids:
        L.append(f"  \\fill[c{cname[m]},draw=black!45,line width=0.3pt] ({XM},{mid[m][0]:.3f}) rectangle "
                 f"({XM + W},{mid[m][1]:.3f});")
        text = (r"\textsf{" + m + "}" if m in LABELS else SHOWN.get(m, m)) + f" (${mid_n[m]}$)"
        L.append(f"  \\node[right,lbl] at ({XM + W + 0.1},{sum(mid[m]) / 2:.3f}) {{{text}}};")
    for n in labels:
        if kept[n]:
            L.append(f"  \\fill[c{cname[n]},draw=black!45,line width=0.3pt] ({XR},{right[n][0]:.3f}) "
                     f"rectangle ({XR + W},{right[n][1]:.3f});")
    if labels:
        kmid = (right[labels[0]][0] + right[labels[-1]][1]) / 2
        L.append(f"  \\node[right,align=left,font=\\footnotesize] at ({XR + W + 0.15},{kmid:.3f}) "
                 f"{{\\textbf{{{n_kept} obfuscated}}\\\\variants keep\\\\the label}};")
    if n_broken:
        L.append(f"  \\fill[nodebox] ({XR},{right['broken'][0]:.3f}) rectangle ({XR + W},{right['broken'][1]:.3f});")
        L.append(f"  \\node[right,font=\\scriptsize] at ({XR + W + 0.15},{sum(right['broken']) / 2:.3f}) "
                 f"{{{n_broken} do not keep it (rejected)}};")
    top = max(v[0] for col in (left, mid, right) for v in col.values()) + 0.45
    n_plan, n_adm = sum(src_n.values()), sum(mid_n[m] for m in labels)
    L += [f"  \\node[font=\\footnotesize\\bfseries] at ({XL + W / 2},{top:.3f}) {{{n_plan} planned}};",
          f"  \\node[font=\\footnotesize\\bfseries] at ({XM + W / 2},{top:.3f}) {{{n_adm} admitted}};",
          f"  \\node[font=\\footnotesize\\bfseries] at ({XR + W / 2},{top:.3f}) {{{n_kept + n_broken} variants}};",
          f"  \\node[font=\\scriptsize\\itshape] at ({(XL + XM) / 2 + W / 2},{top:.3f}) "
          r"{\textsc{synth}+\textsc{mut}};",
          f"  \\node[font=\\scriptsize\\itshape] at ({(XM + XR) / 2 + W / 2},{top:.3f}) {{\\textsc{{obf}}}};",
          r"\end{tikzpicture}}",
          f"\\caption{{Dataset flow, {what}. Every seed plans five candidates: one "
          r"\textsf{affected} from \textsc{synth} and one \textsf{not\_affected} mutant per built "
          f"justification (${n_plan}$ for ${sum(sk['seeds'][g] for g in groups)}$ seeds); ${n_adm}$ are "
          r"admitted. The others are rejected by $V$, or lost to a mutation that does not apply to the "
          r"program, a form the seed skips, a seed with no admitted \textsf{affected} program, or a build "
          r"that stopped after admitting it. Each admitted "
          r"sample is then obfuscated. Band width is proportional to candidate count.}",
          f"\\label{{{label}}}", r"\end{figure*}", ""]
    return "\n".join(L)


# ---- SYNTH failure causes ------------------------------------------------------------

def failures_table(rows: list[dict]) -> tuple[str, dict]:
    kinds = [k for k in KINDS if any(r["kind"] == k for r in rows)]
    tally = {k: Counter() for k in kinds}
    for r in rows:
        tally[r["kind"]].update(r["rejection_causes"])
    title = {"synthetic-direct": "Syn.\\ direct", "synthetic-transitive": "Syn.\\ trans.",
             "realworld-direct": "Real direct", "realworld-transitive": "Real trans."}
    L = [r"% Generated by `vexds report paper` from the D_rej attempts' rej_cause.",
         r"\begin{table}[tbp]", r"  \centering", r"  \small", r"  \setlength{\tabcolsep}{4pt}",
         r"  \caption{Why \textsc{synth} attempts were rejected: the first deciding check that failed, per "
         r"attempt (one consumer and one PoC). The checks are taken in the order listed. On a real-world consumer "
         r"$V_{\text{stat}}$ is advisory and never rejects. An attack that stops inside the consumer "
         r"blames the PoC when no effect appeared, the consumer when one did." + _synth_caption(rows, "The attempts") + "}",
         r"  \label{tab:synth-failures}",
         r"  \begin{tabular}{@{}l l " + "r" * (len(kinds) + 1) + "@{}}", r"    \toprule",
         "    " + " & ".join([r"\textbf{Cause}", r"\textbf{Blamed on}", *(title[k] for k in kinds), "Total"]) +
         r" \\",
         r"    \midrule"]

    def line(text, blame, counts):                   # one cell per column, whatever the kinds
        return "    " + " & ".join([text, blame, *map(str, counts), str(sum(counts))]) + r" \\"

    for cause, blame, text in CAUSES:
        counts = [tally[k][cause] for k in kinds]
        if sum(counts):
            L.append(line(text, blame, counts))
    L.append(r"    \midrule")
    L.append(line(r"\textbf{Rejected attempts}", "", [sum(tally[k].values()) for k in kinds]))
    L.append(line("All attempts", "", [sum(r["pocs"] for r in rows if r["kind"] == k) for k in kinds]))
    L.append(line("Seeds with no sample", "",
                  [sum(1 for r in rows if r["kind"] == k and not r["admitted"] and not r["crashed"]) for k in kinds]))
    # A build that crashed recorded no attempt: counted where the SYNTH facts come from.
    crashed = [sum(1 for r in rows if r["kind"] == k and r.get("synth_crashed", r["crashed"])) for k in kinds]
    if sum(crashed):
        L.append(line("Builds that crashed after admission", "", crashed))
    L += [r"    \bottomrule", r"  \end{tabular}", r"\end{table}", ""]
    return "\n".join(L), {k: dict(v) for k, v in tally.items()}


# ---- fixed run ------------------------------------------------------------------------

def fixed_runs(rows: list[dict]) -> dict:
    """The parents that reached the fixed run (SYNTH admitted them), overall and per kind
    (`gate.fixed_run_summary`): how many showed no effect, the effect, or had no
    fixed-version reading, with each one's reason. Recorded only since #186; in a build
    made before, the effect rejected the parent."""
    def summary(sel):
        return fixed_run_summary([(r["seed_id"], r.get("fixed_run"), r.get("fixed_run_reason"))
                                  for r in sel])
    out = summary(rows)
    out["by_kind"] = {k: summary([r for r in rows if r["kind"] == k])
                      for k in KINDS if any(r["kind"] == k and r.get("fixed_run") for r in rows)}
    # What each fixed image installed: the release, or `git+<repo>@<hash>` for a fix commit.
    out["installed"] = {r["seed_id"]: r["fixed_run_installed"] for r in sorted(rows, key=lambda r: r["seed_id"])
                        if r.get("fixed_run_installed")}
    out["from_commit"] = sorted(s for s, v in out["installed"].items() if v.startswith("git+"))
    return out


def fixed_run_line(fr: dict) -> str:
    """One line for stdout, e.g. `7 of 39 parents that reached the fixed run had no
    fixed-version reading (no fixed version: 7); 0 with the effect`."""
    why = ", ".join(f"{k}: {n}" for k, n in fr["by_reason"].items())
    commits = len(fr.get("from_commit") or [])
    return (f"{fr['no_fixed_run']} of {fr['checked']} parents that reached the fixed run had no "
            f"fixed-version reading" + (f" ({why})" if why else "")
            + f"; {fr['fires']} with the effect"
            + (f"; {commits} fixed run(s) installed a fix commit" if commits else ""))


# ---- checks ---------------------------------------------------------------------------

def consistency(rows: list[dict]) -> list[str]:
    """Disagreements between counts that should match, one line each (empty: all match)."""
    out = []
    for r in rows:
        if r["crashed"]:
            out.append(f"{r['seed_id']}: the build stopped after SYNTH (no metrics.json); shown as crashed")
            continue
        if len(r["rejection_causes"]) != r["failed_attempts"]:
            out.append(f"{r['seed_id']}: {r['failed_attempts']} failed attempts in metrics.json, "
                       f"{len(r['rejection_causes'])} D_rej/synth.attempt-* records")
        # A variant that does not keep its label is a disagreement too: count it once.
        labelled = sum(r["labels"].values())
        canonical_dis = r["disagreements"] - (r["obf_tried"] - r["obf_kept"])
        if r["admitted"] and labelled + r["obf_tried"] + canonical_dis != r["n"]:
            out.append(f"{r['seed_id']}: {labelled} labelled + {r['obf_tried']} variants + "
                       f"{canonical_dis} canonical disagreements != N {r['n']}")
    return out


# ---- main -----------------------------------------------------------------------------

def _kv(text: str) -> tuple[str, str]:
    k, sep, v = text.partition("=")
    if not sep or not k or not v:
        raise argparse.ArgumentTypeError(f"expected NAME=VALUE, got {text!r}")
    return k, v


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--part", type=_kv, action="append", default=[], metavar="KIND=DATASET",
                    help=f"a built dataset dir; KIND is one of {', '.join(KINDS)}")
    ap.add_argument("--separate", type=_kv, action="append", default=[], metavar="KIND=DATASET",
                    help="like --part, from a separate run: its rows are marked with a dagger")
    ap.add_argument("--anonymize", type=_kv, action="append", default=[], metavar="SEED_ID=LABEL",
                    help="name a real app by LABEL instead of its seed id. A seed marked "
                         "`app.disclosure: pending` is shown as its `app.alias` without this flag; "
                         "the flag wins over the alias")
    ap.add_argument("--flag", type=_kv, action="append", default=[], metavar="SEED_ID:FORM=NOTE",
                    help="mark a form's cell in red: its label is wrong (NOTE, e.g. the issue); a NOTE "
                         "ending in ? marks a likely case not checked")
    ap.add_argument("--synth-from", type=Path, action="append", default=[], metavar="DATASET",
                    help="take the SYNTH facts (Consumer, PoC, Time, Cost, rejected attempts) of every seed with a dir "
                         "in DATASET from that dir: the build a `vexds build --reuse-app` reused the app from")
    ap.add_argument("--seeds", type=Path, action="append", default=[], metavar="DIR",
                    help="seed spec dir(s) for seeds whose build stored no seed.json, and where "
                         "`app.disclosure` is read (default: every datasets/*/spec/seeds of the repo)")
    ap.add_argument("--no-complexity", action="store_true", help="skip the complexity table (slow on big apps)")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)

    parts = [(k, Path(d), False) for k, d in args.part] + [(k, Path(d), True) for k, d in args.separate]
    bad = [k for k, _, _ in parts if k not in KINDS]
    if bad or not parts:
        ap.error(f"KIND must be one of {', '.join(KINDS)} (got {bad or 'no --part'})")
    specs = spec_seeds(args.seeds or sorted((REPO_ROOT / "datasets").glob("*/spec/seeds")))
    rows = load_rows(parts, specs)
    anonymize = anonymized(rows, dict(args.anonymize))
    if args.synth_from:
        take_synth_from(rows, synth_sources(args.synth_from))
    by_id = {r["seed_id"]: r for r in rows}
    for target, note in args.flag:
        seed_id, _, form = target.partition(":")
        if seed_id not in by_id or form not in dict((k, k) for _, k in FORMS):
            ap.error(f"--flag {target}: no such seed, or FORM is not one of {', '.join(k for _, k in FORMS)}")
        by_id[seed_id].setdefault("flags", {})[form] = note
    checks = one_profile_per_cve(rows)
    # Everything is written to a temp dir next to --out and moved in at the end: a run that
    # fails leaves no .tex behind without its numbers.json.
    args.out.parent.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix=f".{args.out.name}-", dir=args.out.parent))
    try:
        written, checks = _write(out, rows, parts, anonymize, args.no_complexity, checks, args.synth_from)
        args.out.mkdir(exist_ok=True)
        for f in written:
            (out / f).replace(args.out / f)
    finally:
        shutil.rmtree(out, ignore_errors=True)
    print(f"wrote {', '.join(written)} to {args.out}")
    print(f"fixed run: {fixed_run_line(fixed_runs(rows))} (numbers.json `fixed_run`)")
    for line in checks:
        print(f"CHECK: {line}")


def _write(out: Path, rows: list[dict], parts, anonymize: dict[str, str], no_complexity: bool,
           checks: list[str], synth_from: list[Path] = ()) -> tuple[list[str], list[str]]:
    """Every output file into `out`: (the file names, the consistency lines)."""
    numbers: dict = {"parts": [[k, str(d), s] for k, d, s in parts], "seeds": rows}
    if synth_from:
        numbers["synth_from"] = [str(d) for d in synth_from]

    if any(r["kind"].startswith("synthetic") for r in rows):
        (out / "per-cve-synthetic.tex").write_text(per_cve_synthetic(rows))
    if any(r["kind"].startswith("realworld") for r in rows):
        (out / "per-cve-realworld.tex").write_text(per_cve_realworld(rows, anonymize))

    figures = [("sankey-synthetic-direct", ["synthetic-direct"], lambda r: r["profile"].replace("_", " "),
                [p.replace("_", " ") for p in PROFILES], "synthesized consumers, direct import"),
               ("sankey-synthetic-transitive", ["synthetic-transitive"], lambda r: r["profile"].replace("_", " "),
                [p.replace("_", " ") for p in PROFILES], "synthesized consumers, transitive"),
               ("sankey-realworld", ["realworld-direct", "realworld-transitive"],
                lambda r: "direct" if r["build"] == "direct" else "transitive", ["direct", "transitive"],
                "real-world consumers")]
    numbers["sankey"] = {}
    for name, kinds, group_of, groups, what in figures:
        sel = [r for r in rows if r["kind"] in kinds]
        if not sel:
            continue
        sk = sankey_flows(sel, group_of)
        (out / f"{name}.tex").write_text(sankey_tikz(sk, groups, what, f"fig:{name}"))
        numbers["sankey"][name] = {"flows": [[a, b, n] for (a, b), n in sorted(sk["flows"].items())],
                                   "seeds": dict(sk["seeds"]), "variants_kept": dict(sk["kept"]),
                                   "variants_broken": dict(sk["broken"])}

    tex, tally = failures_table(rows)
    (out / "synth-failures.tex").write_text(tex)
    numbers["synth_failures"] = tally

    if not no_complexity:
        # One program per seed with a sample: a build that crashed keeps synth/ but has none.
        only = {r["seed_id"] for r in rows if r["n"]}
        cx = []
        for k, d, _ in parts:      # part by part: the same seed in a one-kind part keeps its KIND
            own = {r["seed_id"]: r["kind"] for r in rows if r.get("kind_from_seed") and r["run"] == str(d)}
            for c in realism.measure_parts([(k, d)], only):   # a seed of a mixed part: its own kind
                c["kind"] = own.get(c["seed"], c["kind"])
                cx.append(c)
        if cx:                                       # no program with a sample: no table
            (out / "complexity.tex").write_text(realism.table(cx, "vexds report paper"))
        numbers["complexity"] = cx

    numbers["fixed_run"] = fixed_runs(rows)

    numbers["consistency"] = checks + consistency(rows)
    (out / "numbers.json").write_text(json.dumps(numbers, indent=1, default=str))
    return sorted(p.name for p in out.iterdir()), numbers["consistency"]


if __name__ == "__main__":
    main()
