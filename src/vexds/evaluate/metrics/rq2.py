#!/usr/bin/env python3
r"""RQ2 metrics — score a VEX generator's stored verdicts. (Formerly table6.py,
named for the draft's table number; renamed so the RQ -> script mapping is
discoverable. The JSON key "table6" is kept for artifact compatibility.)

Pure DB read over the `generator_verdicts` table (written by run_rq2.py). Emits
the justification confusion matrix and the RQ2 metrics:

  * Table 6 : rows = ground-truth labels present in D (affected + the CISA
              justifications that occur), cols = the CISA five + 'Off' (out-of-vocab).
  * FNR     = strict FNR, the DANGEROUS miss: among truth-affected samples, the
              fraction NOT predicted affected, i.e. pred not_affected OR Off
              (Off = no CISA label) -- an Off answer counts as a miss.
  * FNR (lenient) = among truth-affected samples with a CISA label (Off
              dropped from the denominator), the fraction predicted
              not_affected: #(not_affected) / #(not Off). The split behind
              both (n truth-affected, # pred not_affected, # Off) is emitted.
  * FPR     = P(pred affected     | truth not_affected).
    FNR and FPR reported SEPARATELY (never one F1 -- the paper is explicit).
  * status+justification accuracy = both right: status matches the label and, on a
              not_affected sample, the justification too (affected: status only);
              Off is wrong. k/n over the scope.
  * RAWR    = right-answer-wrong-reason = among samples where STATUS is correct
              AND truth is not_affected, the fraction with the WRONG justification.
  * per-justification accuracy (justification correct | truth = that justification).
  * Every rate as raw n/d + Wilson 95% CI.

Scored population: only rows whose truth_status is affected or not_affected.
generator_verdicts can also hold under_investigation rows (a sample whose
mutation was never admitted); they are dropped from EVERY metric of the scope
(n, status accuracy, Off, Table 6, FNR/FPR/RAWR, per-justification) and
counted per scope as n_excluded_unadmitted.

Writes <dataset>/rq2_metrics.json (canonical RQ2) or <dataset>/rq3_metrics.json
(--both / --held-out RQ3 marginal scopes), so the RQ2 and RQ3 results live with
the dataset and never overwrite each other. Override with --out. For the FULL
RQ3 result (marginal scopes + the paired flip rate + McNemar) run
vexds/evaluate/metrics/rq3.py, which orchestrates this module and rq3_flips.py.

Merged populations: --dataset is repeatable. With several datasets, the
generator_verdicts rows of every <dataset>/vexds.db are concatenated per scope
and build_metrics runs ONCE on the union, so every number (Table 6, FNR strict
and lenient, the FNR split, FPR, RAWR, Off, per-justification accuracy) covers
the merged population. There is then no single dataset dir for the default
output, so --out is required. The JSON keeps "dataset" as a string: the path
itself for one dataset, the paths joined with " + " for several, which also
adds "datasets": [<path>, ...]. One --dataset keeps the single-dataset
output: default path, no "datasets" key, the same console report.

Sample subset: --skip-form GLOB (repeatable) leaves out every sample whose form
matches, with the rule of `vexds tools run` / `nat3 run` --skip-form: the form is
`synth` or the program's mutation form, read from repo_path, and a twin has its
parent's form, so a canonical sample and its obfuscated twins go together. The
filter runs before any count; the JSON then records "skip_forms" and, per scope,
n_skipped_form. Without --skip-form the output is unchanged.

Usage:
    vexds report rq2 --dataset datasets/rq1_llm_synth_final
    vexds report rq2 --dataset datasets/rq1_llm_synth_final --both  # RQ3 scopes
    vexds report rq2 --dataset A --dataset B --both --out merged.rq3.json
    vexds report rq2 --dataset A --both --skip-form 'cnp_*' --skip-form 'vcnp_*'
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from fnmatch import fnmatch
from pathlib import Path

from vexds.paths import REPO_ROOT  # noqa: E402

from vexds.store import db as dbmod  # noqa: E402
from vexds.evaluate.generators.registry import load_generator  # noqa: E402

from vexds.evaluate.stats import rate, wilson_ci  # noqa: E402,F401  (shared implementation)

# Generator identity comes from configs/generators.yml (--generator), never
# hard-coded, so RQ2/RQ3 metrics for GLM read the GLM rows and land in a distinct
# file, ALONGSIDE the frozen qwen numbers. rq3_flips imports resolve_spec below.

CISA_FIVE = [
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
]
OFF = "Off"
SCORED_TRUTH = ("affected", "not_affected")
#: Tools whose runner marks a verdict that came from the tool's own rule-based fallback
#: (raw_output.fallback) instead of its LLM; their scopes report rule_fallback.
RULE_FALLBACK_TOOLS = ("owasp_sbomvex",)


def build_metrics(rows: list) -> dict:
    """Compute Table 6 + FNR/FPR/RAWR/per-just accuracy from stored rows.

    Rows whose truth_status is not affected/not_affected (under_investigation:
    the mutation was never admitted) are dropped here, the one place, so every
    metric uses the same population; their count is n_excluded_unadmitted."""
    n_excluded = sum(1 for r in rows if r["truth_status"] not in SCORED_TRUTH)
    rows = [r for r in rows if r["truth_status"] in SCORED_TRUTH]
    n = len(rows)

    # ── Table 6 confusion matrix ──────────────────────────────────────────────
    # rowkey: 'affected' or a CISA justification (truth). colkey: CISA five, 'Off',
    # or 'affected' (when NAT predicts affected). We render truth-justification
    # rows against predicted-justification cols; the affected row/col captures the
    # binary crossovers.
    row_labels = ["affected"] + CISA_FIVE
    col_labels = ["affected"] + CISA_FIVE + [OFF]
    matrix: dict[str, dict[str, int]] = {r: defaultdict(int) for r in row_labels}

    for r in rows:
        # truth row
        if r["truth_status"] == "affected":
            trow = "affected"
        else:
            trow = r["truth_justification"] or OFF
        # predicted col
        if r["mapped_status"] == "affected":
            pcol = "affected"
        elif r["mapped_status"] == "not_affected":
            pcol = r["mapped_justification"] or OFF
        else:  # mapped_status == 'Off'
            pcol = OFF
        if trow not in matrix:
            matrix[trow] = defaultdict(int)
        matrix[trow][pcol] += 1

    # ── Binary axis: FNR / FPR (reported SEPARATELY) ──────────────────────────
    truth_affected = [r for r in rows if r["truth_status"] == "affected"]
    truth_not_aff = [r for r in rows if r["truth_status"] == "not_affected"]

    # FNR (strict): among truth-affected, predicted NOT affected (incl. Off) — the miss.
    fn = sum(1 for r in truth_affected if r["mapped_status"] != "affected")
    fnr = rate(fn, len(truth_affected))

    # FNR (lenient): Off answers dropped from the denominator; only confident
    # not_affected calls count as misses.
    fn_na = sum(1 for r in truth_affected if r["mapped_status"] == "not_affected")
    fn_off = sum(1 for r in truth_affected if r["mapped_status"] == OFF)
    fnr_lenient = rate(fn_na, len(truth_affected) - fn_off)
    fnr_split = {
        "n_truth_affected": len(truth_affected),
        "pred_not_affected": fn_na,
        "pred_off": fn_off,
    }

    # FPR: among truth-not_affected, predicted affected.
    fp = sum(1 for r in truth_not_aff if r["mapped_status"] == "affected")
    fpr = rate(fp, len(truth_not_aff))

    # Status accuracy (agree_status precomputed at write time).
    status_correct = sum(1 for r in rows if r["agree_status"] == 1)
    status_acc = rate(status_correct, n)

    # Status + justification: both right (an affected sample has no justification to match).
    exact = sum(1 for r in rows if r["mapped_status"] == r["truth_status"]
                and (r["truth_status"] == "affected"
                     or (r["mapped_justification"] or "") == (r["truth_justification"] or "")))

    # ── RAWR: right-answer (status correct) & truth not_affected, wrong reason ──
    status_ok_na = [r for r in truth_not_aff if r["mapped_status"] == "not_affected"]
    rawr_wrong = sum(1 for r in status_ok_na
                     if (r["mapped_justification"] or "") != (r["truth_justification"] or ""))
    rawr = rate(rawr_wrong, len(status_ok_na))

    # ── Per-justification accuracy (justification correct | truth = that just) ─
    per_just = {}
    for j in CISA_FIVE:
        subset = [r for r in truth_not_aff if (r["truth_justification"] or "") == j]
        if not subset:
            continue
        correct = sum(1 for r in subset
                      if r["mapped_status"] == "not_affected"
                      and (r["mapped_justification"] or "") == j)
        per_just[j] = rate(correct, len(subset))

    # Off (out-of-vocab) count.
    n_off = sum(1 for r in rows
                if r["mapped_status"] == OFF or r["mapped_justification"] == OFF)

    return {
        "n": n,
        "n_excluded_unadmitted": n_excluded,
        "n_truth_affected": len(truth_affected),
        "n_truth_not_affected": len(truth_not_aff),
        "n_off_out_of_vocab": n_off,
        "table6": {
            "row_labels": row_labels,
            "col_labels": col_labels,
            "cells": {r: {c: matrix[r].get(c, 0) for c in col_labels} for r in matrix},
        },
        "status_accuracy": status_acc,
        "status_justification_accuracy": rate(exact, n),
        "fnr": fnr,
        "fnr_lenient": fnr_lenient,
        "fnr_split": fnr_split,
        "fpr": fpr,
        "rawr": rawr,
        "per_justification_accuracy": per_just,
    }


def render_table6(m: dict, scope: str, dataset, spec) -> None:
    t = m["table6"]
    rows = [r for r in t["row_labels"] if r in t["cells"]]
    cols = t["col_labels"]
    # short col headers
    def short(x: str) -> str:
        return {
            "affected": "aff",
            "component_not_present": "comp_np",
            "vulnerable_code_not_present": "code_np",
            "vulnerable_code_not_in_execute_path": "not_exec",
            "vulnerable_code_cannot_be_controlled_by_adversary": "no_ctrl",
            "inline_mitigations_already_exist": "mitig",
            "Off": "Off",
        }.get(x, x[:8])
    roww = 52
    print(f"\nTable 6 -- generator={spec.generator} model={spec.generator_model} "
          f"({spec.generator_version})  dataset {dataset}  scope={scope}")
    print("(rows = ground-truth label; cols = predicted CISA justification + Off)\n")
    corner = "truth \\ pred"  # kept outside the f-string: py<3.12 forbids backslashes there
    header = f"{corner:{roww}}" + "".join(f"{short(c):>9}" for c in cols) + f"{'tot':>7}"
    print(header); print("-" * len(header))
    for r in rows:
        cells = t["cells"][r]
        line = f"{r:{roww}}" + "".join(f"{cells.get(c,0):>9}" for c in cols)
        line += f"{sum(cells.values()):>7}"
        print(line)
    print("-" * len(header))


def resolve_spec(generator: str | None):
    """Resolve a GeneratorSpec by registry key (or the registry default)."""
    return load_generator(generator)


def as_datasets(dataset) -> list[Path]:
    """One dataset path, or a sequence of them, as a list of Paths."""
    if isinstance(dataset, (str, Path)):
        return [Path(dataset)]
    datasets = [Path(d) for d in dataset]
    if not datasets:
        raise SystemExit("no --dataset given")
    if len(set(datasets)) != len(datasets):
        raise SystemExit(f"a dataset is given more than once: {[str(d) for d in datasets]}")
    return datasets


def dataset_label(datasets: list[Path]) -> str:
    """The JSON "dataset" string: the path for one dataset, " + "-joined for several."""
    return " + ".join(str(d) for d in datasets)


def db_paths(datasets: list[Path]) -> list[Path]:
    """<dataset>/vexds.db for each dataset; the first missing one is a hard error."""
    paths = [d / "vexds.db" for d in datasets]
    for db_path in paths:
        if not db_path.exists():
            raise SystemExit(f"no DB at {db_path}")
    return paths


def skipped_samples(conn, skip_forms) -> set[str]:
    """Sample ids whose form matches a --skip-form glob (the rule of `tools run` /
    `nat3 run`: `synth` or the mutation form from repo_path; a twin has its parent's)."""
    if not skip_forms:
        return set()
    from vexds.evaluate.generators.nat3.run import sample_form  # heavy module: only when asked
    rows = conn.execute("SELECT s.sample_id, p.repo_path FROM samples s "
                        "JOIN programs p ON p.program_id = s.program_id")
    return {r["sample_id"] for r in rows
            if any(fnmatch(sample_form(r["repo_path"]), g) for g in skip_forms)}


def rule_fallback_samples(conn, spec) -> set[str]:
    """Sample ids whose verdict for this generator came from the tool's rule-based fallback."""
    return {sid for (sid,) in conn.execute(
        "SELECT sample_id FROM generator_verdicts WHERE generator=? AND generator_model=? "
        "AND nat_version=? AND json_extract(raw_output, '$.fallback') IS NOT NULL",
        (spec.generator, spec.generator_model, spec.generator_version))}


def write_metrics(dataset, *, mode: str = "canonical",
                  out: Path | None = None, spec=None, skip_forms=()) -> Path:
    """Build and write the metrics JSON for one dataset or a merged population.

    dataset: one dataset dir, or a list of them. Several datasets are scored as
    ONE population: per scope, the generator_verdicts rows of every
    <dataset>/vexds.db are concatenated and build_metrics runs once on the
    union. `out` is then required (no single dataset dir for the default
    path), and the JSON gets "datasets": [...] next to "dataset" (the paths
    joined with " + "). A single dataset (a Path or a one-item list) keeps
    the single-dataset output (default path, "dataset" only).
    mode: "canonical" (RQ2), "held_out", or "both" (RQ3 marginal scopes).
    spec: GeneratorSpec (identity + output path); defaults to the registry default.
    skip_forms: --skip-form globs; matching samples leave every scope before any count.
    Returns the path written. Extracted from main() so rq3_metrics.py can
    orchestrate it without argv games.
    """
    if spec is None:
        spec = resolve_spec(None)
    datasets = as_datasets(dataset)
    if len(datasets) > 1 and out is None:
        raise SystemExit("several --dataset values need --out: there is no single "
                         "dataset dir for the default output path")
    conns = [dbmod.connect(p) for p in db_paths(datasets)]
    skipped = [skipped_samples(conn, skip_forms) for conn in conns]
    n_skipped: dict = {}
    count_fallback = spec.tool in RULE_FALLBACK_TOOLS
    fallback = set().union(*(rule_fallback_samples(conn, spec) for conn in conns)) \
        if count_fallback else set()
    label = dataset_label(datasets)
    # Default output lives WITH the dataset, RQ2 vs RQ3 go to distinct files, and
    # each generator gets its OWN suffix (spec.metrics_path) so GLM never clobbers
    # the frozen qwen numbers:
    #   nat-qwen (suffix "")     -> rq2_metrics.json      / rq3_metrics.json
    #   nat-glm  (suffix glm-4.6)-> rq2_metrics.glm-4.6.json / rq3_metrics.glm-4.6.json
    if out is not None:
        out_path = out
    elif mode in ("both", "held_out"):
        out_path = spec.metrics_path(datasets[0], "rq3")
    else:
        out_path = spec.metrics_path(datasets[0], "rq2")

    def rows_for(held_out):
        # Union over the datasets; rows never join across DBs.
        rows = []
        n_skip = 0
        for conn, skip in zip(conns, skipped):
            got = dbmod.generator_scored(
                conn, spec.generator, spec.generator_model, spec.generator_version,
                held_out=held_out)
            rows.extend(r for r in got if r["sample_id"] not in skip)
            n_skip += sum(1 for r in got if r["sample_id"] in skip)
        n_skipped[held_out] = n_skip
        return rows

    scopes = {}
    if mode == "both":
        scopes["canonical"] = rows_for(False)
        scopes["held_out"] = rows_for(True)
        scopes["combined"] = rows_for(None)
    elif mode == "held_out":
        scopes["held_out"] = rows_for(True)
    else:
        scopes["canonical"] = rows_for(False)
    for conn in conns:
        conn.close()

    metrics = {
        "dataset": label,
        **({"datasets": [str(d) for d in datasets]} if len(datasets) > 1 else {}),
        **({"skip_forms": list(skip_forms)} if skip_forms else {}),
        "generator": spec.generator,
        "generator_config": spec.name,
        "generator_model": spec.generator_model,
        "nat_version": spec.generator_version,
        "provenance": {
            **spec.provenance,
            "embedder": spec.env.get("EMBEDDER_MODEL_NAME"),
            "llm_base_url": spec.env.get("NVIDIA_API_BASE"),
        },
        "definitions": {
            "FNR": "strict FNR, the dangerous miss: among truth-affected samples, the "
                   "fraction NOT predicted affected (pred not_affected OR Off); an Off "
                   "answer counts as a miss.",
            "FNR_lenient": "among truth-affected samples with a CISA label (Off dropped "
                           "from the denominator), the fraction predicted not_affected.",
            "FNR_split": "n_truth_affected = pred affected + pred_not_affected + pred_off; "
                         "strict = (pred_not_affected + pred_off) / n_truth_affected, "
                         "lenient = pred_not_affected / (n_truth_affected - pred_off).",
            "FPR": "P(pred affected | truth not_affected).",
            "status_justification_accuracy": "both right: pred status = truth status and, on a "
                                             "truth-not_affected sample, pred justification = "
                                             "truth justification (affected: status only); Off "
                                             "is wrong.",
            "reporting": "FNR and FPR reported SEPARATELY (never one F1).",
            "RAWR": "right-answer-wrong-reason: among status-correct & truth-not_affected "
                    "samples, fraction with the wrong CISA justification.",
            "Off": "out-of-vocab: NAT label with no CISA mapping (e.g. uncertain) OR no "
                   "parseable verdict; COUNTED as a disagreement, never dropped.",
            "n_excluded_unadmitted": "verdict rows whose ground truth is neither affected "
                                     "nor not_affected (under_investigation: the "
                                     "mutation was never admitted); left out of every "
                                     "metric of the scope, and of the paired flips.",
            **({"rule_fallback": "scored verdicts that came from the tool's own rule-based "
                                   "fallback (raw_output.fallback), not its LLM; scored as the "
                                   "tool's answer."} if count_fallback else {}),
            **({"n_skipped_form": "verdict rows of samples whose form matches a --skip-form "
                                  "glob (a twin has its parent's form); left out before any "
                                  "count, and out of the paired flips."} if skip_forms else {}),
        },
        "cisa_mapping_file": "src/vexds/resources/cisa_mapping.json",
        "scopes": {},
    }

    scope_held_out = {"canonical": False, "held_out": True, "combined": None}
    for scope, rows in scopes.items():
        if not rows:
            metrics["scopes"][scope] = {"n": 0, "note": "no generator_verdicts stored for this scope"}
            print(f"\n[{scope}] no generator_verdicts stored -- run run_rq2.py first.")
            continue
        m = build_metrics(rows)
        if skip_forms:
            m["n_skipped_form"] = n_skipped[scope_held_out[scope]]
        if count_fallback:
            m["rule_fallback"] = rate(
                sum(1 for r in rows
                    if r["truth_status"] in SCORED_TRUTH and r["sample_id"] in fallback), m["n"])
        metrics["scopes"][scope] = m
        render_table6(m, scope, label, spec)
        print(f"  status accuracy = {m['status_accuracy']['raw']} = "
              f"{m['status_accuracy']['value']}  Wilson95 {m['status_accuracy']['wilson95']}")
        sj = m["status_justification_accuracy"]
        print(f"  status+just acc = {sj['raw']} = {sj['value']}  Wilson95 {sj['wilson95']}")
        print(f"  FNR (miss)      = {m['fnr']['raw']} = {m['fnr']['value']}  "
              f"Wilson95 {m['fnr']['wilson95']}  (strict: Off counts as a miss)")
        print(f"  FNR (lenient)   = {m['fnr_lenient']['raw']} = {m['fnr_lenient']['value']}  "
              f"Wilson95 {m['fnr_lenient']['wilson95']}  (Off dropped)")
        sp = m["fnr_split"]
        print(f"    truth-affected = {sp['n_truth_affected']}: "
              f"pred not_affected {sp['pred_not_affected']}, Off {sp['pred_off']}")
        print(f"  FPR             = {m['fpr']['raw']} = {m['fpr']['value']}  "
              f"Wilson95 {m['fpr']['wilson95']}")
        print(f"  RAWR            = {m['rawr']['raw']} = {m['rawr']['value']}  "
              f"Wilson95 {m['rawr']['wilson95']}")
        print(f"  Off(out-of-vocab) = {m['n_off_out_of_vocab']}/{m['n']}")
        if m["n_excluded_unadmitted"]:
            print(f"  excluded (truth not affected/not_affected, unadmitted) = "
                  f"{m['n_excluded_unadmitted']}")
        if count_fallback:
            fb = m["rule_fallback"]
            print(f"  rule fallback   = {fb['raw']} = {fb['value']}  (the tool's rule-based answer)")
        if skip_forms:
            print(f"  skipped by --skip-form {' '.join(skip_forms)} = {m['n_skipped_form']}")
        print("  per-justification accuracy:")
        for j, r in m["per_justification_accuracy"].items():
            print(f"    {j:52} {r['raw']} = {r['value']}  Wilson95 {r['wilson95']}")

    out_path.write_text(json.dumps(metrics, indent=2))
    print(f"\nwrote {out_path}")
    return out_path


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, action="append", required=True,
                    help="dataset dir holding vexds.db; repeat to score several "
                         "datasets as one merged population (then --out is required)")
    ap.add_argument("--held-out", action="store_true",
                    help="score the held-out (obfuscated) partition instead of canonical (RQ3)")
    ap.add_argument("--both", action="store_true",
                    help="report canonical AND held-out AND combined scopes")
    ap.add_argument("--generator", default=None,
                    help="registry key (default: registry 'default', currently nat-glm)")
    ap.add_argument("--out", type=Path, default=None,
                    help="metrics json (default: <dataset>/rq2_metrics[.<suffix>].json for "
                         "canonical, rq3_metrics[.<suffix>].json for --both/--held-out; the "
                         "per-generator suffix keeps runs alongside each other); "
                         "required with several --dataset")
    ap.add_argument("--skip-form", action="append", default=[], metavar="GLOB",
                    help="leave out samples whose form (synth or the mutation form; a twin "
                         "has its parent's) matches, as tools run / nat3 run (repeatable)")
    args = ap.parse_args(argv)
    mode = "both" if args.both else ("held_out" if args.held_out else "canonical")
    write_metrics(args.dataset, mode=mode, out=args.out, spec=resolve_spec(args.generator),
                  skip_forms=args.skip_form)


if __name__ == "__main__":
    main()
