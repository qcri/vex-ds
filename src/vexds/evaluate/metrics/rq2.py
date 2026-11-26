#!/usr/bin/env python3
r"""RQ2 metrics — score a VEX generator's stored verdicts. (Formerly table6.py,
named for the draft's table number; renamed so the RQ -> script mapping is
discoverable. The JSON key "table6" is kept for artifact compatibility.)

Pure DB read over the `generator_verdicts` table (written by run_rq2.py). Emits
the justification confusion matrix and the RQ2 metrics:

  * Table 6 : rows = ground-truth labels present in D (affected + the CISA
              justifications that occur), cols = the CISA five + 'Off' (out-of-vocab).
  * FNR     = strict FNR, the DANGEROUS miss: among truth-affected samples, the
              fraction NOT predicted affected, i.e. pred not_affected (any
              justification) OR no status (mapped_status 'Off', an abstention)
              -- an abstention counts as a miss.
  * FNR (lenient) = the same with abstentions dropped: among truth-affected
              samples whose answer has a status (mapped_status != 'Off'), the
              fraction predicted not_affected: #(not_affected) / #(status not
              Off). Only abstentions leave the denominator: a not_affected
              answer with an invalid or out-of-vocab justification (justification
              'Off', e.g. osv-scanner not_in_db) is a confident wrong answer and
              stays a miss in both FNRs. The split behind both (n truth-affected,
              # pred not_affected, # no status) is emitted; its no-status count
              can be smaller than Table 6's Off column, which also counts
              not_affected answers with an Off justification.
  * FPR     = P(pred affected     | truth not_affected).
    FNR and FPR reported SEPARATELY (never one F1 -- the paper is explicit).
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

Usage:
    vexds report rq2 --dataset datasets/rq1_llm_synth_final
    vexds report rq2 --dataset datasets/rq1_llm_synth_final --both  # RQ3 scopes
    vexds report rq2 --dataset A --dataset B --both --out merged.rq3.json
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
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

    # FNR (lenient): abstentions (no status, mapped_status == 'Off') dropped from
    # the denominator. A not_affected call with an Off justification keeps its
    # status, so it stays a miss.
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
    # Compare resolved paths: dsA and /abs/dsA are the same DB, counted twice.
    # The given spellings stay as the output labels.
    if len({d.resolve() for d in datasets}) != len(datasets):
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


def check_disjoint_samples(datasets: list[Path], conns: list, spec) -> None:
    """Several datasets are one population only if no scored sample_id is in
    two of them (e.g. a part and a merged folder that contains it); otherwise
    its rows and pairs would be counted twice. A hard error, never a dedup."""
    seen: dict[str, Path] = {}
    for d, conn in zip(datasets, conns):
        for r in conn.execute(
                "SELECT DISTINCT sample_id FROM generator_verdicts "
                "WHERE generator=? AND generator_model=? AND nat_version=?",
                (spec.generator, spec.generator_model, spec.generator_version)):
            sid = r["sample_id"]
            if sid in seen:
                raise SystemExit(f"sample {sid} is scored in two datasets, {seen[sid]} "
                                 f"and {d}: the populations overlap")
            seen[sid] = d


def write_metrics(dataset, *, mode: str = "canonical",
                  out: Path | None = None, spec=None) -> Path:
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
    if len(datasets) > 1:
        check_disjoint_samples(datasets, conns, spec)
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
        for conn in conns:
            rows.extend(dbmod.generator_scored(
                conn, spec.generator, spec.generator_model, spec.generator_version,
                held_out=held_out))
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
                   "fraction NOT predicted affected (pred not_affected with any "
                   "justification, OR no status, i.e. mapped_status 'Off'); an "
                   "abstention counts as a miss.",
            "FNR_lenient": "among truth-affected samples whose answer has a status "
                           "(abstentions, mapped_status 'Off', dropped from the "
                           "denominator), the fraction predicted not_affected. A "
                           "not_affected answer with an invalid or out-of-vocab "
                           "justification (justification 'Off', e.g. osv-scanner "
                           "not_in_db) still counts as a miss.",
            "FNR_split": "pred_off = answers with no status (mapped_status 'Off'); "
                         "Table 6's Off column also counts not_affected answers with "
                         "an Off justification, so it can be larger; "
                         "n_truth_affected = pred affected + pred_not_affected + pred_off; "
                         "strict = (pred_not_affected + pred_off) / n_truth_affected, "
                         "lenient = pred_not_affected / (n_truth_affected - pred_off).",
            "FPR": "P(pred affected | truth not_affected).",
            "reporting": "FNR and FPR reported SEPARATELY (never one F1).",
            "RAWR": "right-answer-wrong-reason: among status-correct & truth-not_affected "
                    "samples, fraction with the wrong CISA justification.",
            "Off": "out-of-vocab: no status (mapped_status 'Off': NAT uncertain/UNKNOWN "
                   "or no parseable verdict) OR not_affected with no CISA justification "
                   "(justification 'Off'). n_off_out_of_vocab and Table 6's Off column "
                   "count both; COUNTED as a disagreement, never dropped (only "
                   "FNR_lenient drops answers with no status).",
            "n_excluded_unadmitted": "verdict rows whose ground truth is neither affected "
                                     "nor not_affected (under_investigation: the "
                                     "mutation was never admitted); left out of every "
                                     "metric of the scope, and of the paired flips.",
        },
        "cisa_mapping_file": "src/vexds/resources/cisa_mapping.json",
        "scopes": {},
    }

    for scope, rows in scopes.items():
        if not rows:
            metrics["scopes"][scope] = {"n": 0, "note": "no generator_verdicts stored for this scope"}
            print(f"\n[{scope}] no generator_verdicts stored -- run run_rq2.py first.")
            continue
        m = build_metrics(rows)
        metrics["scopes"][scope] = m
        render_table6(m, scope, label, spec)
        print(f"  status accuracy = {m['status_accuracy']['raw']} = "
              f"{m['status_accuracy']['value']}  Wilson95 {m['status_accuracy']['wilson95']}")
        print(f"  FNR (miss)      = {m['fnr']['raw']} = {m['fnr']['value']}  "
              f"Wilson95 {m['fnr']['wilson95']}  (strict: no status counts as a miss)")
        print(f"  FNR (lenient)   = {m['fnr_lenient']['raw']} = {m['fnr_lenient']['value']}  "
              f"Wilson95 {m['fnr_lenient']['wilson95']}  (no status dropped)")
        sp = m["fnr_split"]
        print(f"    truth-affected = {sp['n_truth_affected']}: "
              f"pred not_affected {sp['pred_not_affected']}, no status {sp['pred_off']}")
        print(f"  FPR             = {m['fpr']['raw']} = {m['fpr']['value']}  "
              f"Wilson95 {m['fpr']['wilson95']}")
        print(f"  RAWR            = {m['rawr']['raw']} = {m['rawr']['value']}  "
              f"Wilson95 {m['rawr']['wilson95']}")
        print(f"  Off(out-of-vocab) = {m['n_off_out_of_vocab']}/{m['n']}  "
              f"(no status or Off justification, all truths)")
        if m["n_excluded_unadmitted"]:
            print(f"  excluded (truth not affected/not_affected, unadmitted) = "
                  f"{m['n_excluded_unadmitted']}")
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
    args = ap.parse_args(argv)
    mode = "both" if args.both else ("held_out" if args.held_out else "canonical")
    write_metrics(args.dataset, mode=mode, out=args.out, spec=resolve_spec(args.generator))


if __name__ == "__main__":
    main()
