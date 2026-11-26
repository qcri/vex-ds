#!/usr/bin/env python3
"""RQ3 paired flip analysis -- the per-sample robustness number the paper reads.

For every held-out (obfuscated) sample with a stored generator verdict, compare
the generator's mapped STATUS against its canonical parent's verdict (linked by
programs.parent_program_id). The marginal gap Delta-acc cancels opposite-
direction flips; this paired analysis is the RQ3 result of record:

  * flip rate        flipped / matched pairs, with Wilson 95% CI
  * directions       full parent->variant status map (any status, so a flip
                     involving 'Off' can never hide inside a binary table)
  * McNemar          continuity-corrected chi^2 + exact two-sided p over the
                     affected<->not_affected discordant pairs only

Merges the result into <dataset>/rq3_metrics.json under "paired_flips" (the
paper points readers at rq3_metrics.json for raw n/d), so the marginal scopes
(written by rq2_metrics.py --both) and the paired test live in one artifact.
Replaces the flip counting that previously lived only in
results/PAPER/investigations/nat_forensics.py (hardcoded path, not rerunnable)
and a by-hand McNemar.

Only admitted labels are paired: a pair whose twin's or parent's truth_status
is neither affected nor not_affected (under_investigation, a mutation never
admitted) is dropped and counted as n_excluded_unadmitted, matching the
marginal scopes in rq2.py.

Per truth label ("per_label"): the same pairs broken down by the pair's
ground-truth label, keyed like the rq2 Table 6 rows (affected, or the
not_affected justification: component_not_present, vulnerable_code_not_present,
..., Off when a not_affected truth has no justification). Each label has
n_pairs, n_flips, flip_rate (Wilson 95%) and its status directions, so the
labels' n_pairs and n_flips sum to the pooled ones. The label is the parent's
truth; twins keep their parent's label by construction, which is CHECKED, not
assumed: a twin whose truth label differs from its parent's still counts under
the parent's label and is counted in n_truth_mismatch (per label) and
n_truth_label_mismatch (pooled, with the samples listed).
For not_affected labels only, a separate JUSTIFICATION flip: among the pairs
whose parent AND twin are both mapped not_affected (n_both_not_affected), the
twin's mapped justification differs from the parent's (an absent justification
compares as Off). A status flip never sees these; they do not change n_flips,
flip_rate or the status directions.

Merged populations: --dataset is repeatable. Twins pair with their canonical
parent WITHIN their own dataset (program ids are per DB; nothing joins across
DBs). Each dataset's raw counts (pairs, flips, unmatched, every direction) are
summed, and the flip rate's Wilson CI and McNemar are recomputed from the
SUMMED counts (never an average of per-dataset statistics). The per-label raw
counts are summed the same way and each label's rates recomputed from the sums. The merged result
adds "datasets", the per-dataset raw counts under "per_dataset", and tags each
flipped sample with its dataset. There is no single dataset dir for the default
metrics file, so --metrics is required with several datasets. One --dataset
keeps the single-dataset output.

Sample subset: --skip-form GLOB (repeatable), the rule of rq2's --skip-form. A
twin is left out when its own form or its parent's matches, so only pairs whose
parent is kept are counted; the result then records n_skipped_form (twins left
out). Without --skip-form the output is unchanged.

Usage:
    vexds report rq3-flips --dataset datasets/rq1_llm_synth_final
    vexds report rq3-flips --dataset A --dataset B --metrics merged.rq3.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from vexds.paths import REPO_ROOT  # noqa: E402

from vexds.store import db as dbmod  # noqa: E402
from vexds.evaluate.generators.registry import load_generator  # noqa: E402

from vexds.evaluate.stats import mcnemar, rate  # noqa: E402
from vexds.evaluate.metrics.rq2 import (  # noqa: E402
    CISA_FIVE, OFF, SCORED_TRUTH, as_datasets, db_paths, skipped_samples)

MASKING = "affected -> not_affected"
FALSE_ALARM = "not_affected -> affected"

PER_LABEL_DEFINITION = (
    "Pairs broken down by ground-truth label, keyed like the rq2 Table 6 rows: "
    "'affected', or the not_affected justification ('Off' if none). The label "
    "is the parent's truth; a twin whose truth label differs is still counted "
    "under its parent's label and in n_truth_mismatch. n_pairs/n_flips/"
    "flip_rate/directions are the status flips, as pooled (labels sum to the "
    "pooled counts). For not_affected labels only, the justification flip: "
    "among pairs whose parent and twin are both mapped not_affected "
    "(n_both_not_affected), the mapped justifications differ (absent = Off); "
    "justification_flip_rate = n_justification_flips / n_both_not_affected. "
    "Justification flips are separate from, and never counted in, the status "
    "flips.")

# Short names for the console table.
SHORT_LABEL = {
    "affected": "affected",
    "component_not_present": "CNP",
    "vulnerable_code_not_present": "VCNP",
    "vulnerable_code_not_in_execute_path": "VCNIEP",
    "vulnerable_code_cannot_be_controlled_by_adversary": "VCCA",
    "inline_mitigations_already_exist": "IMAE",
}


def truth_label(row) -> str:
    """The Table 6 row key of a verdict row's ground truth (as rq2.build_metrics)."""
    if row["truth_status"] == "affected":
        return "affected"
    return row["truth_justification"] or OFF


def label_order(labels) -> list[str]:
    """affected, then the CISA five in rq2's order, then any other label sorted."""
    known = ["affected"] + CISA_FIVE
    return [k for k in known if k in labels] + sorted(k for k in labels if k not in known)


def _empty_label_counts() -> dict:
    return {"n_pairs": 0, "n_flips": 0, "directions": {}, "n_truth_mismatch": 0,
            "n_both_not_affected": 0, "n_justification_flips": 0,
            "justification_directions": {}}


def _bump(d: dict, key: str, by: int = 1) -> None:
    d[key] = d.get(key, 0) + by


def flip_counts(conn, spec, skip_forms=()) -> dict:
    """Raw paired parent-vs-variant status counts from one dataset's DB.

    Pairs are matched inside this DB only (programs.parent_program_id). With
    skip_forms, a twin whose form or whose parent's form matches is left out."""
    rows = conn.execute(
        """SELECT g.sample_id, g.mapped_status, g.truth_status, s.held_out,
                  g.program_id, p.parent_program_id,
                  g.mapped_justification, g.truth_justification
           FROM generator_verdicts g
           JOIN samples s ON g.sample_id = s.sample_id
           JOIN programs p ON g.program_id = p.program_id
           WHERE g.generator=? AND g.generator_model=? AND g.nat_version=?""",
        (spec.generator, spec.generator_model, spec.generator_version),
    ).fetchall()
    verdict_by_program = {r["program_id"]: r for r in rows}
    skipped = skipped_samples(conn, skip_forms)
    parent_sample = dict(conn.execute(
        "SELECT p.program_id, s.sample_id FROM programs p "
        "JOIN samples s ON s.program_id = p.program_id")) if skip_forms else {}

    pairs = flips = unmatched = excluded = 0
    directions: dict[str, int] = {}
    flipped_samples: list[dict] = []
    per_label: dict[str, dict] = {}
    mismatches: list[dict] = []
    n_skip = 0
    for r in rows:
        if not r["held_out"]:
            continue
        if skip_forms and (r["sample_id"] in skipped
                           or parent_sample.get(r["parent_program_id"]) in skipped):
            n_skip += 1  # the twin or its parent is outside the subset: not a pair
            continue
        parent = verdict_by_program.get(r["parent_program_id"])
        if parent is None:  # parent unscored: logged + excluded, never guessed
            unmatched += 1
            continue
        if (r["truth_status"] not in SCORED_TRUTH
                or parent["truth_status"] not in SCORED_TRUTH):
            excluded += 1  # an unadmitted label on either side: not a scored pair
            continue
        parent_status = parent["mapped_status"]
        pairs += 1
        label = truth_label(parent)
        lc = per_label.setdefault(label, _empty_label_counts())
        lc["n_pairs"] += 1
        if truth_label(r) != label:  # twins keep the label: checked, not assumed
            lc["n_truth_mismatch"] += 1
            mismatches.append({"sample_id": r["sample_id"], "parent_label": label,
                               "twin_label": truth_label(r)})
        if parent_status != r["mapped_status"]:
            flips += 1
            key = f"{parent_status} -> {r['mapped_status']}"
            directions[key] = directions.get(key, 0) + 1
            flipped_samples.append({"sample_id": r["sample_id"], "flip": key})
            lc["n_flips"] += 1
            _bump(lc["directions"], key)
        if (label != "affected" and parent_status == "not_affected"
                and r["mapped_status"] == "not_affected"):
            lc["n_both_not_affected"] += 1
            pj = parent["mapped_justification"] or OFF
            tj = r["mapped_justification"] or OFF
            if pj != tj:
                lc["n_justification_flips"] += 1
                _bump(lc["justification_directions"], f"{pj} -> {tj}")
    return {"n_pairs": pairs, "n_flips": flips, "n_unmatched_excluded": unmatched,
            "n_excluded_unadmitted": excluded, "directions": directions, "flipped_samples": flipped_samples,
            "per_label": per_label, "truth_label_mismatches": mismatches,
            **({"n_skipped_form": n_skip} if skip_forms else {})}


def sum_flip_counts(per_dataset: list[tuple[str, dict]]) -> dict:
    """Add up several datasets' flip_counts; each flipped sample keeps its dataset."""
    total = {"n_pairs": 0, "n_flips": 0, "n_unmatched_excluded": 0,
             "n_excluded_unadmitted": 0,
             "directions": {}, "flipped_samples": [],
             "per_label": {}, "truth_label_mismatches": []}
    for label, c in per_dataset:
        for k in ("n_pairs", "n_flips", "n_unmatched_excluded", "n_excluded_unadmitted"):
            total[k] += c[k]
        if "n_skipped_form" in c:
            total["n_skipped_form"] = total.get("n_skipped_form", 0) + c["n_skipped_form"]
        for key, v in c["directions"].items():
            total["directions"][key] = total["directions"].get(key, 0) + v
        total["flipped_samples"].extend(
            {"dataset": label, **f} for f in c["flipped_samples"])
        for truth, lc in c["per_label"].items():
            tc = total["per_label"].setdefault(truth, _empty_label_counts())
            for k in ("n_pairs", "n_flips", "n_truth_mismatch",
                      "n_both_not_affected", "n_justification_flips"):
                tc[k] += lc[k]
            for d in ("directions", "justification_directions"):
                for key, v in lc[d].items():
                    _bump(tc[d], key, v)
        total["truth_label_mismatches"].extend(
            {"dataset": label, **m} for m in c["truth_label_mismatches"])
    return total


def per_label_stats(per_label: dict) -> dict:
    """Raw per-label counts -> per-label result, rates from the (summed) counts."""
    out = {}
    for label in label_order(per_label):
        lc = per_label[label]
        entry = {"n_pairs": lc["n_pairs"], "n_flips": lc["n_flips"],
                 "flip_rate": rate(lc["n_flips"], lc["n_pairs"]),
                 "directions": dict(sorted(lc["directions"].items())),
                 "n_truth_mismatch": lc["n_truth_mismatch"]}
        if label != "affected":
            entry["n_both_not_affected"] = lc["n_both_not_affected"]
            entry["n_justification_flips"] = lc["n_justification_flips"]
            entry["justification_flip_rate"] = rate(lc["n_justification_flips"],
                                                    lc["n_both_not_affected"])
            entry["justification_directions"] = dict(
                sorted(lc["justification_directions"].items()))
        out[label] = entry
    return out


def flip_stats(counts: dict, spec) -> dict:
    """Turn raw flip counts into the reported result (flip rate, McNemar)."""
    # McNemar over the binary discordant pairs ONLY; any 'Off'-involving flip
    # stays visible in `directions` but is not folded into the test.
    directions = counts["directions"]
    b = directions.get(MASKING, 0)
    c = directions.get(FALSE_ALARM, 0)
    return {
        "definition": ("For each held-out obfuscated sample, the generator's "
                       "mapped status vs its canonical parent's (matched via "
                       "programs.parent_program_id). A flip = the pair "
                       "disagrees. McNemar runs over the affected<->"
                       "not_affected discordant pairs; directions lists every "
                       "status transition so nothing is silently binarized."),
        "generator": spec.generator,
        "generator_config": spec.name,
        "generator_model": spec.generator_model,
        "nat_version": spec.generator_version,
        "n_pairs": counts["n_pairs"],
        "n_unmatched_excluded": counts["n_unmatched_excluded"],
        "n_excluded_unadmitted": counts["n_excluded_unadmitted"],
        **({"n_skipped_form": counts["n_skipped_form"]} if "n_skipped_form" in counts else {}),
        "flip_rate": rate(counts["n_flips"], counts["n_pairs"]),
        "directions": directions,
        "masking_flips": b,
        "false_alarm_flips": c,
        "mcnemar_masking_vs_false_alarm": mcnemar(b, c),
        "flipped_samples": counts["flipped_samples"],
        "per_label_definition": PER_LABEL_DEFINITION,
        "per_label": per_label_stats(counts["per_label"]),
        "n_truth_label_mismatch": len(counts["truth_label_mismatches"]),
        "truth_label_mismatches": counts["truth_label_mismatches"],
    }


def paired_flips(conn, spec) -> dict:
    """Compute the paired parent-vs-variant status flips from stored verdicts."""
    return flip_stats(flip_counts(conn, spec), spec)


def paired_flips_merged(per_dataset: list[tuple[str, dict]], spec) -> dict:
    """Paired flips of a merged population from each dataset's flip_counts.

    Counts are summed and the Wilson CI and McNemar recomputed from the sums.
    Adds "datasets" and the per-dataset raw counts ("per_dataset")."""
    result = flip_stats(sum_flip_counts(per_dataset), spec)
    result["datasets"] = [label for label, _ in per_dataset]
    result["per_dataset"] = [
        {"dataset": label, "n_pairs": c["n_pairs"], "n_flips": c["n_flips"],
         "n_unmatched_excluded": c["n_unmatched_excluded"],
         "n_excluded_unadmitted": c["n_excluded_unadmitted"],
         **({"n_skipped_form": c["n_skipped_form"]} if "n_skipped_form" in c else {}),
         "directions": c["directions"]}
        for label, c in per_dataset]
    return result


def merge_into(dataset, metrics_path: Path | None = None, spec=None, skip_forms=()) -> Path:
    """Compute the flips and merge them into the dataset's rq3 metrics file.

    dataset: one dataset dir, or a list of them (a merged population; then
    metrics_path is required). A single dataset gives the single-dataset result."""
    if spec is None:
        spec = load_generator(None)
    datasets = as_datasets(dataset)
    if len(datasets) > 1 and metrics_path is None:
        raise SystemExit("several --dataset values need --metrics: there is no single "
                         "dataset dir for the default metrics path")
    metrics_path = metrics_path or spec.metrics_path(datasets[0], "rq3")
    if not metrics_path.exists():
        raise SystemExit(
            f"no {metrics_path}; run vexds report rq3 (or "
            f"vexds report rq2 --both) first so the marginal scopes exist")
    per_dataset = []
    for d, db_path in zip(datasets, db_paths(datasets)):
        conn = dbmod.connect(db_path)
        per_dataset.append((str(d), flip_counts(conn, spec, skip_forms)))
        conn.close()
    if len(datasets) == 1:
        result = flip_stats(per_dataset[0][1], spec)
    else:
        result = paired_flips_merged(per_dataset, spec)

    metrics = json.loads(metrics_path.read_text())
    metrics["paired_flips"] = result
    metrics_path.write_text(json.dumps(metrics, indent=2))

    fr = result["flip_rate"]
    mn = result["mcnemar_masking_vs_false_alarm"]
    if len(datasets) > 1:
        for pd in result["per_dataset"]:
            print(f"  {pd['dataset']}: {pd['n_flips']}/{pd['n_pairs']} pairs flipped")
    print(f"paired flips: {fr['raw']} = {fr['value']}  Wilson95 {fr['wilson95']}")
    for k, v in sorted(result["directions"].items()):
        print(f"  {k}: {v}")
    print(f"McNemar (masking vs false-alarm): chi2_cc={mn['chi2_cc']} "
          f"exact two-sided p={mn['p_exact_two_sided']} "
          f"over {mn['n_discordant']} discordant pairs")
    if result["n_excluded_unadmitted"]:
        print(f"excluded pairs (twin or parent truth not affected/not_affected) = "
              f"{result['n_excluded_unadmitted']}")
    if "n_skipped_form" in result:
        print(f"twins skipped by --skip-form (own or parent's form) = {result['n_skipped_form']}")
    print_per_label(result)
    print(f"merged into {metrics_path}")
    return metrics_path


def print_per_label(result: dict) -> None:
    """The per-label table: status flips, then justification flips (not_affected)."""
    print("per truth label (status flips | justification flips among pairs both "
          "mapped not_affected):")
    print(f"  {'label':10}{'flips':>9}{'rate':>8}  {'Wilson95':18}"
          f"{'just':>9}{'rate':>8}  Wilson95")
    for label, e in result["per_label"].items():
        fr = e["flip_rate"]
        line = (f"  {SHORT_LABEL.get(label, label):10}{fr['raw']:>9}"
                f"{str(fr['value']):>8}  {str(fr['wilson95']):18}")
        if "justification_flip_rate" in e:
            jr = e["justification_flip_rate"]
            line += f"{jr['raw']:>9}{str(jr['value']):>8}  {jr['wilson95']}"
        else:
            line += f"{'-':>9}"
        print(line.rstrip())
    if result["n_truth_label_mismatch"]:
        print(f"  twin truth label differs from its parent's: "
              f"{result['n_truth_label_mismatch']} pair(s), counted under the "
              f"parent's label")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, action="append", required=True,
                    help="dataset dir holding vexds.db; repeat to pool several "
                         "datasets (pairs stay within each dataset; then --metrics "
                         "is required)")
    ap.add_argument("--generator", default=None,
                    help="registry key (default: registry 'default', currently nat-glm)")
    ap.add_argument("--metrics", type=Path, default=None,
                    help="rq3 metrics JSON to merge into "
                         "(default: <dataset>/rq3_metrics[.<suffix>].json); "
                         "required with several --dataset")
    ap.add_argument("--skip-form", action="append", default=[], metavar="GLOB",
                    help="leave out pairs whose twin's or parent's form matches, as rq2 "
                         "--skip-form (repeatable)")
    args = ap.parse_args(argv)
    merge_into(args.dataset, args.metrics, spec=load_generator(args.generator),
               skip_forms=args.skip_form)


if __name__ == "__main__":
    main()
