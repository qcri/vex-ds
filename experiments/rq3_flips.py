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

Usage:
    python experiments/rq3_flips.py --dataset datasets/rq1_llm_synth_final
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "pipeline"))
sys.path.insert(0, str(REPO_ROOT))            # for the `generators` package
sys.path.insert(0, str(Path(__file__).resolve().parent))

from vexds import db as dbmod  # noqa: E402
from generators.registry import load_generator  # noqa: E402

from stats import mcnemar, rate  # noqa: E402

MASKING = "affected -> not_affected"
FALSE_ALARM = "not_affected -> affected"


def paired_flips(conn, spec) -> dict:
    """Compute the paired parent-vs-variant status flips from stored verdicts."""
    rows = conn.execute(
        """SELECT g.sample_id, g.mapped_status, s.held_out,
                  g.program_id, p.parent_program_id
           FROM generator_verdicts g
           JOIN samples s ON g.sample_id = s.sample_id
           JOIN programs p ON g.program_id = p.program_id
           WHERE g.generator=? AND g.generator_model=? AND g.nat_version=?""",
        (spec.generator, spec.generator_model, spec.generator_version),
    ).fetchall()
    verdict_by_program = {r["program_id"]: r["mapped_status"] for r in rows}

    pairs = flips = unmatched = 0
    directions: dict[str, int] = {}
    flipped_samples: list[dict] = []
    for r in rows:
        if not r["held_out"]:
            continue
        parent_status = verdict_by_program.get(r["parent_program_id"])
        if parent_status is None:  # parent unscored: logged + excluded, never guessed
            unmatched += 1
            continue
        pairs += 1
        if parent_status != r["mapped_status"]:
            flips += 1
            key = f"{parent_status} -> {r['mapped_status']}"
            directions[key] = directions.get(key, 0) + 1
            flipped_samples.append({"sample_id": r["sample_id"], "flip": key})

    # McNemar over the binary discordant pairs ONLY; any 'Off'-involving flip
    # stays visible in `directions` but is not folded into the test.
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
        "n_pairs": pairs,
        "n_unmatched_excluded": unmatched,
        "flip_rate": rate(flips, pairs),
        "directions": directions,
        "masking_flips": b,
        "false_alarm_flips": c,
        "mcnemar_masking_vs_false_alarm": mcnemar(b, c),
        "flipped_samples": flipped_samples,
    }


def merge_into(dataset: Path, metrics_path: Path | None = None, spec=None) -> Path:
    """Compute the flips and merge them into the dataset's rq3 metrics file."""
    if spec is None:
        spec = load_generator(None)
    metrics_path = metrics_path or spec.metrics_path(dataset, "rq3")
    if not metrics_path.exists():
        raise SystemExit(
            f"no {metrics_path}; run experiments/rq3_metrics.py (or "
            f"rq2_metrics.py --both) first so the marginal scopes exist")
    db_path = dataset / "vexds.db"
    if not db_path.exists():
        raise SystemExit(f"no DB at {db_path}")
    conn = dbmod.connect(db_path)
    result = paired_flips(conn, spec)
    conn.close()

    metrics = json.loads(metrics_path.read_text())
    metrics["paired_flips"] = result
    metrics_path.write_text(json.dumps(metrics, indent=2))

    fr = result["flip_rate"]
    mn = result["mcnemar_masking_vs_false_alarm"]
    print(f"paired flips: {fr['raw']} = {fr['value']}  Wilson95 {fr['wilson95']}")
    for k, v in sorted(result["directions"].items()):
        print(f"  {k}: {v}")
    print(f"McNemar (masking vs false-alarm): chi2_cc={mn['chi2_cc']} "
          f"exact two-sided p={mn['p_exact_two_sided']} "
          f"over {mn['n_discordant']} discordant pairs")
    print(f"merged into {metrics_path}")
    return metrics_path


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--generator", default=None,
                    help="registry key (default: registry 'default', currently nat-glm)")
    ap.add_argument("--metrics", type=Path, default=None,
                    help="rq3 metrics JSON to merge into "
                         "(default: <dataset>/rq3_metrics[.<suffix>].json)")
    args = ap.parse_args()
    merge_into(args.dataset, args.metrics, spec=load_generator(args.generator))


if __name__ == "__main__":
    main()
