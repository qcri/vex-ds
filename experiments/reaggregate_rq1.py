#!/usr/bin/env python3
"""Re-aggregate an RQ1 dataset from its per-seed metrics.json files WITHOUT
re-running any seed. Used when a dataset is assembled incrementally (e.g. reuse
already-verified seeds + run only the changed ones), so the top-level
rq1_metrics.json reflects ALL seeds, not just the last invocation's subset.

    python experiments/reaggregate_rq1.py --dataset datasets/rq1_llm_synth_final
"""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "pipeline"))
sys.path.insert(0, str(REPO_ROOT / "experiments"))
from run_rq1 import aggregate, DEFAULT_COST_IN, DEFAULT_COST_OUT  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--cost-in", type=float, default=DEFAULT_COST_IN)
    ap.add_argument("--cost-out", type=float, default=DEFAULT_COST_OUT)
    args = ap.parse_args()

    per_seed = []
    for mj in sorted(args.dataset.glob("*/metrics.json")):
        per_seed.append(json.loads(mj.read_text()))
    if not per_seed:
        raise SystemExit(f"no per-seed metrics.json under {args.dataset}")

    agg = aggregate(per_seed, args.cost_in, args.cost_out)
    out = args.dataset / "rq1_metrics.json"
    out.write_text(json.dumps(agg, indent=2))
    print(f"re-aggregated {len(per_seed)} seeds -> {out}")
    print(json.dumps({
        "seeds_admitted": agg["n_seeds_synth_admitted"],
        "n_seeds": agg["n_seeds"],
        "N_total_samples": agg["N_total_samples"],
        "disagreement_rate_d": agg["disagreement_rate_d"],
        "Y_synth": agg["yields"]["Y_synth"],
        "Y_mut": agg["yields"]["Y_mut"],
        "Y_obf": agg["yields"]["Y_obf"],
        "justifications": agg["justifications"],
    }, indent=2))


if __name__ == "__main__":
    main()
