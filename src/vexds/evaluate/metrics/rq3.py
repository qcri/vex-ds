#!/usr/bin/env python3
"""RQ3 entry point: obfuscation robustness, complete.

Writes <dataset>/rq3_metrics.json containing BOTH halves of the RQ3 result:
  1. the marginal scopes (canonical / held-out / combined acc, FNR, FPR, RAWR,
     Off) -- computed by rq2_metrics.write_metrics(mode="both"), and
  2. the paired per-sample analysis (flip rate + directions + McNemar, and
     the same flips per truth label, with justification flips) --
     computed by rq3_flips.merge_into.

The paper reads the PAIRED flip rate as the RQ3 result and the marginal
Delta-acc only as a foil, so a single command must produce both.

Only rows with an admitted truth label (affected / not_affected) are scored;
under_investigation rows are dropped from the scopes and the pairs and counted
as n_excluded_unadmitted.

--dataset is repeatable: several datasets are scored as ONE merged population
(marginal scopes over the union of their verdict rows; paired flips matched
within each dataset, then summed, with the Wilson CI and McNemar recomputed
from the sums). --out is then required. One --dataset keeps the single-
dataset output. See rq2.py and rq3_flips.py for the JSON shape.

--skip-form GLOB (repeatable) scores a subset: samples whose form matches leave
the scopes, and a twin whose own or parent's form matches leaves the pairs
(the rule of `vexds tools run` --skip-form). Without it the output is unchanged.

Usage:
    vexds report rq3 --dataset datasets/rq1_llm_synth_final
    vexds report rq3 --dataset A --dataset B --out merged.rq3.json
    vexds report rq3 --dataset A --out a.rq3.json --skip-form 'cnp_*' --skip-form 'vcnp_*'
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


from vexds.evaluate.metrics import rq2 as rq2_metrics  # noqa: E402
from vexds.evaluate.metrics import rq3_flips as rq3_flips  # noqa: E402


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, action="append", required=True,
                    help="dataset dir holding vexds.db; repeat to score several "
                         "datasets as one merged population (then --out is required)")
    ap.add_argument("--generator", default=None,
                    help="registry key (default: registry 'default', currently nat-glm)")
    ap.add_argument("--out", type=Path, default=None,
                    help="metrics json (default: <dataset>/rq3_metrics[.<suffix>].json); "
                         "required with several --dataset")
    ap.add_argument("--skip-form", action="append", default=[], metavar="GLOB",
                    help="leave out samples whose form matches (synth or the mutation form; "
                         "a twin has its parent's), in the scopes and the pairs (repeatable)")
    args = ap.parse_args(argv)
    spec = rq2_metrics.resolve_spec(args.generator)
    out = rq2_metrics.write_metrics(args.dataset, mode="both", out=args.out, spec=spec,
                                    skip_forms=args.skip_form)
    rq3_flips.merge_into(args.dataset, metrics_path=out, spec=spec, skip_forms=args.skip_form)


if __name__ == "__main__":
    main()
