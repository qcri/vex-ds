#!/usr/bin/env python3
"""RQ3 entry point: obfuscation robustness, complete.

Writes <dataset>/rq3_metrics.json containing BOTH halves of the RQ3 result:
  1. the marginal scopes (canonical / held-out / combined acc, FNR, FPR, RAWR,
     Off) -- computed by rq2_metrics.write_metrics(mode="both"), and
  2. the paired per-sample analysis (flip rate + directions + McNemar) --
     computed by rq3_flips.merge_into.

The paper reads the PAIRED flip rate as the RQ3 result and the marginal
Delta-acc only as a foil, so a single command must produce both.

Usage:
    vexds report rq3 --dataset datasets/rq1_llm_synth_final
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
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--generator", default=None,
                    help="registry key (default: registry 'default', currently nat-glm)")
    ap.add_argument("--out", type=Path, default=None,
                    help="metrics json (default: <dataset>/rq3_metrics[.<suffix>].json)")
    args = ap.parse_args(argv)
    spec = rq2_metrics.resolve_spec(args.generator)
    out = rq2_metrics.write_metrics(args.dataset, mode="both", out=args.out, spec=spec)
    rq3_flips.merge_into(args.dataset, metrics_path=out, spec=spec)


if __name__ == "__main__":
    main()
