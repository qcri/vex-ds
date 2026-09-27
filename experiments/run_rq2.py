#!/usr/bin/env python3
r"""RQ2 driver — score NVIDIA's NAT VEX generator on the frozen VEX-DS dataset.

Scores the frozen dataset D with NVIDIA's vulnerability-analysis blueprint (NAT),
run with a DE-CONFOUNDED LLM (Qwen; Synth used claude-opus-4-6), applies the
PRE-REGISTERED CISA mapping (experiments/cisa_mapping.json), and stores each
verdict in the `generator_verdicts` table. Metrics (Table 6 confusion matrix,
FNR/FPR separately, RAWR, per-justification accuracy) are then a pure DB read
(see experiments/rq2_metrics.py; RQ3 adds rq3_metrics.py). This module is the SCORER: it never mutates
samples/verdicts/relabels.

Per sample (mirrors run_relabel.py's cache-first loop):
  1. Resolve source + seed via the DB (samples -> programs -> runs -> seeds).
  2. Cache check on (sample_id, generator, generator_model, nat_version); hit=>skip.
  3. Build the NAT input JSON (build_inputs_vexds), git-init the program dir.
  4. Run NAT via Benchmark-POC's run_nat() with --model ollama-qwen env + the
     embedder fix (NIM_EMBED_BASE_URL / EMBEDDER_MODEL_NAME -> local Ollama).
  5. parse_nat_output() -> (status, label); apply CISA mapping; record_generator_verdict().

De-confound: Synth=claude-opus-4-6, Generator LLM=qwen3.6-nothink, embedder=
nomic-embed-text. ONE generator = a demonstration (per the paper's framing).

Usage (SMOKE TEST first):
    python experiments/run_rq2.py --dataset datasets/rq1_run2 --limit 1
    python experiments/run_rq2.py --dataset datasets/rq1_run2 --sample-id vexds-...
    python experiments/run_rq2.py --dataset datasets/rq1_run2            # full canonical sweep
    python experiments/run_rq2.py --dataset datasets/rq1_run2 --include-held-out   # RQ3
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "pipeline"))
sys.path.insert(0, str(REPO_ROOT))            # for the `generators` package

from vexds import db as dbmod  # noqa: E402
import build_inputs_vexds as biv  # noqa: E402  (same experiments/ dir)
from generators.registry import load_generator  # noqa: E402
from generators.base import make_runner  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))

log = logging.getLogger("rq2")

# Generator identity (generator, generator_model, generator_version) and the
# runner are both chosen by generators/registry.yml via --generator. This driver
# is generator-agnostic: make_runner() resolves the tool (NAT-in-Docker, the
# single-shot LLM baseline, …); each runner owns its own output->vocab mapping.


# ── Sample resolution ─────────────────────────────────────────────────────────


def select_samples(conn, include_held_out: bool, sample_id: str | None,
                   limit: int | None) -> list[dict]:
    samples = biv.selected_samples(conn, include_held_out, sample_id)
    if limit is not None:
        samples = samples[:limit]
    return samples


# ── Scoring loop ──────────────────────────────────────────────────────────────


def score_samples(conn, dataset: Path, samples: list[dict], spec,
                  *, force: bool = False) -> dict:
    """Score every sample with the generator's runner (cache-first) and record.

    Generator-agnostic: make_runner() resolves the runner from spec.tool. The
    shared loop handles cache lookup, staging, the rc!=0 (don't-cache-failures)
    guard, and recording; the runner turns one staged sample into a ScoreResult.
    """
    gen, model, version = spec.generator, spec.generator_model, spec.generator_version

    runner = make_runner(spec, dataset)
    runner.preflight()
    runner.setup()

    recorder = dbmod.Recorder(conn, Path("."))
    n_cached = n_new = n_off = n_failed = 0

    for i, s in enumerate(samples, 1):
        sid = s["sample_id"]
        if not force:
            cached = dbmod.cached_generator_verdict(conn, sid, gen, model, version)
            if cached is not None:
                n_cached += 1
                log.info("[%d/%d] %s  CACHED -> %s/%s", i, len(samples), sid,
                         cached["mapped_status"], cached["mapped_justification"] or "")
                continue

        log.info("[%d/%d] %s  staging + scoring (%s)...", i, len(samples), sid, spec.name)
        prepared = biv.prepare_sample(s, dataset)
        res = runner.score(s, prepared)

        # rc != 0 is a RUN failure (auth error, timeout, crash), NOT a verdict.
        # Leave it uncached so a later run retries, rather than freezing a spurious 'Off'.
        if res.rc != 0:
            n_failed += 1
            log.warning("      %s FAILED rc=%d after %.1fs -- NOT cached, will retry. %s",
                        spec.name, res.rc, res.elapsed,
                        str(res.raw_blob.get("error") or res.raw_blob.get("log_tail", ""))[-200:])
            continue

        if res.mapped_status == "Off" or res.mapped_justification == "Off":
            n_off += 1

        recorder.record_generator_verdict(
            s["program_id"],
            sample_id=sid,
            generator=gen,
            generator_model=model,
            nat_version=version,
            nat_status_raw=res.status_raw,
            nat_justification_raw=res.label_raw,
            mapped_status=res.mapped_status,
            mapped_justification=res.mapped_justification,
            truth_status=s["vex_status"],
            truth_justification=s["justification"],
            raw_output=res.raw_blob,
        )
        n_new += 1
        log.info("      %s raw=(%s, %s) -> mapped=(%s, %s)  %.1fs  truth=(%s, %s)",
                 spec.name, res.status_raw, res.label_raw, res.mapped_status,
                 res.mapped_justification or "-", res.elapsed,
                 s["vex_status"], s["justification"] or "-")

    runner.teardown()
    return {"n_new": n_new, "n_cached": n_cached, "n_off": n_off,
            "n_failed": n_failed, "n_total": len(samples)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, default=REPO_ROOT / "datasets" / "rq1_run2")
    ap.add_argument("--include-held-out", action="store_true",
                    help="also score the obfuscated held-out samples (RQ3)")
    ap.add_argument("--sample-id", help="score only this one sample (smoke test)")
    ap.add_argument("--limit", type=int, help="score only the first N selected samples")
    ap.add_argument("--force", action="store_true",
                    help="ignore the cache and re-score (writes a new row)")
    ap.add_argument("--generator", default=None,
                    help="registry key from generators/registry.yml "
                         "(default: the registry 'default', currently nat-glm)")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)-5s %(name)s :: %(message)s")

    spec = load_generator(args.generator)
    if not spec.enabled:
        raise SystemExit(f"generator {spec.name!r} is disabled in the registry")

    db_path = args.dataset / "vexds.db"
    if not db_path.exists():
        raise SystemExit(f"no DB at {db_path}; the dataset must be DB-backed")

    conn = dbmod.connect(db_path)   # CREATE TABLE IF NOT EXISTS => migrates generator_verdicts
    samples = select_samples(conn, args.include_held_out, args.sample_id, args.limit)
    scope = "canonical+held_out" if args.include_held_out else "canonical"
    log.info("dataset %s: scoring %d samples (%s) with generator %s",
             args.dataset, len(samples), scope, spec.name)
    if not samples:
        raise SystemExit("no samples selected")

    info = score_samples(conn, args.dataset, samples, spec, force=args.force)
    conn.close()

    prov = spec.provenance.get("note", "")
    print("\n=== RQ2 scoring pass ===")
    print(f"  generator      : {spec.name}  ({spec.generator} {spec.generator_version})")
    print(f"  generator_model: {spec.generator_model}  {('— ' + prov) if prov else ''}")
    print(f"  scored new={info['n_new']}  cached={info['n_cached']}  "
          f"off(out-of-vocab)={info['n_off']}  failed(uncached)={info['n_failed']}  "
          f"total={info['n_total']}")
    print(f"  -> metrics: python experiments/rq2_metrics.py --dataset {args.dataset} "
          f"--generator {spec.name}   (writes {spec.metrics_path(args.dataset, 'rq2').name})")


if __name__ == "__main__":
    main()
