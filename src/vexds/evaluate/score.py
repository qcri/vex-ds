#!/usr/bin/env python3
r"""RQ2 driver — score NVIDIA's NAT VEX generator on the frozen VEX-DS dataset.

Scores the frozen dataset D with NVIDIA's vulnerability-analysis blueprint (NAT),
run with a DE-CONFOUNDED LLM (Qwen; Synth used claude-opus-4-6), applies the
PRE-REGISTERED CISA mapping (resources/cisa_mapping.json), and stores each
verdict in the `generator_verdicts` table. Metrics (Table 6 confusion matrix,
FNR/FPR separately, RAWR, per-justification accuracy) are then a pure DB read
(see vexds/evaluate/metrics/rq2.py; RQ3 adds rq3_metrics.py). This module is the SCORER: it never mutates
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
    vexds score --dataset datasets/<name> --limit 1
    vexds score --dataset datasets/<name> --sample-id vexds-...
    vexds score --dataset datasets/<name>            # full canonical sweep
    vexds score --dataset datasets/<name> --include-held-out   # RQ3
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path


from vexds.store import db as dbmod  # noqa: E402
from vexds.evaluate import inputs as biv  # noqa: E402  (same experiments/ dir)
from vexds.evaluate.generators.registry import load_generator  # noqa: E402
from vexds.evaluate.generators.base import make_runner  # noqa: E402


log = logging.getLogger("rq2")

# Generator identity (generator, generator_model, generator_version) and the
# runner are both chosen by configs/generators.yml via --generator. This driver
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


def score_one(conn, dataset: Path, recorder, runner, spec, s: dict, *,
              force: bool = False, label: str = "") -> dict:
    """Score one sample with an already set-up runner, cache-first, and record it.

    Returns {"outcome": "cached" | "failed" | "new", "result": ScoreResult | None,
    "cached": the cached row | None}. A failed run (rc != 0) records nothing.
    """
    gen, model, version = spec.generator, spec.generator_model, spec.generator_version
    sid = s["sample_id"]
    if not force:
        cached = dbmod.cached_generator_verdict(conn, sid, gen, model, version)
        if cached is not None:
            log.info("%s %s  CACHED -> %s/%s", label, sid,
                     cached["mapped_status"], cached["mapped_justification"] or "")
            return {"outcome": "cached", "result": None, "cached": cached}

    log.info("%s %s  staging + scoring (%s)...", label, sid, spec.name)
    # A runner that analyses a container (nat3) builds its own input from the
    # sample; the others get the staged git repo of the program's code.
    prepare = getattr(runner, "prepare", None)
    prepared = prepare(s) if prepare else biv.prepare_sample(s, dataset)
    res = runner.score(s, prepared)

    # rc != 0 is a RUN failure (auth error, timeout, crash), NOT a verdict.
    # Leave it uncached so a later run retries, rather than freezing a spurious 'Off'.
    if res.rc != 0:
        log.warning("      %s FAILED rc=%d after %.1fs -- NOT cached, will retry. %s",
                    spec.name, res.rc, res.elapsed,
                    str(res.raw_blob.get("error") or res.raw_blob.get("log_tail", ""))[-200:])
        return {"outcome": "failed", "result": res, "cached": None}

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
    log.info("      %s raw=(%s, %s) -> mapped=(%s, %s)  %.1fs  truth=(%s, %s)",
             spec.name, res.status_raw, res.label_raw, res.mapped_status,
             res.mapped_justification or "-", res.elapsed,
             s["vex_status"], s["justification"] or "-")
    return {"outcome": "new", "result": res, "cached": None}


def score_samples(conn, dataset: Path, samples: list[dict], spec,
                  *, force: bool = False) -> dict:
    """Score every sample with the generator's runner (cache-first) and record.

    Generator-agnostic: make_runner() resolves the runner from spec.tool. The
    shared loop handles cache lookup, staging, the rc!=0 (don't-cache-failures)
    guard, and recording (score_one); the runner turns one staged sample into a
    ScoreResult.
    """
    runner = make_runner(spec, dataset)
    runner.preflight()
    runner.setup()

    recorder = dbmod.Recorder(conn, Path("."))
    n_cached = n_new = n_off = n_failed = 0

    for i, s in enumerate(samples, 1):
        out = score_one(conn, dataset, recorder, runner, spec, s, force=force,
                        label=f"[{i}/{len(samples)}]")
        if out["outcome"] == "cached":
            n_cached += 1
        elif out["outcome"] == "failed":
            n_failed += 1
        else:
            n_new += 1
            res = out["result"]
            if res.mapped_status == "Off" or res.mapped_justification == "Off":
                n_off += 1

    runner.teardown()
    return {"n_new": n_new, "n_cached": n_cached, "n_off": n_off,
            "n_failed": n_failed, "n_total": len(samples)}


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--include-held-out", action="store_true",
                    help="also score the obfuscated held-out samples (RQ3)")
    ap.add_argument("--sample-id", help="score only this one sample (smoke test)")
    ap.add_argument("--limit", type=int, help="score only the first N selected samples")
    ap.add_argument("--force", action="store_true",
                    help="ignore the cache and re-score (writes a new row)")
    ap.add_argument("--generator", default=None,
                    help="registry key from configs/generators.yml "
                         "(default: the registry 'default', currently nat-glm)")
    args = ap.parse_args(argv)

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
    print(f"  -> metrics: vexds report rq2 --dataset {args.dataset} "
          f"--generator {spec.name}   (writes {spec.metrics_path(args.dataset, 'rq2').name})")


if __name__ == "__main__":
    main()
