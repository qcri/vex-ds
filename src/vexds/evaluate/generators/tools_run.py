"""vexds tools run: score datasets with the other VEX tools (handoff/2026-11-22-other-vex-tools.md),
the same way `vexds nat3 run` scores NAT.

For each dataset, each generator in turn (never two at once: every runner restages samples into
the shared <dataset>/nat_workspace/<sid>/, and two scorers on one dataset race):
  - picks the samples to do with nat3 run's own selection (canonical / twins / all, minus
    --skip-seed / --skip-form, minus samples this generator_version already scored, so a rerun
    resumes), minus samples whose truth is in --skip-truth (default under_investigation: the
    oracle-disagreement samples every NAT analysis leaves out; scoring them costs agent runs);
  - scores them one at a time through `vexds score`'s step (score.score_one); a failed sample
    records nothing (the next run retries it) and the loop goes on;
  - prints START / DONE per sample, then one summary line per generator (scored, status right,
    status + justification right). Full metrics: `vexds report rq2 --generator <key>`.
Logs: <dataset>/tool_runs/<run-tag>/<generator>/{run.log,RUN.txt}.

Score a COPY of a dataset: `vexds score` writes generator_verdicts into its vexds.db.

Usage:
    vexds tools run --run-tag smoke1 --dataset <copy> [--dataset <copy2> ...] \\
        --generator trivy --generator depscan --generator vexbench-claude-opus-4-6 \\
        [--samples canonical|twins|all] [--skip-seed GLOB] [--skip-form GLOB] \\
        [--skip-truth under_investigation] [--sample-id ID ...] [--limit N] [--dry-run]
"""

from __future__ import annotations

import argparse
import logging
import shlex
import sys
from pathlib import Path

from vexds.evaluate.generators.base import make_runner
from vexds.evaluate.generators.nat3.run import (SAMPLE_SETS, _now, _say, sample_form,
                                                select_todo, short_verdict, vexds_commit)
from vexds.evaluate.generators.registry import load_generator
from vexds.evaluate.score import score_one
from vexds.store import db as dbmod

log = logging.getLogger("tools.run")

#: The nat3 entries have their own command (`vexds nat3 run`): their runner builds images.
OWN_COMMAND = {"nat3": "vexds nat3 run"}


def summary(conn, spec, sample_ids: set[str]) -> dict:
    """Scored / status right / status+justification right over this generator's rows."""
    rows = conn.execute(
        "SELECT sample_id, mapped_status, mapped_justification, truth_status, "
        "truth_justification FROM generator_verdicts WHERE generator = ? AND "
        "generator_model = ? AND nat_version = ?",
        (spec.generator, spec.generator_model, spec.generator_version)).fetchall()
    rows = [r for r in rows if r[0] in sample_ids]
    status = sum(r[1] == r[3] for r in rows)
    exact = sum(r[1] == r[3] and (r[3] == "affected" or r[2] == r[4]) for r in rows)
    return {"scored": len(rows), "status": status, "exact": exact}


def run_generator(dataset: Path, spec, args) -> dict:
    """Score one dataset with one generator; return {"new", "cached", "failed", "todo", ...}."""
    conn = dbmod.connect(dataset / "vexds.db")
    todo, counts = select_todo(conn, spec.generator_version, args.samples, args.skip_seed,
                               args.skip_form, args.sample_id, args.limit)
    before = len(todo)
    todo = [s for s in todo if s["vex_status"] not in args.skip_truth]
    counts["skipped"] += before - len(todo)
    stats = {"new": 0, "cached": 0, "failed": [], "todo": len(todo), **counts}
    _say(f"TODO {dataset.name} {spec.name} {len(todo)} (already done {counts['done']}, "
         f"skipped {counts['skipped']})")
    if args.dry_run or not todo:
        for s in todo if args.dry_run else []:
            print(f"  {s['sample_id']}  {s['seed_id']}  {sample_form(s['repo_path'])}"
                  f"{'  (twin)' if s['held_out'] else ''}")
        conn.close()
        return stats

    out_dir = dataset / "tool_runs" / args.run_tag / spec.name
    out_dir.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(out_dir / "run.log")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-5s %(name)s :: %(message)s"))
    logging.getLogger().addHandler(handler)
    with open(out_dir / "RUN.txt", "a") as f:
        f.write(f"start: {_now()}\n"
                f"command: vexds tools run {shlex.join(args.argv)}\n"
                f"vexds commit: {vexds_commit()}\n"
                f"generator: {spec.name}\n"
                f"generator_version: {spec.generator_version}\n"
                f"samples: {len(todo)} to do ({args.samples}), {counts['done']} already done, "
                f"{counts['skipped']} skipped\n")
    runner = make_runner(spec, dataset)
    recorder = dbmod.Recorder(conn, Path("."))
    end = "interrupted"
    try:
        runner.preflight()
        runner.setup()
        for i, s in enumerate(todo, 1):
            sid = s["sample_id"]
            _say(f"START {dataset.name} {spec.name} {sid} [{i}/{len(todo)}] {_now()}")
            try:
                out = score_one(conn, dataset, recorder, runner, spec, s,
                                label=f"[{i}/{len(todo)}]")
                rc, verdict = short_verdict(out)
                if out["outcome"] in ("new", "cached"):
                    stats[out["outcome"]] += 1
            except (Exception, SystemExit) as e:
                log.exception("%s: not scored", sid)
                rc, verdict = 1, f"ERROR {type(e).__name__}: " + " ".join(str(e)[:200].split())
            if rc != 0:
                stats["failed"].append(sid)
            _say(f"DONE {dataset.name} {spec.name} {sid} rc={rc} {verdict} "
                 f"truth=({s['vex_status']}, {s['justification'] or '-'})")
        end = "end"
    finally:
        runner.teardown()
        conn.close()
        with open(out_dir / "RUN.txt", "a") as f:
            f.write(f"{end}: {_now()}: new {stats['new']}, cached {stats['cached']}, failed "
                    f"{len(stats['failed'])}"
                    f"{(' ' + ' '.join(stats['failed'])) if stats['failed'] else ''}\n\n")
        logging.getLogger().removeHandler(handler)
        handler.close()
    return stats


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, action="append", required=True,
                    help="dataset dir with a vexds.db, a COPY (repeatable; in the order given)")
    ap.add_argument("--generator", action="append", required=True,
                    help="registry entry (repeatable; run one after the other)")
    ap.add_argument("--run-tag", required=True,
                    help="run name; logs go to <dataset>/tool_runs/<run-tag>/<generator>/")
    ap.add_argument("--samples", choices=tuple(SAMPLE_SETS), default="canonical",
                    help="canonical (held_out=0, default), twins (held_out=1) or all")
    ap.add_argument("--skip-seed", action="append", default=[], metavar="GLOB")
    ap.add_argument("--skip-form", action="append", default=[], metavar="GLOB")
    ap.add_argument("--skip-truth", action="append", default=None, metavar="STATUS",
                    help="leave out samples with this truth status (repeatable; default "
                         "under_investigation; pass 'none' to keep all)")
    ap.add_argument("--sample-id", action="append", default=[],
                    help="only these samples, whatever --samples says (repeatable)")
    ap.add_argument("--limit", type=int, help="at most N samples per dataset and generator")
    ap.add_argument("--dry-run", action="store_true", help="list what would run, run nothing")
    args = ap.parse_args(argv)
    args.argv = list(sys.argv[1:] if argv is None else argv)
    args.skip_truth = set(args.skip_truth or ["under_investigation"]) - {"none"}
    logging.getLogger().setLevel(logging.INFO)

    specs = [load_generator(g) for g in args.generator]
    for spec in specs:
        if spec.tool in OWN_COMMAND:
            raise SystemExit(f"{spec.name} is `tool: {spec.tool}`: use {OWN_COMMAND[spec.tool]}")
        if not spec.enabled:
            raise SystemExit(f"generator {spec.name!r} is disabled in the registry")
    for d in args.dataset:
        if not (d / "vexds.db").is_file():           # connect() would create one
            raise SystemExit(f"no vexds.db in {d}")

    _say(f"RUN tools tag={args.run_tag} samples={args.samples} "
         f"generators={','.join(s.name for s in specs)} {_now()}")
    failed: list[str] = []
    for d in args.dataset:
        d = d.resolve()
        for spec in specs:
            st = run_generator(d, spec, args)
            failed += [f"{spec.name}:{sid}" for sid in st["failed"]]
            if not args.dry_run:
                conn = dbmod.connect(d / "vexds.db")
                ids = {s["sample_id"] for s in select_todo(
                    conn, "", args.samples, args.skip_seed, args.skip_form,
                    args.sample_id)[0] if s["vex_status"] not in args.skip_truth}
                sm = summary(conn, spec, ids)
                conn.close()
                _say(f"SUMMARY {d.name} {spec.name}: new {st['new']}, failed "
                     f"{len(st['failed'])}; scored {sm['scored']}, status right "
                     f"{sm['status']}, status+justification right {sm['exact']}")
    _say(f"ALL-DONE {_now()} failed {len(failed)}" + (": " + " ".join(failed) if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
