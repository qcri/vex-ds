"""vexds nat3 run: score datasets with a `tool: nat3` registry entry, one sample at a time.

Replaces the bash loops of the 2026-11 NAT runs (nat-smoke/run-*.sh, nat-gemma/run-gemma*.sh).
Per dataset:
  - picks the samples to do: canonical (held_out = 0), twins (held_out = 1) or all, minus
    the unadmitted ones (truth neither affected nor not_affected: under_investigation, fixed
    or no label, so no ground truth; --include-unadmitted keeps them), minus
    --skip-seed / --skip-form matches, minus every sample that already has a
    generator_verdicts row for the entry's (generator, generator_model, generator_version),
    the key `vexds score` caches on (so a rerun resumes);
  - scores them strictly one at a time through `vexds score`'s own step (score.score_one),
    with run id <run-tag>-<dataset dir name>, so the outputs land in
    <dataset>/nat3_runs/<run-tag>-<dataset>/;
  - a failed sample records nothing (the next run retries it) and the loop goes on;
  - prints START and DONE (rc + short verdict) per sample and a summary; the full log goes
    to run.log, and RUN.txt gets the vexds commit, the entry and the start/end times.

--sample-id selects those samples whatever --samples says. --skip-seed and --skip-form are
shell-style patterns (fnmatch) on the seed id and on the sample's form: `synth` or the
mutation form of its program (e.g. vcnp_dummy_function), the same for its twins.

Usage:
    vexds nat3 run --generator nat3-cisa-gemma4-26b-a4b --run-tag cisa1 --samples canonical \\
        --dataset datasets/<d1> [--dataset datasets/<d2> ...] \\
        [--skip-seed 'pyyaml-*'] [--skip-form vcnp_dummy_function] \\
        [--sample-id ID ...] [--limit N] [--include-unadmitted] [--dry-run]
"""

from __future__ import annotations

import argparse
import datetime as _dt
import logging
import shlex
import subprocess
import sys
from fnmatch import fnmatch
from pathlib import Path

from vexds.evaluate import inputs as biv
from vexds.evaluate.generators.nat3.runner import Nat3Runner, blueprint_config_path
from vexds.evaluate.generators.registry import load_generator
from vexds.evaluate.score import score_one
from vexds.paths import REPO_ROOT
from vexds.store import db as dbmod

log = logging.getLogger("nat3.run")

SAMPLE_SETS = {"canonical": (0,), "twins": (1,), "all": (0, 1)}

#: Truth statuses of admitted samples, the only ones with a ground truth. Any other truth
#: (under_investigation, fixed, or NULL) is unadmitted. The same rule as `report rq2`/`rq3`
#: once PR #168 merges (rq2.SCORED_TRUTH on vex-ds-v4-e9/rq-merged-datasets); until then
#: rq2/rq3 still count unadmitted rows, so a run made with this skip gives a lower rq2 n
#: than an older run of the same dataset.
ADMITTED_TRUTH = ("affected", "not_affected")


def sample_form(repo_path: str | None) -> str:
    """`synth` or the mutation form of a sample's program, from its repo_path:
    <seed>/synth, <seed>/mut-<form>, and `.obf-<obfuscator>` appended for a twin."""
    last = (repo_path or "").rstrip("/").rsplit("/", 1)[-1].split(".obf-", 1)[0]
    return last[len("mut-"):] if last.startswith("mut-") else last


def run_key(spec) -> tuple[str, str, str]:
    """(generator, generator_model, generator_version): the columns score_one writes and
    caches on. Entries can share a generator_version (nat3-nemotron, nat3-claude-opus-4-6)."""
    return spec.generator, spec.generator_model, spec.generator_version


def done_sample_ids(conn, key: tuple[str, str, str]) -> set[str]:
    """Samples that already have a row for this run_key (any outcome stored)."""
    return {sid for (sid,) in conn.execute(
        "SELECT DISTINCT sample_id FROM generator_verdicts "
        "WHERE generator = ? AND generator_model = ? AND nat_version = ?", key)}


def select_todo(conn, key: tuple[str, str, str], samples: str = "canonical",
                skip_seeds=(), skip_forms=(), sample_ids=(), limit: int | None = None,
                include_unadmitted: bool = False) -> tuple[list[dict], dict]:
    """(samples to score in seed, sample order; counts of those left out). key: run_key.

    Unadmitted samples (truth not in ADMITTED_TRUTH) are left out and counted as
    `unadmitted` before the other filters, --sample-id ones included, unless
    include_unadmitted."""
    done = done_sample_ids(conn, key)
    todo, counts = [], {"done": 0, "skipped": 0, "unadmitted": 0}
    rows = sorted(biv.selected_samples(conn, True, None),
                  key=lambda r: (r["seed_id"] or "", r["sample_id"]))
    for r in rows:
        if sample_ids:
            if r["sample_id"] not in sample_ids:
                continue
        elif int(bool(r["held_out"])) not in SAMPLE_SETS[samples]:
            continue
        if not include_unadmitted and r["vex_status"] not in ADMITTED_TRUTH:
            counts["unadmitted"] += 1
            continue
        if (any(fnmatch(r["seed_id"] or "", g) for g in skip_seeds)
                or any(fnmatch(sample_form(r["repo_path"]), g) for g in skip_forms)):
            counts["skipped"] += 1
            continue
        if r["sample_id"] in done:
            counts["done"] += 1
            continue
        todo.append(r)
    return (todo[:limit] if limit is not None else todo), counts


def short_verdict(out: dict) -> tuple[int, str]:
    """(rc, one-line verdict) of a score_one result."""
    res = out["result"]
    if out["outcome"] == "cached":
        c = out["cached"]
        return 0, f"CACHED -> mapped=({c['mapped_status']}, {c['mapped_justification'] or '-'})"
    if out["outcome"] == "failed":
        tail = str(res.raw_blob.get("error") or res.raw_blob.get("log_tail", ""))
        return res.rc, "FAILED " + " ".join(tail[-160:].split())
    return 0, (f"raw=({res.status_raw}, {res.label_raw}) -> mapped=({res.mapped_status}, "
               f"{res.mapped_justification or '-'}) {res.elapsed:.0f}s")


def vexds_commit() -> str:
    """HEAD of the vexds checkout, `+dirty` when tracked files differ from it."""
    rev = dbmod.current_git_rev() or "unknown"
    try:
        dirty = subprocess.run(["git", "-C", str(REPO_ROOT), "status", "--porcelain",
                                "--untracked-files=no"], capture_output=True, text=True,
                               timeout=10).stdout.strip()
    except Exception:
        dirty = ""
    return rev + ("+dirty" if dirty else "")


def _now() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


def _say(line: str) -> None:
    print(line, flush=True)
    log.info(line)


def _unadmitted(n: int, args) -> str:
    return ("unadmitted included" if args.include_unadmitted
            else f"skipped unadmitted {n}")


def run_dataset(dataset: Path, spec, args) -> dict:
    """Score one dataset; return {"new", "cached", "failed": [ids], "todo", "done", "skipped",
    "unadmitted"}."""
    conn = dbmod.connect(dataset / "vexds.db")
    todo, counts = select_todo(conn, run_key(spec), args.samples, args.skip_seed,
                               args.skip_form, args.sample_id, args.limit,
                               args.include_unadmitted)
    stats = {"new": 0, "cached": 0, "failed": [], "todo": len(todo), **counts}
    _say(f"TODO {dataset.name} {len(todo)} (already done {counts['done']}, "
         f"skipped {counts['skipped']}, {_unadmitted(counts['unadmitted'], args)})")
    if args.dry_run or not todo:
        for s in todo if args.dry_run else []:
            print(f"  {s['sample_id']}  {s['seed_id']}  {sample_form(s['repo_path'])}"
                  f"{'  (twin)' if s['held_out'] else ''}")
        conn.close()
        return stats

    runner = Nat3Runner(spec, dataset, run_id=f"{args.run_tag}-{dataset.name}")
    runner.preflight()
    runner.setup()
    handler = logging.FileHandler(runner.run_dir / "run.log")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-5s %(name)s :: %(message)s"))
    logging.getLogger().addHandler(handler)
    src = spec.raw.get("blueprint_source") or {}
    with open(runner.run_dir / "RUN.txt", "a") as f:
        f.write(f"start: {_now()}\n"
                f"command: vexds nat3 run {shlex.join(args.argv)}\n"
                f"vexds commit: {vexds_commit()}\n"
                f"generator: {spec.name}\n"
                f"generator_version: {spec.generator_version}\n"
                f"image: {runner.image}\n"
                f"blueprint: {src.get('repo', 'tag')}@{src.get('commit', spec.raw.get('blueprint_tag', '3.0.0'))}"
                f" config {blueprint_config_path(spec.raw)}\n"
                f"samples: {len(todo)} to do ({args.samples}), {counts['done']} already done, "
                f"{counts['skipped']} skipped, {_unadmitted(counts['unadmitted'], args)}\n")
    recorder = dbmod.Recorder(conn, Path("."))
    end = "interrupted"
    try:
        for i, s in enumerate(todo, 1):
            sid = s["sample_id"]
            _say(f"START {dataset.name} {sid} [{i}/{len(todo)}] {_now()}")
            try:
                out = score_one(conn, dataset, recorder, runner, spec, s, label=f"[{i}/{len(todo)}]")
                rc, verdict = short_verdict(out)
                if out["outcome"] in ("new", "cached"):
                    stats[out["outcome"]] += 1
            except (Exception, SystemExit) as e:      # a leak refusal is a SystemExit
                log.exception("%s: not scored", sid)
                rc, verdict = 1, f"ERROR {type(e).__name__}: " + " ".join(str(e)[:200].split())
            if rc != 0:
                stats["failed"].append(sid)
            _say(f"DONE {dataset.name} {sid} rc={rc} {_now()} {verdict} "
                 f"truth=({s['vex_status']}, {s['justification'] or '-'})")
        end = "end"
    finally:
        runner.teardown()
        conn.close()
        with open(runner.run_dir / "RUN.txt", "a") as f:
            f.write(f"{end}: {_now()}: new {stats['new']}, cached {stats['cached']}, failed "
                    f"{len(stats['failed'])}{(' ' + ' '.join(stats['failed'])) if stats['failed'] else ''}\n\n")
        logging.getLogger().removeHandler(handler)
        handler.close()
    return stats


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, action="append", required=True,
                    help="dataset dir with a vexds.db (repeatable; run in the order given)")
    ap.add_argument("--generator", required=True, help="a `tool: nat3` entry of configs/generators.yml")
    ap.add_argument("--run-tag", required=True,
                    help="run name; outputs go to <dataset>/nat3_runs/<run-tag>-<dataset>/")
    ap.add_argument("--samples", choices=tuple(SAMPLE_SETS), default="canonical",
                    help="canonical (held_out=0, default), twins (held_out=1) or all")
    ap.add_argument("--skip-seed", action="append", default=[], metavar="GLOB",
                    help="leave out samples whose seed id matches (repeatable)")
    ap.add_argument("--skip-form", action="append", default=[], metavar="GLOB",
                    help="leave out samples whose form (synth or the mutation form, twins "
                         "included) matches (repeatable)")
    ap.add_argument("--sample-id", action="append", default=[],
                    help="only these samples, whatever --samples says (repeatable)")
    ap.add_argument("--limit", type=int, help="at most N samples per dataset")
    ap.add_argument("--include-unadmitted", action="store_true",
                    help="also run the unadmitted samples (truth neither affected nor "
                         "not_affected: under_investigation, fixed or none, so no ground "
                         "truth); skipped by default")
    ap.add_argument("--dry-run", action="store_true", help="list what would run, run nothing")
    args = ap.parse_args(argv)
    args.argv = list(sys.argv[1:] if argv is None else argv)
    logging.getLogger().setLevel(logging.INFO)

    spec = load_generator(args.generator)
    if spec.tool != "nat3":
        raise SystemExit(f"{spec.name} is `tool: {spec.tool}`, not nat3")
    if not spec.enabled:
        raise SystemExit(f"generator {spec.name!r} is disabled in the registry")
    for d in args.dataset:
        if not (d / "vexds.db").is_file():           # connect() would create one
            raise SystemExit(f"no vexds.db in {d}")

    _say(f"RUN {spec.name} tag={args.run_tag} samples={args.samples} {_now()}")
    total = {"new": 0, "cached": 0, "failed": []}
    for d in args.dataset:
        st = run_dataset(d.resolve(), spec, args)
        for k in ("new", "cached"):
            total[k] += st[k]
        total["failed"] += st["failed"]
        _say(f"SUMMARY {d.resolve().name}: {st['todo']} to do, new {st['new']}, cached "
             f"{st['cached']}, failed {len(st['failed'])}, already done {st['done']}, "
             f"skipped {st['skipped']}, {_unadmitted(st['unadmitted'], args)}")
    _say(f"ALL-DONE {_now()} new {total['new']}, failed {len(total['failed'])}"
         + (": " + " ".join(total["failed"]) if total["failed"] else ""))
    return 1 if total["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
