"""vexds nat3 run: score datasets with a `tool: nat3` registry entry, one sample at a time.

Replaces the bash loops of the 2026-11 NAT runs (nat-smoke/run-*.sh, nat-gemma/run-gemma*.sh).
Per dataset:
  - picks the samples to do: canonical (held_out = 0), twins (held_out = 1) or all, minus
    --skip-seed / --skip-form matches, minus every sample that already has a
    generator_verdicts row for the entry's generator_version (so a rerun resumes);
  - scores them strictly one at a time through `vexds score`'s own step (score.score_one),
    with run id <run-tag>-<dataset dir name>, so the outputs land in
    <dataset>/nat3_runs/<run-tag>-<dataset>/;
  - a failed sample records nothing (the next run retries it) and the loop goes on;
  - prints START and DONE (rc + short verdict) per sample and a summary; the full log goes
    to run.log, and RUN.txt gets the vexds commit, the entry and the start/end times;
  - for an entry that needs the search shim (*-searxng), checks search before every sample
    (search_health) and stops the whole run, exit code 3, when search is failing.

--sample-id selects those samples whatever --samples says. --skip-seed and --skip-form are
shell-style patterns (fnmatch) on the seed id and on the sample's form: `synth` or the
mutation form of its program (e.g. vcnp_dummy_function), the same for its twins.

Usage:
    vexds nat3 run --generator nat3-cisa-gemma4-26b-a4b --run-tag cisa1 --samples canonical \\
        --dataset datasets/<d1> [--dataset datasets/<d2> ...] \\
        [--skip-seed 'pyyaml-*'] [--skip-form vcnp_dummy_function] \\
        [--sample-id ID ...] [--limit N] [--dry-run]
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
from vexds.evaluate.generators.nat3 import search_health
from vexds.evaluate.generators.nat3.runner import Nat3Runner, blueprint_config_path
from vexds.evaluate.generators.registry import load_generator
from vexds.evaluate.score import score_one
from vexds.paths import REPO_ROOT
from vexds.store import db as dbmod

log = logging.getLogger("nat3.run")

SAMPLE_SETS = {"canonical": (0,), "twins": (1,), "all": (0, 1)}


class SearchUnhealthy(Exception):
    """The web search an entry needs is failing: stop before the next sample."""


def search_gate(spec) -> None:
    """For an entry that needs the search shim: refuse to start a sample unless search
    works (`vexds nat3 search-health`: the shim answers, is the version the entry names,
    is not degraded, and its recent zero-result rate is below the threshold)."""
    if not search_health.uses_shim(spec):
        return
    ok, line = search_health.check(
        want_version=search_health.shim_version_of(spec.generator_version))
    if not ok:
        raise SearchUnhealthy(line)
    log.info("search: %s", line)


def sample_form(repo_path: str | None) -> str:
    """`synth` or the mutation form of a sample's program, from its repo_path:
    <seed>/synth, <seed>/mut-<form>, and `.obf-<obfuscator>` appended for a twin."""
    last = (repo_path or "").rstrip("/").rsplit("/", 1)[-1].split(".obf-", 1)[0]
    return last[len("mut-"):] if last.startswith("mut-") else last


def done_sample_ids(conn, generator_version: str) -> set[str]:
    """Samples that already have a row for this generator_version (any outcome stored)."""
    return {sid for (sid,) in conn.execute(
        "SELECT DISTINCT sample_id FROM generator_verdicts WHERE nat_version = ?",
        (generator_version,))}


def select_todo(conn, generator_version: str, samples: str = "canonical",
                skip_seeds=(), skip_forms=(), sample_ids=(), limit: int | None = None
                ) -> tuple[list[dict], dict]:
    """(samples to score in seed, sample order; counts of those left out)."""
    done = done_sample_ids(conn, generator_version)
    todo, counts = [], {"done": 0, "skipped": 0}
    rows = sorted(biv.selected_samples(conn, True, None),
                  key=lambda r: (r["seed_id"] or "", r["sample_id"]))
    for r in rows:
        if sample_ids:
            if r["sample_id"] not in sample_ids:
                continue
        elif int(bool(r["held_out"])) not in SAMPLE_SETS[samples]:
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


def run_dataset(dataset: Path, spec, args) -> dict:
    """Score one dataset; return {"new", "cached", "failed": [ids], "todo", "done", "skipped"}."""
    conn = dbmod.connect(dataset / "vexds.db")
    todo, counts = select_todo(conn, spec.generator_version, args.samples, args.skip_seed,
                               args.skip_form, args.sample_id, args.limit)
    stats = {"new": 0, "cached": 0, "failed": [], "todo": len(todo), **counts}
    _say(f"TODO {dataset.name} {len(todo)} (already done {counts['done']}, "
         f"skipped {counts['skipped']})")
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
                f"{counts['skipped']} skipped\n")
    recorder = dbmod.Recorder(conn, Path("."))
    end = "interrupted"
    try:
        for i, s in enumerate(todo, 1):
            sid = s["sample_id"]
            try:
                search_gate(spec)
            except SearchUnhealthy as e:
                _say(f"SEARCH-UNHEALTHY {dataset.name} before {sid} [{i}/{len(todo)}] {_now()}: {e}")
                end = "stopped: search unhealthy"
                raise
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
        try:
            st = run_dataset(d.resolve(), spec, args)
        except SearchUnhealthy:
            _say(f"STOPPED {_now()}: web search is failing (vexds nat3 search-health); fix it and "
                 f"rerun the same command, it resumes. new {total['new']}, failed {len(total['failed'])}")
            return 3
        for k in ("new", "cached"):
            total[k] += st[k]
        total["failed"] += st["failed"]
        _say(f"SUMMARY {d.resolve().name}: {st['todo']} to do, new {st['new']}, cached "
             f"{st['cached']}, failed {len(st['failed'])}, already done {st['done']}, "
             f"skipped {st['skipped']}")
    _say(f"ALL-DONE {_now()} new {total['new']}, failed {len(total['failed'])}"
         + (": " + " ".join(total["failed"]) if total["failed"] else ""))
    return 1 if total["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
