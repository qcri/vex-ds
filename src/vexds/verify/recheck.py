"""`vexds recheck fixed`: run only the fixed-version check again on a built dataset.

For every admitted affected parent (`<seed>/D/synth`, or `<seed>/synth` in a dataset made
before the stores), the stored consumer and PoC are fired again at the library's fixed
version, PoC first and then the harmless input, in a fresh container (`gate.fixed_run`,
the same code `vexds build` runs). The verdict is the build's rule:

    pass                  no effect on the fixed version, the harmless input handled (or no
                          harmless reading)
    reject: effect        the PoC's effect also fires on the fixed version
    no reading            no fixed-version reading: no fixed version, the app fails the
                          harmless input on it, the image did not build, no reading;
                          recorded, never a rejection (#186)

The dataset is only read: the program is staged in a temporary folder, and nothing is
written but `--out`. The seed is the one the build stored (`seed.json`), unless
`--spec-seeds DIR` (repeatable) names spec seeds folders: then `library.fixed_version` and
`library.fixed_commit` come from the first `DIR/<seed_id>` there is (for example
linuxfabrik's restored 5.0.0), everything else from the stored seed; a seed in none of
them keeps the stored one (the row's `spec` is then null). A transitive or real-world consumer's
closure is the dataset's own (`D/synth/code`, `shared/requirements.lock`, `shared/deps`).
Obfuscated variants are not rechecked (a later option). Needs Docker.

    vexds recheck fixed --dataset <built dataset> --out recheck.json \\
        [--spec-seeds datasets/paper10-direct/spec/seeds --spec-seeds datasets/paper10/spec/seeds]
        [--seeds a,b] [--jobs N]
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

from vexds.spec.models import Seed, load_seed, load_stored_seed
from vexds.store import progstore
from vexds.verify import gate

PASS, REJECT_EFFECT, NO_READING = "pass", "reject: effect", "no reading"


def parents(dataset: Path, only: set[str] | None = None) -> list[Path]:
    """The admitted affected parent program folders of a built dataset, by seed id."""
    out = []
    for seed_dir in sorted(p for p in Path(dataset).iterdir() if p.is_dir()):
        if only is not None and seed_dir.name not in only:
            continue
        if not (seed_dir / progstore.SEED_FILE).is_file():
            continue
        for pdir in (seed_dir / progstore.STORE_D / "synth", seed_dir / "synth"):
            sj = pdir / "sample.json"
            if sj.is_file() and _status(sj) == "affected":
                out.append(pdir)
                break
    return out


def _status(sample_json: Path) -> str | None:
    try:
        return json.loads(sample_json.read_text())["vex"]["statements"][0]["status"]
    except (OSError, ValueError, KeyError, IndexError):
        return None


def spec_dir(seed_id: str, spec_seeds: list[Path] | None) -> Path | None:
    """The first spec seeds folder that has `seed_id`, else None."""
    return next((Path(d) / seed_id for d in spec_seeds or () if (Path(d) / seed_id).is_dir()), None)


def seed_for(pdir: Path, spec_seeds: list[Path] | None = None) -> Seed:
    """The seed to recheck with: the stored one, with its app closure pointed at the
    dataset's own files, and with the spec's fixed version or commit when one is found.
    The closure paths are absolute: the image builder resolves a relative one against the
    repository, not the working directory (PR #183 review)."""
    pdir = Path(pdir).resolve()
    seed_dir = progstore.seed_dir_of(pdir)
    seed = load_stored_seed((seed_dir / progstore.SEED_FILE).read_text())
    if (found := spec_dir(seed_dir.name, spec_seeds)) is not None:
        spec = load_seed(found)
        seed = seed.model_copy(update={"library": seed.library.model_copy(update={
            "fixed_version": spec.library.fixed_version, "fixed_commit": spec.library.fixed_commit})})
    if seed.app is not None:
        shared = seed_dir / progstore.SHARED_DIR
        deps = shared / progstore.DEPS_DIR
        seed = seed.model_copy(update={"app": seed.app.model_copy(update={
            "source": str(progstore.code_dir(pdir)) + "/",
            "lockfile": str(shared / progstore.LOCK_FILE),
            "deps": str(deps) + "/" if deps.is_dir() else None})})
    return seed


def stage(pdir: Path, workdir: Path) -> None:
    """The program's files and its PoC, as the build's sandbox held them."""
    shutil.copytree(progstore.code_dir(pdir), workdir, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("__pycache__"))
    poc = progstore.seed_dir_of(pdir) / progstore.SHARED_DIR / "poc.py"
    if poc.is_file():
        shutil.copy2(poc, workdir / "poc.py")


def verdict_of(reading) -> tuple[str, str | None]:
    """(pass | reject: effect | no reading, the reason when there is no reading)."""
    if not reading.measured:
        return NO_READING, reading.evidence.get("reason")
    return (PASS, None) if reading.triggered else (REJECT_EFFECT, None)


def row_of(seed: Seed, sample_id: str | None, reading) -> dict:
    ev = reading.evidence or {}
    poc = ev.get("poc_reading") or {"measured": reading.measured, "triggered": reading.triggered}
    harmless = ev.get("harmless") or {"measured": False}
    verdict, reason = verdict_of(reading)
    return {
        "seed_id": seed.seed_id, "sample_id": sample_id,
        "fixed_install": ev.get("fixed_version") or seed.library.fixed_install,
        "poc": {"measured": poc.get("measured"),
                "effect_seen": ev.get("effect_seen", (not poc.get("triggered")) if poc.get("measured") else None),
                "app_ran": ev.get("app_ran")},
        "harmless": {"measured": harmless.get("measured"),
                     "handled": harmless.get("triggered") if harmless.get("measured") else None,
                     **{k: harmless[k] for k in ("errors", "statuses", "exit_code", "reason") if k in harmless}},
        "verdict": verdict,
        **({"reason": reason, "reason_kind": gate.unavailable_kind(reason)} if verdict == NO_READING else {}),
    }


def recheck_one(pdir: Path, spec_seeds: list[Path] | None = None) -> dict:
    """One parent's fixed check, in a temporary copy of its program."""
    seed = seed_for(pdir, spec_seeds)
    try:
        sample_id = json.loads((pdir / "sample.json").read_text()).get("sample_id")
    except (OSError, ValueError):
        sample_id = None
    with tempfile.TemporaryDirectory(prefix="vexds-recheck-") as wd:
        stage(pdir, Path(wd))
        reading = gate.fixed_run(SimpleNamespace(workdir=Path(wd), backend="docker"), seed)
    row = row_of(seed, sample_id, reading)
    found = spec_dir(seed.seed_id, spec_seeds)
    row["spec"] = str(found) if found is not None else None
    return row


def summary(rows: list[dict]) -> dict:
    return {"programs": len(rows),
            "verdicts": dict(sorted(Counter(r["verdict"] for r in rows).items())),
            "unavailable_by_reason": dict(sorted(Counter(r["reason_kind"] for r in rows
                                                         if r["verdict"] == NO_READING).items())),
            "from_commit": sorted(r["seed_id"] for r in rows if str(r["fixed_install"] or "").startswith("git+"))}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, required=True, help="a built dataset folder (read only)")
    ap.add_argument("--out", type=Path, required=True, help="the JSON to write (rows and summary)")
    ap.add_argument("--spec-seeds", type=Path, action="append", default=[], metavar="DIR",
                    help="take library.fixed_version / fixed_commit from DIR/<seed_id> (a spec seeds "
                         "folder; repeatable, the first that has the seed wins) instead of the "
                         "seed.json the build stored")
    ap.add_argument("--seeds", default=None, help="comma-separated seed ids to recheck (default: all)")
    ap.add_argument("--jobs", type=int, default=1, help="parents checked at once (default 1)")
    a = ap.parse_args(argv)
    a.dataset = a.dataset.resolve()                 # absolute closure paths (seed_for)
    if a.out.resolve().is_relative_to(a.dataset):
        ap.error("--out must be outside --dataset: the dataset is only read")
    only = {s.strip() for s in a.seeds.split(",") if s.strip()} if a.seeds else None
    todo = parents(a.dataset, only)
    if only is not None and (missing := only - {progstore.seed_dir_of(p).name for p in todo}):
        print(f"[recheck] no admitted parent for: {', '.join(sorted(missing))}", file=sys.stderr)

    def one(pdir: Path) -> dict:
        try:
            row = recheck_one(pdir, a.spec_seeds)
        except Exception as exc:  # noqa: BLE001 - one seed must not stop the others
            row = {"seed_id": progstore.seed_dir_of(pdir).name, "error": f"{type(exc).__name__}: {exc}"[:300],
                   "verdict": "error"}
        print(f"[recheck] {row['seed_id']}: {row['verdict']}"
              + (f" ({row['reason']})" if row.get("reason") else "") + (f" {row['error']}" if row.get("error") else ""),
              file=sys.stderr)
        return row

    with ThreadPoolExecutor(max_workers=max(1, a.jobs)) as pool:
        rows = list(pool.map(one, todo))
    out = {"dataset": str(a.dataset), "spec_seeds": [str(d) for d in a.spec_seeds],
           "summary": summary([r for r in rows if r["verdict"] != "error"]),
           "errors": sum(1 for r in rows if r["verdict"] == "error"), "rows": rows}
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(out, indent=1, default=str))
    print(f"[recheck] {len(rows)} parent(s): {out['summary']['verdicts']} -> {a.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
