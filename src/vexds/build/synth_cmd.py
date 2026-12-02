"""`vexds synth`: run ONE synthesis target for one seed, and write what it made.

    vexds synth --seed <seed.yaml> --target app --out <dir>
    vexds synth --seed <seed.yaml> --target poc --app-from <dir> --out <dir>

`app` is a function of the seed alone. `poc` also needs a concrete app
(`--app-from`), which makes this the way to get a generated PoC for a staged
fixture, for an app reused from an older dataset, or for an already-admitted app
after a new probe is added -- none of which can get one in a `vexds build` run.

`--app-from` is either a directory holding `app.py` (and any wrapper package), or
a built dataset's seed folder (`<dataset>/<seed_id>`), whose `synth/code/` is used.

A combined `--target both` is deliberately absent: running the two as separate
calls is what makes app-difficulty and exploit-difficulty separately measurable
(decision 1 of wiki/decisions/2026-09-29-vdyn-rework.md).
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from vexds.build.prompt import TARGET_APP, TARGET_POC
from vexds.build.synth import read_app_dir, synthesize
from vexds.spec.models import load_seed
from vexds.store.progstore import find_program_dir

log = logging.getLogger("vexds.synth")


def resolve_app_dir(app_from: Path) -> Path:
    """The directory holding the app's source for `--app-from`."""
    app_from = Path(app_from)
    for candidate in (app_from, find_program_dir(app_from, "synth") / "code", app_from / "code"):
        if (candidate / "app.py").is_file():
            return candidate
    raise FileNotFoundError(
        f"no app.py under {app_from} (looked in ., D/synth/code/, synth/code/ and code/)")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="vexds synth", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", required=True, type=Path, help="a seed .yaml, or a schema v2 seed directory")
    ap.add_argument("--target", required=True, choices=(TARGET_APP, TARGET_POC))
    ap.add_argument("--app-from", type=Path, default=None,
                    help="poc target: the app to exploit (a directory with app.py, or "
                         "a built dataset's seed folder)")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--model", default=None, help="override the backend's default model")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)-5s %(message)s")
    if args.target == TARGET_POC and args.app_from is None:
        ap.error("--target poc needs --app-from (the concrete app to exploit)")
    if args.target == TARGET_APP and args.app_from is not None:
        ap.error("--app-from only applies to --target poc; the app is built from the seed alone")

    seed = load_seed(args.seed)
    args.out.mkdir(parents=True, exist_ok=True)

    if args.target == TARGET_APP:
        res = synthesize(seed, TARGET_APP, model=args.model)
        for rel, content in res.app_files.items():
            dst = args.out / "code" / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(content)
        written = [str(args.out / "code" / rel) for rel in res.app_files]
    else:
        app_dir = resolve_app_dir(args.app_from)
        res = synthesize(seed, TARGET_POC, given=read_app_dir(app_dir), model=args.model)
        (args.out / "poc.py").write_text(res.poc_py)
        written = [str(args.out / "poc.py")]

    summary = {"seed": seed.seed_id, "target": args.target, "written": written,
               "provenance": res.provenance(),
               "tokens": {t: list(res.tokens(t)) for t in res.targets}}
    (args.out / f"synth.{args.target}.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main(sys.argv[1:])
