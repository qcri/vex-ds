#!/usr/bin/env python3
"""Regenerate the golden synth-prompt snapshots.

One file per seed per target (`<seed-file-stem>.app.txt`, `.poc.txt`), the exact
prompt the unified builder (build/prompt.py) produces, rendered with no LLM
call. Run from the repo root after an INTENDED prompt change:

    python tests/fixtures/golden_prompts/regenerate.py

then `git diff` the snapshots -- every change here is a change to what the synth
model is asked, so it must be reviewed like a prompt edit. The matching test is
tests/unit/test_golden_prompts.py; the two share `render` below verbatim.

The `poc` target interpolates the concrete app's source. Snapshots use a fixed
placeholder app (PLACEHOLDER_APP) so they are deterministic and pin the builder's
per-seed framing -- the interface, the effect line, the contract, the output
schema -- rather than a particular generated app.
"""

from __future__ import annotations

import glob
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))

from vexds.spec.models import load_seed, seed_paths  # noqa: E402
from vexds.build.prompt import TARGET_APP, TARGET_POC, build_messages  # noqa: E402

OUT = REPO / "tests" / "fixtures" / "golden_prompts"
PLACEHOLDER_APP = {"app.py": "<<< the generated app.py is interpolated here at run time >>>\n"}
#: Where the wrapper's name goes in the prompts of a transitive seed that leaves it to
#: the build (`reach_via: []`): SYNTH names it before the app (#37).
PLACEHOLDER_WRAPPER = "<wrapper>.<function>"


def named(seed):
    """`seed` as the build prompts it: an unnamed wrapper gets PLACEHOLDER_WRAPPER."""
    if seed.cve.location.transitive and not seed.cve.location.reach_via:
        seed = seed.model_copy(deep=True)
        seed.cve.location.reach_via = [PLACEHOLDER_WRAPPER]
    return seed


def render(seed_file: str, target: str) -> str:
    return render_seed(named(load_seed(REPO / seed_file)), target)


def render_seed(seed, target: str, feedback: list[str] | None = None, context=None,
                previous_poc: str | None = None) -> str:
    kwargs = ({"app_files": PLACEHOLDER_APP, "context": context, "previous_poc": previous_poc}
              if target == TARGET_POC else {})
    msgs = build_messages(seed, target, feedback=feedback, **kwargs)
    return "===SYSTEM===\n" + msgs[0]["content"] + "\n===USER===\n" + msgs[1]["content"]


def seed_files() -> list[str]:
    dirs = [*glob.glob(str(REPO / "datasets" / "paper10*" / "spec" / "seeds")),
            REPO / "tests" / "fixtures" / "seeds"]
    return sorted(str(p.relative_to(REPO)) for d in dirs for p in seed_paths(d))


def snapshot_name(seed_file: str, target: str, files: list[str]) -> str:
    """`<stem>.<target>.txt`, prefixed with where the seed lives (`fixtures__`, or
    the dataset, e.g. `paper10-direct__`) when another seed file has the same
    stem: a dataset seed and the framework's fixture copy may differ (#34 moved
    the paper10-direct pyyaml seed to yaml.full_load; the fixture, a fingerprint
    seed, keeps yaml.load), so each gets its own snapshot."""
    stem = Path(seed_file).stem
    if sum(Path(f).stem == stem for f in files) > 1:
        parts = Path(seed_file).parts
        where = "fixtures" if parts[0] == "tests" else parts[1]
        stem = f"{where}__{stem}"
    return f"{stem}.{target}.txt"


def main() -> None:
    write_versions()   # first: refuse before touching any snapshot
    for old in OUT.glob("*.txt"):
        old.unlink()
    manifest = []
    files = seed_files()
    for sf in files:
        seed = load_seed(REPO / sf)
        for target in (TARGET_APP, TARGET_POC):
            body = render(sf, target)
            fn = snapshot_name(sf, target, files)
            (OUT / fn).write_text(body)
            manifest.append({"seed_file": sf, "seed_id": seed.seed_id, "target": target,
                             "snapshot": fn, "bytes": len(body)})
    (OUT / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {len(manifest)} manifest entries, {len(list(OUT.glob('*.txt')))} snapshot files")


# ---- P11: a template change must come with a version bump --------------------

#: Fixed fixture seeds whose rendering stands for each target's TEMPLATE, one per
#: branch the builder takes: an http client, a transitive seed (the TOPOLOGY
#: block), and a payload builder for each CLI interface (stdin, argv, env, file).
#: Their rendered text changes when build/prompt.py changes, and not when other
#: seeds are edited. (Two direct seeds only until the #42 review: a TOPOLOGY or
#: argv/env wording change moved 14 rendered prompts and neither fingerprint.)
FINGERPRINT_SEEDS = ("tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml",
                     "tests/fixtures/seeds/pyyaml_cve_2020_14343_transitive.yaml",
                     "tests/fixtures/seeds/pyyaml_cli_stdin_cve_2020_14343.yaml",
                     "tests/fixtures/seeds/pyyaml_cli_argv_cve_2020_14343.yaml",
                     "tests/fixtures/seeds/pyyaml_cli_env_cve_2020_14343.yaml",
                     "tests/fixtures/seeds/pyyaml_cli_file_cve_2020_14343.yaml")
#: Template branches no fixture seed renders, as in-memory variants of one: (seed
#: file, {dotted field: value}). #42 review, round 2 (P11): the SSRF effect line
#: and an empty safe-alternatives list moved live prompts without moving a
#: fingerprint.
FINGERPRINT_VARIANTS = (
    ("tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml", {"verification.v_dyn.witness": "ssrf_canary"}),
    ("tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml", {"cve.location.safe_alternatives": []}),
)
#: A retry's prompt (#80): the feedback section, which no first attempt renders.
FINGERPRINT_FEEDBACK = ("tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml",
                        ["<<< why attempt 1 was rejected >>>", "<<< why attempt 2 was rejected >>>"])
#: A PoC retry's prompt shows the last rejected poc.py under its feedback (2026-12-23).
PREVIOUS_POC = "<<< the rejected poc.py of attempt 2 >>>\n"
#: The PoC's context (wiki/decisions/2026-11-03-poc-context.md): the advisory and the
#: installed code around the sink, which no fixture seed carries and no offline run reads.
FINGERPRINT_CONTEXT = ("tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml",
                       {"cve.advisory_text": "<<< the advisory's description >>>"},
                       {"library_source": "<<< the sink's source >>>",
                        "dependency_path": "<<< the functions between the app and the sink >>>"})
VERSIONS = OUT / "VERSIONS.json"


def variant(seed_file: str, changes: dict):
    """A fixture seed with some fields replaced, validated like any seed."""
    from vexds.spec.models import Seed
    data = load_seed(REPO / seed_file).model_dump()
    for dotted, value in changes.items():
        *path, last = dotted.split(".")
        node = data
        for key in path:
            node = node[key]
        node[last] = value
    return Seed.model_validate(data)


def fingerprint(target: str) -> str:
    import hashlib
    sf, feedback = FINGERPRINT_FEEDBACK
    text = "\n".join([render(sf, target) for sf in FINGERPRINT_SEEDS]
                     + [render_seed(variant(sf, ch), target) for sf, ch in FINGERPRINT_VARIANTS]
                     + [render_seed(load_seed(REPO / sf), target, feedback, previous_poc=PREVIOUS_POC)]
                     + [t for t in [_render_context(target)] if t])
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _render_context(target: str) -> str:
    """The PoC prompt with its context; nothing for the app, whose prompt has none."""
    from vexds.build.context import PocContext
    if target != TARGET_POC:
        return ""
    sf, changes, ctx = FINGERPRINT_CONTEXT
    return render_seed(variant(sf, changes), target, context=PocContext(**ctx))


def write_versions() -> None:
    """Record each target's version with its template fingerprint. Refuses when
    a template changed but `PROMPT_VERSIONS` did not: bump it in build/synth.py."""
    from vexds.build.synth import PROMPT_VERSIONS
    old = json.loads(VERSIONS.read_text()) if VERSIONS.exists() else {}
    new = {}
    for target in (TARGET_APP, TARGET_POC):
        fp, version = fingerprint(target), PROMPT_VERSIONS[target]
        prev = old.get(target)
        if prev and prev["fingerprint"] != fp and prev["version"] == version:
            raise SystemExit(
                f"the {target} prompt template changed but PROMPT_VERSIONS[{target!r}] is "
                f"still {version}: bump it in src/vexds/build/synth.py and run again")
        new[target] = {"version": version, "fingerprint": fp}
    VERSIONS.write_text(json.dumps(new, indent=2) + "\n")


if __name__ == "__main__":
    main()
