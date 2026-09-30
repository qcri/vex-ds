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

from vexds.spec.models import load_seed  # noqa: E402
from vexds.build.prompt import TARGET_APP, TARGET_POC, build_messages  # noqa: E402

OUT = REPO / "tests" / "fixtures" / "golden_prompts"
PLACEHOLDER_APP = {"app.py": "<<< the generated app.py is interpolated here at run time >>>\n"}


def render(seed_file: str, target: str) -> str:
    seed = load_seed(REPO / seed_file)
    kwargs = {"app_files": PLACEHOLDER_APP} if target == TARGET_POC else {}
    msgs = build_messages(seed, target, **kwargs)
    return "===SYSTEM===\n" + msgs[0]["content"] + "\n===USER===\n" + msgs[1]["content"]


def seed_files() -> list[str]:
    return sorted(
        str(Path(p).relative_to(REPO))
        for p in glob.glob(str(REPO / "datasets" / "paper10*" / "spec" / "seeds" / "*.yaml"))
        + glob.glob(str(REPO / "tests" / "fixtures" / "seeds" / "*.yaml"))
    )


def main() -> None:
    for old in OUT.glob("*.txt"):
        old.unlink()
    manifest = []
    for sf in seed_files():
        seed = load_seed(REPO / sf)
        for target in (TARGET_APP, TARGET_POC):
            body = render(sf, target)
            fn = f"{Path(sf).stem}.{target}.txt"
            # Seeds committed in two places share an id and render identically;
            # the last write wins and the content is the same (asserted by test).
            (OUT / fn).write_text(body)
            manifest.append({"seed_file": sf, "seed_id": seed.seed_id, "target": target,
                             "snapshot": fn, "bytes": len(body)})
    (OUT / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {len(manifest)} manifest entries, {len(list(OUT.glob('*.txt')))} snapshot files")


if __name__ == "__main__":
    main()
