#!/usr/bin/env python3
"""Regenerate the golden synth-prompt snapshots.

Run from the repo root after an INTENDED change to a synth prompt builder:

    python tests/fixtures/golden_prompts/regenerate.py

then `git diff` the snapshots -- every change here is a change to what the
synth model is asked, so it must be reviewed like a prompt edit. The matching
test is tests/unit/test_golden_prompts.py; the two share the _render logic
below verbatim, so a drift between them is a bug in one of the two.
"""

from __future__ import annotations

import glob
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))

from vexds.spec.models import load_seed  # noqa: E402
from vexds.build.synth import _build_messages  # noqa: E402
from vexds.build.synth_transitive import SYSTEM as T_SYSTEM, _build_task  # noqa: E402

OUT = REPO / "tests" / "fixtures" / "golden_prompts"


def render(seed_file: str) -> tuple[str, str]:
    seed = load_seed(REPO / seed_file)
    if seed.app is not None:
        return "transitive", "===SYSTEM===\n" + T_SYSTEM + "\n===USER===\n" + _build_task(seed)
    msgs = _build_messages(seed)
    return "direct", "===SYSTEM===\n" + msgs[0]["content"] + "\n===USER===\n" + msgs[1]["content"]


def main() -> None:
    for old in OUT.glob("*.txt"):
        old.unlink()
    seed_files = sorted(
        str(Path(p).relative_to(REPO))
        for p in glob.glob(str(REPO / "datasets" / "paper10*" / "spec" / "seeds" / "*.yaml"))
        + glob.glob(str(REPO / "tests" / "fixtures" / "seeds" / "*.yaml"))
    )
    manifest = []
    for sf in seed_files:
        seed = load_seed(REPO / sf)
        kind, body = render(sf)
        fn = f"{Path(sf).stem}.{kind}.txt"
        # Seeds committed in two places share an id and render identically; the
        # last write wins and the content is the same, asserted by the test.
        (OUT / fn).write_text(body)
        manifest.append({"seed_file": sf, "seed_id": seed.seed_id, "kind": kind,
                         "snapshot": fn, "bytes": len(body)})
    (OUT / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {len(manifest)} manifest entries, {len(list(OUT.glob('*.txt')))} snapshot files")


if __name__ == "__main__":
    main()
