"""Golden-prompt snapshots: the synth prompt for every seed and target,
rendered with no LLM call, committed as text under tests/fixtures/golden_prompts/.

This is the review artifact for the synth-targets prompt change (wiki/decisions/
2026-09-30-synth-targets.md): the two old builders were collapsed into one
section builder (build/prompt.py) whose prompts are built from structured seed
fields, and these snapshots let that change be read as a plain-text diff.

Regenerate after an INTENDED prompt change:
    python tests/fixtures/golden_prompts/regenerate.py
and review the diff -- a change here is a change to what the model is asked.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

# Import the exact renderer the generator uses, so the two cannot drift.
import importlib.util

REPO = Path(__file__).resolve().parents[2]
GOLDEN = REPO / "tests" / "fixtures" / "golden_prompts"
MANIFEST = json.loads((GOLDEN / "MANIFEST.json").read_text())

_spec = importlib.util.spec_from_file_location("_golden_regen", GOLDEN / "regenerate.py")
_regen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_regen)


@pytest.mark.parametrize("entry", MANIFEST, ids=lambda e: e["snapshot"])
def test_prompt_matches_golden(entry: dict) -> None:
    got = _regen.render(entry["seed_file"], entry["target"])
    want = (GOLDEN / entry["snapshot"]).read_text()
    assert got == want, (
        f"synth prompt for {entry['seed_id']} ({entry['target']}) changed; if intended, "
        f"run tests/fixtures/golden_prompts/regenerate.py and review the diff"
    )


def test_manifest_covers_every_seed_and_both_targets() -> None:
    want = {(sf, t) for sf in _regen.seed_files() for t in ("app", "poc")}
    got = {(e["seed_file"], e["target"]) for e in MANIFEST}
    assert got == want
