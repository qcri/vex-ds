"""Golden-prompt snapshots: the synth prompt for every seed, rendered with no
LLM call, committed as text under tests/fixtures/golden_prompts/.

This is the safety net for the synth-targets refactor (wiki/decisions/
2026-09-30-synth-targets.md, wiki/suggestions/synth-targets.md phase 1): the
two prompt builders are being collapsed into one section catalogue, and this
test asserts the unified builder reproduces every current prompt byte-for-byte.
Until the refactor lands it simply pins the current builders.

Regenerate after an INTENDED prompt change:
    python tests/fixtures/golden_prompts/regenerate.py
and review the diff -- a change here is a change to what the model is asked.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vexds.spec.models import load_seed
from vexds.build.synth import _build_messages
from vexds.build.synth_transitive import SYSTEM as T_SYSTEM, _build_task

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "golden_prompts"
MANIFEST = json.loads((GOLDEN / "MANIFEST.json").read_text())
REPO = Path(__file__).resolve().parents[2]


def _render(seed_file: str) -> str:
    """Render a seed's synth prompt exactly as run_synth would assemble it,
    with no network call. Kept identical to regenerate.py."""
    seed = load_seed(REPO / seed_file)
    if seed.app is not None:
        return "===SYSTEM===\n" + T_SYSTEM + "\n===USER===\n" + _build_task(seed)
    msgs = _build_messages(seed)
    return "===SYSTEM===\n" + msgs[0]["content"] + "\n===USER===\n" + msgs[1]["content"]


@pytest.mark.parametrize("entry", MANIFEST, ids=lambda e: e["snapshot"])
def test_prompt_matches_golden(entry: dict) -> None:
    got = _render(entry["seed_file"])
    want = (GOLDEN / entry["snapshot"]).read_text()
    assert got == want, (
        f"synth prompt for {entry['seed_id']} ({entry['kind']}) changed; if intended, "
        f"run tests/fixtures/golden_prompts/regenerate.py and review the diff"
    )


def test_manifest_covers_every_seed() -> None:
    """Every committed seed (dataset + fixture) has a snapshot, so a new seed
    cannot slip in without its prompt being pinned."""
    seed_files = sorted(
        str(p.relative_to(REPO))
        for p in list((REPO / "datasets").glob("paper10*/spec/seeds/*.yaml"))
        + list((REPO / "tests" / "fixtures" / "seeds").glob("*.yaml"))
    )
    covered = sorted(e["seed_file"] for e in MANIFEST)
    assert covered == seed_files
