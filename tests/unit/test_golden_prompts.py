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


def test_a_template_change_comes_with_a_version_bump() -> None:
    """P11: each target's template is fingerprinted from fixed fixture seeds; a
    fingerprint that moved needs a new PROMPT_VERSIONS entry (regenerate.py
    refuses otherwise), so `version` in sample.json always names the template."""
    from vexds.build.synth import PROMPT_VERSIONS
    recorded = json.loads((GOLDEN / "VERSIONS.json").read_text())
    for target in ("app", "poc"):
        assert recorded[target]["version"] == PROMPT_VERSIONS[target], target
        assert recorded[target]["fingerprint"] == _regen.fingerprint(target), (
            f"the {target} prompt template changed: bump PROMPT_VERSIONS[{target!r}] in "
            f"build/synth.py, then run tests/fixtures/golden_prompts/regenerate.py")



def test_the_fingerprint_covers_every_branch_of_the_template() -> None:
    """#42 review point 9: one fingerprint seed per PoC interface and a transitive
    one, so a wording change in any branch of build/prompt.py moves a fingerprint."""
    from vexds.spec.models import is_transitive, load_seed
    seeds = [load_seed(REPO / sf) for sf in _regen.FINGERPRINT_SEEDS]
    assert {s.synth.poc.transport for s in seeds} == {"http", "stdin", "argv", "env", "file"}
    assert any(is_transitive(s) for s in seeds)
    # #42 review, round 2 (P11): the SSRF effect line and "(none listed)".
    seeds += [_regen.variant(sf, ch) for sf, ch in _regen.FINGERPRINT_VARIANTS]
    assert {s.verification.v_dyn.witness for s in seeds} == {"filesystem", "ssrf_canary"}
    assert any(not s.cve.location.safe_alternatives for s in seeds)
