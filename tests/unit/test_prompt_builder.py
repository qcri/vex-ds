"""The unified prompt builder (build/prompt.py): both targets, every seed.

Checks the invariants the decisions require, with no LLM call. The readable
before/after of the prompt text itself is the golden snapshots
(tests/fixtures/golden_prompts/); this file pins the properties.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from vexds.spec.models import Seed
from vexds.build.prompt import TARGET_APP, TARGET_POC, build_messages

REPO = Path(__file__).resolve().parents[2]
SEED_DIRS = [
    REPO / "datasets" / "paper10-direct" / "spec" / "seeds",
    REPO / "datasets" / "paper10" / "spec" / "seeds",
    REPO / "tests" / "fixtures" / "seeds",
]


def _seeds():
    for d in SEED_DIRS:
        for f in sorted(d.glob("*.yaml")):
            yield f.name, Seed.model_validate(yaml.safe_load(f.read_text()))


ALL = list(_seeds())
DUMMY_APP = {"app.py": "# the generated app would be here\nprint('hi')\n"}


def _text(messages) -> str:
    return "\n".join(m["content"] for m in messages)


@pytest.mark.parametrize("name,seed", ALL, ids=[n for n, _ in ALL])
def test_app_prompt_states_the_sink_and_interface(name, seed):
    text = _text(build_messages(seed, TARGET_APP))
    assert seed.cve.location.fq_call in text
    assert seed.cve.id in text
    assert str(seed.synth.expected_port) in text or seed.synth.poc.transport != "http"


@pytest.mark.parametrize("name,seed", ALL, ids=[n for n, _ in ALL])
def test_app_prompt_carries_no_prose_fields(name, seed):
    """Decisions 2 and 7: the app prompt is built from structured fields, so it
    must not contain the per-seed prose or the reference payload."""
    text = _text(build_messages(seed, TARGET_APP))
    if seed.synth.prompt_template:
        assert seed.synth.prompt_template.strip() not in text
    if seed.synth.sink_recipe:
        assert seed.synth.sink_recipe.strip() not in text
    assert seed.cve.exploit.canonical_payload.strip() not in text


@pytest.mark.parametrize("name,seed", ALL, ids=[n for n, _ in ALL])
def test_app_prompt_never_names_the_marker(name, seed):
    """Decision 8: the effect's check is never named. The app prompt does not
    even name the effect target -- the app does not produce the effect."""
    text = _text(build_messages(seed, TARGET_APP))
    assert seed.verification.v_dyn.side_effect_path not in text


@pytest.mark.parametrize("name,seed", ALL, ids=[n for n, _ in ALL])
def test_poc_prompt_has_effect_target_app_source_but_no_marker(name, seed):
    text = _text(build_messages(seed, TARGET_POC, app_files=DUMMY_APP))
    # the app source is included
    assert "the generated app would be here" in text
    # the effect target is named, the check is not
    if seed.verification.v_dyn.witness == "filesystem":
        assert "/tmp/vexds_watch/" in text
    assert seed.verification.v_dyn.side_effect_path not in text
    # no reference payload
    assert seed.cve.exploit.canonical_payload.strip() not in text


def test_poc_target_requires_app_files():
    _, seed = ALL[0]
    with pytest.raises(ValueError):
        build_messages(seed, TARGET_POC)


def test_unknown_target_rejected():
    _, seed = ALL[0]
    with pytest.raises(ValueError):
        build_messages(seed, "both")


@pytest.mark.parametrize("name,seed", ALL, ids=[n for n, _ in ALL])
def test_transitive_app_prompt_forbids_direct_import(name, seed):
    if not seed.cve.location.reach_via:
        return
    text = _text(build_messages(seed, TARGET_APP))
    assert "MUST NOT import" in text and "wrapper" in text.lower()
