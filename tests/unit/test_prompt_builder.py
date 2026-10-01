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


# --------------------------------------------------------------------------
# The rules catalogue
# --------------------------------------------------------------------------


def test_every_rule_is_tagged_with_a_known_tag_and_origin():
    from vexds.build.prompt import POC_BUILDER, POC_CLIENT, RULES, TARGETS
    known = set(TARGETS) | set(POC_CLIENT) | set(POC_BUILDER)
    assert RULES
    for applies, origin, text in RULES:
        assert applies and set(applies) <= known
        assert origin and text.strip()


def test_each_target_and_poc_role_is_told_only_its_own_rules():
    """`seed` (ALL[0]) is a direct http seed, so its poc prompt is the CLIENT
    role: a rule applies there iff it is tagged POC (both roles) or POC_CLIENT."""
    from vexds.build.prompt import POC_CLIENT, RULES, rules_for
    _, seed = ALL[0]
    assert seed.synth.poc.transport == "http"
    app_text = _text(build_messages(seed, TARGET_APP))
    poc_text = _text(build_messages(seed, TARGET_POC, app_files=DUMMY_APP))
    for applies, _origin, text in RULES:
        assert (text in app_text) == (TARGET_APP in applies), text[:50]
        poc_applies = TARGET_POC in applies or set(applies) & set(POC_CLIENT)
        assert (text in poc_text) == bool(poc_applies), text[:50]
    assert rules_for(TARGET_APP) and rules_for(TARGET_POC, role="poc:client")
    assert rules_for(TARGET_POC, role="poc:builder")


def test_the_effect_class_is_a_poc_concern_only():
    for _, seed in ALL:
        app = _text(build_messages(seed, TARGET_APP))
        poc = _text(build_messages(seed, TARGET_POC, app_files=DUMMY_APP))
        assert "Vulnerability class" not in app
        assert f"Vulnerability class: {seed.cve.exploit.kind}" in poc


def test_the_poc_prompt_does_not_state_the_library_reach_check():
    """Decision 8: 'the library must do it' is a construction rule for the app;
    telling the PoC would describe the library-reach check."""
    for _, seed in ALL:
        poc = _text(build_messages(seed, TARGET_POC, app_files=DUMMY_APP)).lower()
        assert "shortcut" not in poc and "vulnerable call does not count" not in poc


def test_the_poc_is_told_to_wait_for_the_app():
    _, seed = ALL[0]
    assert "retry connecting" in _text(build_messages(seed, TARGET_POC, app_files=DUMMY_APP))


def test_the_app_must_survive_a_benign_request():
    _, seed = ALL[0]
    assert "benign request" in _text(build_messages(seed, TARGET_APP))


# --------------------------------------------------------------------------
# Launch rule, safe variants, time limit
# --------------------------------------------------------------------------


def test_an_http_app_is_told_how_it_is_launched_and_which_port():
    seen = 0
    for _, seed in ALL:
        if seed.synth.poc.transport != "http":
            continue
        text = _text(build_messages(seed, TARGET_APP))
        assert "`python app.py` with no arguments" in text
        assert f"binding exactly port {seed.synth.expected_port}" in text
        seen += 1
    assert seen >= 20


def test_a_cli_app_is_not_told_to_bind_a_port():
    for _, seed in ALL:
        if seed.synth.poc.transport == "http":
            continue
        assert "binding exactly port" not in _text(build_messages(seed, TARGET_APP))


def test_safe_variants_are_an_app_concern_only():
    for _, seed in ALL:
        assert "Do NOT use any safe variant" in _text(build_messages(seed, TARGET_APP))
        assert "safe variant" not in _text(
            build_messages(seed, TARGET_POC, app_files=DUMMY_APP))


def test_the_poc_is_told_how_long_it_has():
    _, seed = ALL[0]
    assert "within about 15 seconds" in _text(build_messages(seed, TARGET_POC, app_files=DUMMY_APP))


# --------------------------------------------------------------------------
# CLI (payload-builder) PoC prompts
# --------------------------------------------------------------------------


def _cli_seeds():
    return [(n, s) for n, s in ALL if s.synth.poc.transport != "http"]


def test_every_cli_seed_gets_a_builder_prompt_not_a_client_prompt():
    seeds = _cli_seeds()
    assert seeds
    for name, seed in seeds:
        text = _text(build_messages(seed, TARGET_POC, app_files=DUMMY_APP))
        assert "YOU DO NOT REACH THE APP" in text
        assert "PRINTS the exploit payload" in text
        # none of the client-only rules leak into a builder prompt
        assert "V_dyn has ALREADY launched" not in text
        assert "retry connecting" not in text
        assert "urllib.request" not in text


def test_a_builder_prompt_states_the_byte_and_time_rules():
    _, seed = _cli_seeds()[0]
    text = _text(build_messages(seed, TARGET_POC, app_files=DUMMY_APP))
    assert "argv" in text and "environment variable" in text and "NUL" in text
    assert "about 8 seconds" in text


def test_an_http_seed_gets_a_client_prompt_not_a_builder_prompt():
    http_seeds = [(n, s) for n, s in ALL if s.synth.poc.transport == "http"]
    assert http_seeds
    for name, seed in http_seeds[:5]:
        text = _text(build_messages(seed, TARGET_POC, app_files=DUMMY_APP))
        assert "REACH THE APP yourself" in text
        assert "PRINTS the exploit payload" not in text


def test_poc_role_matches_on_both_sides():
    """build/prompt.py and verify/dyn.py must read the same accessor, never
    re-derive the role independently, so they cannot drift apart (decision 15)."""
    from vexds.spec.models import POC_ROLE_CLIENT, POC_ROLE_BUILDER, poc_role
    for name, seed in ALL:
        want = POC_ROLE_CLIENT if seed.synth.poc.transport == "http" else POC_ROLE_BUILDER
        assert poc_role(seed) == want, name
