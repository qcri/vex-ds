"""`location.transitive` is the single answer to "is this seed transitive?" (PR #33 review).

Three places used to decide it three ways: the prompt builder and the app parser from
`location.reach_via`, the build loop from `seed.app is not None`, the gate from the
`location.transitive` flag. A seed where they disagreed (a wrapper prompt but a
direct-path verification, which stages no wrapper) failed every attempt at cost.
Now one accessor reads the flag and `Seed` validates that `reach_via` agrees (since #111 a
synthetic transitive seed has no `app:` block: the build makes it).
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from vexds.build.prompt import TARGET_APP, build_messages
from vexds.build.synth import parse_app_response
from vexds.spec.models import Seed, is_transitive, load_seed, seed_paths

REPO = Path(__file__).resolve().parents[2]
SEED_FILES = sorted(p for d in [*(REPO / "datasets").glob("paper10*/spec/seeds"),
                                REPO / "tests" / "fixtures" / "seeds"] for p in seed_paths(d))
DIRECT = REPO / "datasets/paper10-direct/spec/seeds/pyyaml-cve-2020-14343"
TRANSITIVE = REPO / "datasets/paper10/spec/seeds/banks-cve-2026-44209-transitive"
STAGED_TRANSITIVE = REPO / "tests/fixtures/seeds/banks_cve_2026_44209_transitive.yaml"   # has `app:`


def _doc(path: Path) -> dict:
    if path.is_dir():                                    # a schema v2 seed
        return load_seed(path).model_dump(mode="json")
    return yaml.safe_load(path.read_text())


def _seed(doc: dict) -> Seed:
    return Seed.model_validate(doc)


@pytest.mark.parametrize("path", SEED_FILES, ids=[p.name for p in SEED_FILES])
def test_every_committed_seed_agrees_with_itself(path):
    seed = _seed(_doc(path))
    loc = seed.cve.location
    if loc.reach_via:
        assert is_transitive(seed)
    if is_transitive(seed) and not loc.reach_via:
        assert seed.app is None          # the build names its wrapper (#37)
    if is_transitive(seed) and "datasets" in path.parts:
        assert seed.app is None          # a synthetic transitive seed: the build makes it (#111)


def test_the_corpus_is_both_kinds():
    kinds = {is_transitive(_seed(_doc(p))) for p in SEED_FILES}
    assert kinds == {True, False}


# ---- the validator ----------------------------------------------------------


def test_a_wrapper_without_the_flag_is_rejected():
    doc = _doc(DIRECT)
    doc["cve"]["location"]["reach_via"] = ["svc.entry"]
    with pytest.raises(ValidationError, match="reach_via is set but location.transitive is false"):
        _seed(doc)


def test_the_flag_without_a_wrapper_is_rejected_for_a_staged_app():
    """A staged transitive app brings its own wrapper, so it must name it."""
    doc = _doc(STAGED_TRANSITIVE)
    doc["cve"]["location"]["reach_via"] = []
    with pytest.raises(ValidationError, match="reach_via\nis empty|reach_via is empty|is empty"):
        _seed(doc)


def test_a_synthetic_transitive_seed_may_leave_its_wrapper_to_the_build():
    """#37: a synthetic transitive seed's wrapper is named by the build, before its app
    is written (`build.synth.choose_wrapper_name`)."""
    doc = _doc(TRANSITIVE)
    doc["cve"]["location"]["reach_via"] = []
    seed = _seed(doc)
    assert is_transitive(seed) and seed.app is None


def test_a_synthetic_transitive_seed_needs_no_app_block():
    """#111: the build makes the `app:` block of a synthetic transitive seed (a
    freeze of its library's dependencies), so the seed file leaves it out. The
    reviewer's case (a wrapper prompt verified on the direct path) cannot come back:
    run_seed refuses such a seed unless it synthesizes or reuses a closure."""
    doc = _doc(TRANSITIVE)
    del doc["app"]
    assert is_transitive(_seed(doc))


def test_a_staged_direct_app_is_allowed_and_is_not_transitive():
    """P17: a real application that uses the library itself has an `app:` block
    and is not transitive. An app block must not make a seed transitive."""
    doc = _doc(DIRECT)
    doc["app"] = _doc(STAGED_TRANSITIVE)["app"]
    seed = _seed(doc)
    assert seed.app is not None and not is_transitive(seed)


# ---- everything follows the flag ---------------------------------------------


def test_the_prompt_and_the_parser_follow_the_flag_not_reach_via():
    """A seed copied after validation (as the build loop retargets one) can have
    reach_via and the flag out of step; the readers must follow the flag."""
    direct = _seed(_doc(DIRECT)).model_copy(deep=True)
    direct.cve.location.reach_via = ["svc.entry"]          # flag stays false
    text = "\n".join(m["content"] for m in build_messages(direct, TARGET_APP))
    assert "MUST NOT import" not in text
    assert parse_app_response(direct, {"app_py": "x = 1\n"}) == {"app.py": "x = 1\n"}

    trans = _seed(_doc(TRANSITIVE)).model_copy(deep=True)
    text = "\n".join(m["content"] for m in build_messages(trans, TARGET_APP))
    assert "MUST NOT import" in text
    trans.cve.location.reach_via = []                      # flag stays true
    with pytest.raises(ValueError, match="not named yet"):
        build_messages(trans, TARGET_APP)                  # no `wrapper.handle` (#37)
    with pytest.raises(ValueError, match="wrapper_files"):
        parse_app_response(trans, {"app_py": "x = 1\n"})


PAPER_TRANSITIVE = sorted(p for p in (REPO / "datasets/paper10/spec/seeds").iterdir() if p.is_dir())


@pytest.mark.parametrize("path", PAPER_TRANSITIVE, ids=[p.name for p in PAPER_TRANSITIVE])
def test_a_transitive_seed_tests_the_same_cve_as_its_direct_seed(path):
    """#111: a paper transitive seed takes its vulnerability (library, fixed version,
    advisory, sink) from its direct seed, so both settings test one CVE definition;
    only the wrapper it is reached through is its own."""
    seed = load_seed(path)
    direct = load_seed(REPO / "datasets/paper10-direct/spec/seeds" / path.name.removesuffix("-transitive"))
    own = {"location": {"reach_via", "transitive"}}
    assert seed.library == direct.library
    assert seed.cve.model_dump(exclude=own) == direct.cve.model_dump(exclude=own)
    assert is_transitive(seed) and seed.app is None
