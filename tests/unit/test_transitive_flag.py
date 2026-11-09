"""`location.transitive` is the single answer to "is this seed transitive?" (PR #33 review).

Three places used to decide it three ways: the prompt builder and the app parser from
`location.reach_via`, the build loop from `seed.app is not None`, the gate from the
`location.transitive` flag. A seed where they disagreed (a wrapper prompt but a
direct-path verification, which stages no wrapper) failed every attempt at cost.
Now one accessor reads the flag and `Seed` validates that `reach_via` and `app:` agree.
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
TRANSITIVE = REPO / "datasets/paper10/spec/seeds/banks_cve_2026_44209_transitive.yaml"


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
    assert is_transitive(seed) == bool(loc.reach_via) == (seed.app is not None)


def test_the_corpus_is_both_kinds():
    kinds = {is_transitive(_seed(_doc(p))) for p in SEED_FILES}
    assert kinds == {True, False}


# ---- the validator ----------------------------------------------------------


def test_a_wrapper_without_the_flag_is_rejected():
    doc = _doc(DIRECT)
    doc["cve"]["location"]["reach_via"] = ["svc.entry"]
    with pytest.raises(ValidationError, match="reach_via is set but location.transitive is false"):
        _seed(doc)


def test_the_flag_without_a_wrapper_is_rejected():
    doc = _doc(TRANSITIVE)
    doc["cve"]["location"]["reach_via"] = []
    with pytest.raises(ValidationError, match="reach_via\nis empty|reach_via is empty|is empty"):
        _seed(doc)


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
    doc["app"] = _doc(TRANSITIVE)["app"]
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
    trans.cve.location.reach_via = []                      # flag stays true
    text = "\n".join(m["content"] for m in build_messages(trans, TARGET_APP))
    assert "MUST NOT import" in text
    with pytest.raises(ValueError, match="wrapper_files"):
        parse_app_response(trans, {"app_py": "x = 1\n"})
