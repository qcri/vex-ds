"""The v2 -> legacy adapter (step 4 of #46): a v2 seed loads as the `Seed` the
pipeline runs on, the same as its legacy file where the formats agree, and what
phase 1 cannot build is refused with the reason."""

from __future__ import annotations

import shutil
import warnings

import re

import pytest
import yaml

from vexds.paths import REPO_ROOT
from vexds.spec.adapt import AdaptError, to_seed
from vexds.spec.models import is_transitive, load_seed
from vexds.spec.profiles import load as load_profiles
from vexds.spec.v2 import SeedBundle

EXAMPLE = REPO_ROOT / "tests/fixtures/seeds_v2/ply-cve-2025-56005"
PAPER = REPO_ROOT / "tests/fixtures/seeds/ply_cve_2025_56005.yaml"   # legacy ply seed, kept when paper10-direct dropped ply (#111)


def _flat(d, p=""):
    if isinstance(d, dict):
        for k, v in d.items():
            yield from _flat(v, f"{p}.{k}" if p else k)
    else:
        yield p, d


@pytest.fixture
def seed_dir(tmp_path):
    """A copy of the example seed, and a function that edits one of its files."""
    d = tmp_path / "ply-cve-2025-56005"
    shutil.copytree(EXAMPLE, d)

    def edit(name, fn):
        p = d / f"{name}.yaml"
        doc = yaml.safe_load(p.read_text())
        fn(doc)
        p.write_text(yaml.safe_dump(doc))
    return d, edit


def test_the_example_loads_as_its_paper_seed():
    v2 = load_seed(EXAMPLE).model_dump(mode="json")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", FutureWarning)     # the paper seed's old side_effect_path
        legacy = load_seed(PAPER).model_dump(mode="json")
    a, b = dict(_flat(v2)), dict(_flat(legacy))
    differ = {k for k in a.keys() | b.keys() if a.get(k) != b.get(k)}
    # The known differences: ply has no safe callable (the example says [] on
    # purpose), symbol is read nowhere, a semgrep seed needs no Bandit rule, and
    # the descriptions and the retired swap differ in `mutations` (below), and v2
    # records the forms it refuses with why (`mutation_skips`, #109).
    assert differ == {"cve.location.safe_alternatives", "cve.location.symbol",
                      "verification.v_stat.bandit_rule", "mutations",
                      "mutation_skips.inline_mitigations_already_exist"}
    # v2 takes one mutation per justification whose form the profile builds. The
    # legacy seed agrees where it names a form still built (dead guard, constant
    # arg); its VCNP entry is the retired `drop_picklefile`, and it predates CNP.
    valid = load_profiles().valid("unsafe_parser")
    assert [m["target_justification"] for m in v2["mutations"]] == valid
    shared = {m["id"] for m in legacy["mutations"]} & {m["id"] for m in v2["mutations"]}
    assert shared == {"vcniep_dead_guard", "vccnbca_constant_arg"}


def test_mutations_follow_the_justifications_and_skip(seed_dir):
    d, edit = seed_dir
    edit("mutation", lambda m: m.update(
        skip={"vulnerable_code_not_in_execute_path": "the app has no branch to guard"}))
    assert [m.id for m in load_seed(d).mutations] == [
        "vcnp_dummy_function", "vccnbca_constant_arg", "cnp_uninstall_from_image"]
    edit("mutation", lambda m: m.update(skip={}, justifications=[]))
    assert load_seed(d).mutations == []


@pytest.mark.parametrize("cwe, profile, category", [
    (["CWE-502"], None, "deserialization"),
    (["CWE-915"], None, "taint_style"),        # the CWE table says deserialization; the profile decides
    (["CWE-94"], "sanitizable_input", "taint_style"),
])
def test_category_comes_from_the_profile(seed_dir, cwe, profile, category):
    d, edit = seed_dir

    def set_cwe(s):
        s["advisory"]["cwe"] = cwe
        if profile:
            s["mutation_profile"] = profile
    edit("seed", set_cwe)
    edit("mutation", lambda m: m.update(justifications=None))
    s = load_seed(d)
    assert s.category.value == category and s.mutation_profile == profile


def test_a_verified_recipe_keeps_its_provenance(seed_dir):
    d, edit = seed_dir
    edit("synth", lambda s: (s.update(sink_recipe="from ply import yacc\nyacc.yacc(picklefile=INPUT)"),
                             s["provenance"].update(sink_recipe={"by": "llm", "model": "m", "prompt_sha": "abc",
                                                                 "verified": True})))
    p = load_seed(d).synth.sink_recipe_provenance
    assert (p.by, p.model, p.prompt_sha, p.verified) == ("llm", "m", "abc", True)


def _transitive(s):
    s.update(transitive=True, consumer="synthesized", reach_via=["wrap.parse"])


def _provided(s, transitive=False):
    s.update(transitive=transitive, consumer="provided", reach_via=["wrap.parse"] if transitive else [])
    s["app"].update(source="app/", commit="abc1234", lockfile="app/requirements.lock",
                    library_pin="ply==3.11", system_deps=["libexpat1"])


def _make_provided(edit, transitive=False):
    """The seed as a provided app: V_stat is recorded only (2026-11-25-full-runs-and-vstat-rule)."""
    edit("synth", lambda s: _provided(s, transitive))
    edit("verification", lambda v: v["v_stat"].update(mode="advisory"))


def _cli(s):
    s["app"]["launch"] = {"entrypoint": "python app.py", "transport": "stdin"}


@pytest.mark.parametrize("name, change, why", [
    ("seed", lambda s: s["advisory"].update(disputed=True), "disputed"),
    ("seed", lambda s: s["advisory"].update(dates={}, disclosed=None, disclosed_by=None), "no disclosure date"),
    ("verification", lambda v: (v["v_dyn"].pop("library_reach_function"),
                                v.update(unverified=["v_dyn.library_reach_function"])),
     "unverified: verification.v_dyn.library_reach_function"),
    ("seed", lambda s: s["library"].update(system_deps=["lilypond"]), "system_deps"),
])
def test_what_phase_1_cannot_build_is_refused_with_the_reason(seed_dir, name, change, why):
    d, edit = seed_dir
    edit(name, change)
    with pytest.raises(AdaptError, match="ply-cve-2025-56005: not built from v2") as e:
        load_seed(d)
    assert why in str(e.value)


def test_a_synthesized_transitive_seed_builds_without_an_app_block(seed_dir):
    """#111: the build makes its `app:` block around a freeze of the library's
    dependencies, so the adapter gives a transitive seed with none."""
    d, edit = seed_dir
    edit("synth", _transitive)
    s = load_seed(d)
    assert is_transitive(s) and s.cve.location.reach_via == ["wrap.parse"] and s.app is None


@pytest.mark.parametrize("transitive", [False, True])
def test_a_provided_app_builds_with_its_paths_from_the_seed_folder(seed_dir, transitive):
    """A real app (direct or transitive) adapts: its `app:` block becomes the legacy
    AppSpec, `source` and `lockfile` resolved against the seed's folder."""
    d, edit = seed_dir
    _make_provided(edit, transitive)
    s = load_seed(d)
    assert s.app.source == f"{d.resolve()}/app/"           # the folder is outside the checkout
    assert s.app.lockfile == str(d.resolve() / "app/requirements.lock")
    assert (s.app.library_pin, s.app.system_deps, s.app.consumer) == ("ply==3.11", ["libexpat1"], "provided")
    assert s.cve.location.transitive is transitive
    assert s.cve.location.reach_via == (["wrap.parse"] if transitive else [])


@pytest.mark.parametrize("pin, lock, refused", [
    ("ply==3.11", "ply==3.11\n", None),
    ("ply==3.11", "markitdown @ git+https://example.org/m@0123abc\n--extra-index-url https://x\nply==3.11\n", None),
    ("ply==3.11", "flask==3.0.0\n", None),                      # the lock does not name it: the pin decides
    ("ply==3.10", "ply==3.10\n", "app.library_pin 'ply==3.10' is not affected_version 3.11"),
    (None, "ply==3.11\n", "app.library_pin is not set"),
    ("six==1.16.0", "ply==3.11\n", "is not a pin of the seed's library ply"),
    ("ply==3.11", "ply==3.10  # old\n", "app.lockfile pins ply==3.10, not affected_version 3.11"),
])
def test_a_provided_apps_library_is_the_affected_release(seed_dir, pin, lock, refused):
    """C3 audit M4: a synthesized seed's lock must pin affected_version; a provided app's
    pin and lock were never checked against it. A real app's lock may hold lines that
    are not name==version; only the library's own line is read."""
    d, edit = seed_dir
    _make_provided(edit)
    edit("synth", lambda s: s["app"].update(library_pin=pin))
    (d / "app").mkdir(exist_ok=True)
    (d / "app/requirements.lock").write_text(lock)
    from vexds.spec.adapt import AdaptError
    if refused is None:
        assert load_seed(d).app.library_pin == pin
    else:
        with pytest.raises(AdaptError, match=re.escape(refused)):
            load_seed(d)


def test_a_seed_folder_in_the_checkout_gives_repo_relative_paths(seed_dir):
    from vexds.spec.adapt import _seed_path
    d, edit = seed_dir
    _make_provided(edit)
    b = SeedBundle.load(d)
    b._dir = REPO_ROOT / "datasets/realworld-direct/spec/seeds/x"
    assert _seed_path(b, "app/") == "datasets/realworld-direct/spec/seeds/x/app/"
    assert _seed_path(b, "app/requirements.lock") == "datasets/realworld-direct/spec/seeds/x/app/requirements.lock"


@pytest.mark.parametrize("deep", [False, True])
def test_a_copied_bundle_keeps_its_seed_folder(seed_dir, deep):
    """#112 review nit: `seed_dir` is a private attribute set in `load`; a copy must keep it,
    or a provided app's paths can no longer be resolved."""
    from vexds.spec.adapt import _seed_path
    d, edit = seed_dir
    _make_provided(edit)
    b = SeedBundle.load(d).model_copy(deep=deep)
    assert b.seed_dir == d
    assert _seed_path(b, "app/") == f"{d.resolve()}/app/"


def test_a_synthesized_seed_gets_no_app_block(seed_dir):
    d, _ = seed_dir
    assert load_seed(d).app is None


def test_a_cli_seed_loads_with_no_port(seed_dir):
    """#58 follow-up: the port is optional, so a stdin/argv/file/env seed adapts."""
    d, edit = seed_dir
    edit("synth", _cli)
    s = load_seed(d)
    assert s.synth.poc.transport == "stdin" and s.synth.expected_port is None


def test_an_http_seed_still_needs_its_port():
    from pydantic import ValidationError
    from vexds.spec.models import SynthSpec
    with pytest.raises(ValidationError, match="expected_port is required for an HTTP app"):
        SynthSpec(expected_entrypoint="python app.py", poc={"transport": "http"})
    assert SynthSpec(expected_entrypoint="python app.py", poc={"transport": "argv"}).expected_port is None


def test_a_legacy_yaml_still_loads_as_before():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", FutureWarning)
        s = load_seed(PAPER)
    assert s.verification.v_stat.bandit_rule == "B301" and len(s.mutations) == 3
    assert to_seed(SeedBundle.load(EXAMPLE)).seed_id == s.seed_id


@pytest.mark.parametrize("v_stat, ok", [
    ({}, False),                                        # engine defaults to bandit
    ({"bandit-rule": "B301"}, False),                   # a misspelt key leaves no rule
    ({"engine": "bandit", "bandit_rule": "B301"}, True),
    ({"engine": "semgrep"}, True),                      # semgrep and codeql key on fq_call
    ({"engine": "codeql", "mode": "advisory"}, True),
])
def test_the_bandit_engine_still_needs_its_rule(v_stat, ok):
    from pydantic import ValidationError
    from vexds.spec.models import VStatSpec
    if ok:
        VStatSpec.model_validate(v_stat)
    else:
        with pytest.raises(ValidationError, match="bandit requires v_stat.bandit_rule"):
            VStatSpec.model_validate(v_stat)


def test_one_file_of_a_v2_seed_says_to_pass_the_directory():
    with pytest.raises(ValueError, match="pass its directory"):
        load_seed(EXAMPLE / "seed.yaml")
