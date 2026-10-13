"""Mutation profiles (issue #16): CWE -> profile -> the forms of each justification."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from vexds.build import mutate
from vexds.paths import REPO_ROOT, RESOURCES
from vexds.spec.models import MutationSpec, Seed, VexJustification
from vexds.spec.profiles import PROFILES_FILE, ProfileError, load, parse

# What the registry dispatched before profiles, by the seed's `category`.
OLD = {
    "deserialization": {
        "vulnerable_code_not_present": "_apply_remove",
        "vulnerable_code_not_in_execute_path": "_apply_dead_guard",
        "vulnerable_code_cannot_be_controlled_by_adversary": "_apply_constant_arg",
        "inline_mitigations_already_exist": None,
        "component_not_present": "_apply_component_absent",
    },
    "taint_style": {
        "vulnerable_code_not_present": "_apply_remove",
        "vulnerable_code_not_in_execute_path": "_apply_dead_guard",
        "vulnerable_code_cannot_be_controlled_by_adversary": "_apply_constant_arg",
        "inline_mitigations_already_exist": "_apply_sanitize",
        "component_not_present": "_apply_component_absent",
    },
}

SEED_FILES = sorted(
    p for d in ("datasets/paper10/spec/seeds", "datasets/paper10-direct/spec/seeds", "tests/fixtures/seeds")
    for p in (REPO_ROOT / d).glob("*.yaml"))


def _raw():
    return yaml.safe_load(PROFILES_FILE.read_text())


def test_there_are_seed_files_to_check():
    assert len(SEED_FILES) >= 25


@pytest.mark.parametrize("path", SEED_FILES, ids=lambda p: f"{p.parent.parent.parent.name}/{p.stem}")
def test_every_seed_gets_the_transformers_its_category_gave(path: Path):
    doc = yaml.safe_load(path.read_text())
    seed = Seed.model_validate(doc)
    for j in VexJustification:
        want = OLD[doc["category"]][j.value]
        spec = MutationSpec(id="t", description="t", target_justification=j)
        if want is None:
            with pytest.raises(NotImplementedError):
                mutate._lookup_transform(seed, spec)
        else:
            assert mutate._lookup_transform(seed, spec).__name__ == want


def test_the_category_keyed_registry_is_unchanged():
    got = {c.value: {j.value: (f.__name__ if f else None) for j, f in cells.items()}
           for c, cells in mutate._REGISTRY.items()}
    assert got == OLD


# Where the agreed mapping (#16, 2026-10-11) departs from cwe_categories.yaml.
DEPARTS = {"CWE-915": "sanitizable_input", "CWE-94": "per_seed", "CWE-918": "per_seed",
           "CWE-91": "per_seed"}


def test_profiles_cover_the_old_cwe_categories_file():
    old = yaml.safe_load((RESOURCES / "cwe_categories.yaml").read_text())
    table = load()
    for category, cwes in old.items():
        for c in cwes:
            assert table.cwe[c] == DEPARTS.get(c, table.legacy_category[category]), c


def test_a_seed_can_name_its_profile():
    table = load()
    assert table.profile_of(["CWE-94"], "taint_style", "unsafe_parser") == "unsafe_parser"
    assert table.profile_of(["CWE-94"], "taint_style") == "sanitizable_input"     # category, until stage 2
    assert table.profile_of(["CWE-1336"]) == "unsafe_parser"
    with pytest.raises(ProfileError, match="set the seed's `mutation_profile`"):
        table.profile_of(["CWE-918"])
    with pytest.raises(ProfileError, match="not a profile"):
        table.profile_of(["CWE-502"], None, "nope")


def test_the_seed_field_reaches_the_dispatch(tmp_path):
    doc = yaml.safe_load((REPO_ROOT / "tests/fixtures/seeds/banks_cve_2026_44209_transitive.yaml").read_text())
    j = VexJustification.inline_mitigations_already_exist
    spec = MutationSpec(id="t", description="t", target_justification=j)
    assert mutate._lookup_transform(Seed.model_validate(doc), spec).__name__ == "_apply_sanitize"
    doc["mutation_profile"] = "unsafe_parser"        # template injection, as agreed on #16
    with pytest.raises(NotImplementedError, match="unsafe_parser"):
        mutate._lookup_transform(Seed.model_validate(doc), spec)


def test_every_built_or_retiring_form_exists_in_code():
    for name, t in load().transformers.items():
        if t["status"] == "planned":
            with pytest.raises(NotImplementedError, match="planned"):
                mutate._fn_for(name)
        else:
            assert callable(mutate._fn_for(name))


def _seed():
    doc = yaml.safe_load((REPO_ROOT / "tests/fixtures/seeds/banks_cve_2026_44209_transitive.yaml").read_text())
    return Seed.model_validate(doc)


@pytest.mark.parametrize("j, form, want", [
    ("vulnerable_code_not_in_execute_path", "dead_guard", "_apply_dead_guard"),
    ("vulnerable_code_not_in_execute_path", "dead_function", "planned"),
    ("vulnerable_code_not_present", "swap_safe_callable", "_apply_remove"),   # until strip is built
    ("vulnerable_code_not_present", "strip", "planned"),
    ("component_not_present", "uninstall_from_image", "planned"),
    ("vulnerable_code_not_present", "dead_guard", "not one of"),
])
def test_a_mutation_can_name_its_form(j, form, want):
    spec = MutationSpec(id="t", description="t", target_justification=VexJustification(j), form=form)
    if want.startswith("_apply"):
        assert mutate._lookup_transform(_seed(), spec).__name__ == want
    else:
        with pytest.raises(NotImplementedError, match=want):
            mutate._lookup_transform(_seed(), spec)


def test_a_built_replacement_retires_the_old_form():
    def build_strip(r):
        r["transformers"]["strip"].update(status="built", fn="_apply_remove")
    table = parse(_broken(build_strip))
    vcnp = "vulnerable_code_not_present"
    assert table.form_for("sanitizable_input", vcnp) == "strip"
    with pytest.raises(ProfileError, match="retired, replaced by strip"):
        table.form_for("sanitizable_input", vcnp, "swap_safe_callable")
    # Today strip is planned, so the retiring swap stays the default.
    assert load().form_for("sanitizable_input", vcnp) == "swap_safe_callable"


@pytest.mark.parametrize("cwes, category, want", [
    (["CWE-502"], None, "unsafe_parser"),
    (["CWE-20", "CWE-502"], None, "unsafe_parser"),          # the generic CWE is ignored
    (["CWE-78", "CWE-77"], None, "sanitizable_input"),       # two CWEs, one profile
    (["CWE-20"], "deserialization", "unsafe_parser"),        # only the old category says
    (["CWE-1336"], "taint_style", "unsafe_parser"),          # mapped now (#16)
    (["CWE-918"], "taint_style", "sanitizable_input"),       # per_seed, the category decides
])
def test_profile_of(cwes, category, want):
    assert load().profile_of(cwes, category) == want


@pytest.mark.parametrize("cwes, category, message", [
    (["CWE-502", "CWE-78"], "taint_style", "more than one mutation profile"),
    (["CWE-20"], None, "no mutation profile"),
    (["CWE-918"], None, "set the seed's `mutation_profile`"),
])
def test_profile_of_refuses_none_or_several(cwes, category, message):
    with pytest.raises(ProfileError, match=message):
        load().profile_of(cwes, category)


def test_valid_justifications_and_the_stated_reason():
    table = load()
    assert len(table.valid("sanitizable_input")) == 5
    assert "inline_mitigations_already_exist" not in table.valid("unsafe_parser")
    assert "safer parser" in table.cell("unsafe_parser", "inline_mitigations_already_exist").reason


def _broken(edit):
    raw = copy.deepcopy(_raw())
    edit(raw)
    return raw


@pytest.mark.parametrize("edit, message", [
    (lambda r: r["profiles"]["unsafe_parser"].pop("component_not_present"), "must give exactly"),
    (lambda r: r["profiles"]["unsafe_parser"].update(extra="dead_guard"), "must give exactly"),
    (lambda r: r["profiles"]["unsafe_parser"].update(component_not_present="nope"), "unknown transformer"),
    (lambda r: r["profiles"]["unsafe_parser"].update(component_not_present={"none": " "}), "none: <reason>"),
    (lambda r: r["profiles"]["unsafe_parser"].update(component_not_present=None), "none: <reason>"),
    (lambda r: r["cwe"].update({"CWE-1": "nope"}), "unknown profile"),
    (lambda r: r["generic"].append("CWE-502"), "generic and mapped"),
    (lambda r: r["transformers"]["dead_guard"].pop("fn"), "needs `fn`"),
    (lambda r: r["transformers"]["dead_guard"].update(status="done"), "status must be one of"),
    (lambda r: r["transformers"]["strip"].update(fn="_apply_remove"), "planned but names `fn`"),
    (lambda r: r["transformers"]["swap_safe_callable"].update(replaced_by=[]), "needs `replaced_by`"),
    (lambda r: r["transformers"]["swap_safe_callable"].update(replaced_by=["nope"]), "unknown forms"),
    (lambda r: r["profiles"]["unsafe_parser"].update(component_not_present=[]), "none: <reason>"),
    (lambda r: r["profiles"]["unsafe_parser"].update(component_not_present=["strip", "nope"]),
     "unknown transformer"),
])
def test_an_inconsistent_file_is_refused(edit, message):
    with pytest.raises(ProfileError, match=message):
        parse(_broken(edit))
