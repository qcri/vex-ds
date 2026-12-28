"""Mutation profiles (issue #16): CWE -> profile -> the forms of each justification."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from vexds.build import mutate
from vexds.paths import REPO_ROOT, RESOURCES
from vexds.spec.models import MutationSpec, Seed, VexJustification, load_seed, seed_paths
from vexds.spec.profiles import PROFILES_FILE, ProfileError, load, parse

# What each profile dispatches today: one built form per justification (the
# retired swap and drop_component, and the planned dead_function and shipped_file,
# were removed on 2026-10-26).
NOW = {
    "unsafe_parser": {
        "vulnerable_code_not_present": "_apply_dummy_function",
        "vulnerable_code_not_in_execute_path": "_apply_dead_guard",
        "vulnerable_code_cannot_be_controlled_by_adversary": "_apply_constant_arg",
        "inline_mitigations_already_exist": None,
        "component_not_present": "_apply_uninstall_from_image",
    },
    "sanitizable_input": {
        "vulnerable_code_not_present": "_apply_dummy_function",
        "vulnerable_code_not_in_execute_path": "_apply_dead_guard",
        "vulnerable_code_cannot_be_controlled_by_adversary": "_apply_constant_arg",
        "inline_mitigations_already_exist": "_apply_sanitize",
        "component_not_present": "_apply_uninstall_from_image",
    },
}
# The profile each old category stands for (the category-keyed registry).
CATEGORY = {"deserialization": "unsafe_parser", "taint_style": "sanitizable_input"}
# Template injection (CWE-94 in the advisories): unsafe_parser by the seed's own field.
TEMPLATE_INJECTION = ("banks",)

SEED_FILES = sorted(
    p for d in ("datasets/paper10/spec/seeds", "datasets/paper10-direct/spec/seeds", "tests/fixtures/seeds")
    for p in seed_paths(REPO_ROOT / d))


def _raw():
    return yaml.safe_load(PROFILES_FILE.read_text())


def test_there_are_seed_files_to_check():
    assert len(SEED_FILES) >= 22


@pytest.mark.parametrize("path", SEED_FILES, ids=lambda p: f"{p.parent.parent.parent.name}/{p.stem}")
def test_every_seed_gets_the_built_forms_of_its_profile(path: Path):
    seed = load_seed(path)
    profile = mutate.profile_for(seed)
    if path.name.replace("-", "_").startswith(TEMPLATE_INJECTION):
        assert profile == "unsafe_parser"                       # Table 0 on #16
    elif path.is_file():
        # a v2 seed's category is derived from its profile, so only a legacy file can disagree (#81 review)
        assert profile == CATEGORY[seed.category.value]
    for j in VexJustification:
        want = NOW[profile][j.value]
        spec = MutationSpec(id="t", description="t", target_justification=j)
        if want is None:
            with pytest.raises(NotImplementedError):
                mutate._lookup_transform(seed, spec)
        else:
            assert mutate._lookup_transform(seed, spec).__name__ == want


def test_the_category_keyed_registry_follows_the_profiles():
    got = {c.value: {j.value: (f.__name__ if f else None) for j, f in cells.items()}
           for c, cells in mutate._REGISTRY.items()}
    assert got == {c: NOW[p] for c, p in CATEGORY.items()}


# Where the agreed mapping (#16, 2026-10-11) departs from cwe_categories.yaml.
DEPARTS = {"CWE-915": "sanitizable_input", "CWE-94": "per_seed", "CWE-918": "per_seed",
           "CWE-91": "per_seed", "CWE-77": "per_seed", "CWE-1336": "unsafe_parser"}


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
    with pytest.raises(NotImplementedError, match="unsafe_parser"):     # the seed says unsafe_parser
        mutate._lookup_transform(Seed.model_validate(doc), spec)
    del doc["mutation_profile"]                      # CWE-94 is per_seed: the category decides
    assert mutate._lookup_transform(Seed.model_validate(doc), spec).__name__ == "_apply_sanitize"


@pytest.mark.parametrize("edit, message", [
    (lambda d: d.update(mutation_profile="unsafe_parsr"), "is not one of"),
    (lambda d: d["mutations"][0].update(form="dead_gaurd"), "unknown form"),
    (lambda d: d["mutations"][0].update(form="constant_arg"), "makes vulnerable_code_cannot_be"),
])
def test_a_seed_with_a_misspelt_profile_or_form_does_not_load(edit, message):
    from pydantic import ValidationError
    doc = yaml.safe_load((REPO_ROOT / "tests/fixtures/seeds/banks_cve_2026_44209_transitive.yaml").read_text())
    assert doc["mutations"][0]["target_justification"] != "vulnerable_code_cannot_be_controlled_by_adversary"
    edit(doc)
    with pytest.raises(ValidationError, match=message):
        Seed.model_validate(doc)


def test_every_built_or_retired_form_exists_in_code():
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
    ("vulnerable_code_not_present", "dummy_function", "_apply_dummy_function"),
    ("component_not_present", "uninstall_from_image", "_apply_uninstall_from_image"),
    ("vulnerable_code_not_present", "dead_guard", "not one of"),
])
def test_a_mutation_can_name_its_form(j, form, want):
    spec = MutationSpec(id="t", description="t", target_justification=VexJustification(j), form=form)
    if want.startswith("_apply"):
        assert mutate._lookup_transform(_seed(), spec).__name__ == want
    else:
        with pytest.raises(NotImplementedError, match=want):
            mutate._lookup_transform(_seed(), spec)


def _with_retired(r):
    """A retired VCNP form listed after the built one (none is left in the file)."""
    r["transformers"]["old_swap"] = {
        "justification": "vulnerable_code_not_present", "fn": "_apply_dead_guard",
        "status": "retired", "replaced_by": ["dummy_function"], "why": "not VCNP"}
    r["profiles"]["sanitizable_input"]["vulnerable_code_not_present"] = ["dummy_function", "old_swap"]


def test_a_retired_form_is_refused_with_its_reason_and_no_fallback():
    vcnp = "vulnerable_code_not_present"
    assert load().form_for("sanitizable_input", vcnp) == "dummy_function"
    table = parse(_broken(_with_retired))
    with pytest.raises(ProfileError, match="old_swap is retired .*not VCNP.*replaced by dummy_function"):
        table.form_for("sanitizable_input", vcnp, "old_swap")
    def and_no_built_form(r):                       # no built form left: refused, no fallback
        _with_retired(r)
        r["transformers"]["dummy_function"].update(status="planned", fn=None)
    with pytest.raises(ProfileError, match="old_swap is retired"):
        parse(_broken(and_no_built_form)).form_for("sanitizable_input", vcnp)


def test_a_planned_form_is_refused():
    with pytest.raises(ProfileError, match="check_before_call is planned"):
        load().form_for("sanitizable_input", "inline_mitigations_already_exist", "check_before_call")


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
    (["CWE-20"], None, r"generic CWEs decide none, set the seed's `mutation_profile`"),
    (["CWE-918"], None, "set the seed's `mutation_profile`"),
    (["CWE-20", "CWE-9999"], None, r"for CWEs \['CWE-9999'\] \(add one to"),   # only the unknown one
])
def test_profile_of_refuses_none_or_several(cwes, category, message):
    with pytest.raises(ProfileError, match=message):
        load().profile_of(cwes, category)


def test_valid_justifications_and_the_stated_reason():
    table = load()
    assert table.valid("sanitizable_input") == [
        "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist", "component_not_present"]
    assert table.valid("unsafe_parser") == [
        "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary", "component_not_present"]
    assert "no sound input filter" in table.cell("unsafe_parser", "inline_mitigations_already_exist").reason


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
    (lambda r: r["transformers"]["check_before_call"].update(fn="_apply_dead_guard"), "planned but names `fn`"),
    (lambda r: (_with_retired(r), r["transformers"]["old_swap"].update(replaced_by=[])),
     "needs `replaced_by` and `why`"),
    (lambda r: (_with_retired(r), r["transformers"]["old_swap"].pop("why")), "needs `replaced_by` and `why`"),
    (lambda r: r["transformers"]["dead_guard"].update(replaced_by=["constant_arg"]), "built but has `replaced_by`"),
    (lambda r: r["transformers"]["dead_guard"].pop("justification"), "`justification` must be one of"),
    (lambda r: r["profiles"]["unsafe_parser"].update(component_not_present={"none": None}), "none: <reason>"),
    (lambda r: r["profiles"]["unsafe_parser"].update(component_not_present=["dead_guard"]),
     "'dead_guard' makes vulnerable_code_not_in_execute_path samples"),
    (lambda r: r["profiles"]["unsafe_parser"].update(
        vulnerable_code_not_in_execute_path=["dead_guard", "dead_guard"]), "listed twice"),
    (lambda r: (_with_retired(r), r["transformers"]["old_swap"].update(replaced_by=["nope"])),
     "unknown forms"),
    (lambda r: r["profiles"]["unsafe_parser"].update(component_not_present=[]), "none: <reason>"),
    (lambda r: r["profiles"]["unsafe_parser"].update(component_not_present=["dummy_function", "nope"]),
     "unknown transformer"),
])
def test_an_inconsistent_file_is_refused(edit, message):
    with pytest.raises(ProfileError, match=message):
        parse(_broken(edit))
