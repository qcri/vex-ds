"""#136, P5: a VCCA mutant's harmless run must reach the sink inside the seed's
`vulnerable_functions`, not only the entry point.

pyyaml's VCCA constant `b'hello: world\\nfoo: 42\\n'` reaches `yaml.load` but never
`FullConstructor.construct_python_*` (only a `!!python/` tag calls them), and both
pyyaml VCCA mutants were admitted. VCCA's row of Table 2 has H_c ∩ Exec ≠ ∅ on x_h
(tests/unit/test_chain_rows.py); here, the seed fields it is read from.

Since the #143 review (Jawed, 2026-11-19) the seed's `sink.harmful_calls` says what
counts as run: a list of call names -> the line of one of those calls inside a
vulnerable function ran (titiler: `_process_gen` entered with `gens=[]`, its
`jinja2.Template` never run); `entry` -> a jump into the function; absent with a
list of vulnerable_functions -> VCCA refused at mutation, the probe unmeasured.

No Docker.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vexds.build.mutate import apply_mutation
from vexds.spec.models import MutationSpec, Seed, VexJustification, load_seed
from vexds.spec.v2 import SeedBundle, Sink
from vexds.spec.adapt import to_seed
from vexds.harvest.provenance import load as load_provenance

REPO = Path(__file__).resolve().parents[2]
SEEDS = REPO / "datasets/paper10/spec/seeds"
VCCA = "vulnerable_code_cannot_be_controlled_by_adversary"
#: Lists three FullConstructor methods as vulnerable_functions; not excepted.
PYYAML = load_seed(SEEDS / "pyyaml-cve-2020-14343-transitive")
#: Lists `yaml/__init__.py: load` (#138 gave the pyyaml fixtures that list); not excepted.
FIXTURE = load_seed(REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml")


def _with_location(seed, **update):
    location = seed.cve.location.model_copy(update=update)
    return seed.model_copy(update={"cve": seed.cve.model_copy(update={"location": location})})


def _without_vulnerable_functions(seed):
    return _with_location(seed, vulnerable_functions=[], harmful_calls=None)


#: Lists none: the fixture with its list cleared, built here so a fixture edit cannot
#: change what it stands for.
NO_VF = _without_vulnerable_functions(FIXTURE)
#: Lists two, the harmful call in the second (utcp-cli: the probes' library_reach exception went with them, 12-21).
EXCEPTED = load_seed(SEEDS / "utcp-cli-cve-2026-45369-transitive")
#: PYYAML with `harmful_calls: entry`: the function-entry test (#143 as built).
ENTRY = _with_location(PYYAML, harmful_calls="entry")
#: PYYAML with no `harmful_calls`: refused at mutation, unmeasured in V_dyn.
NO_HC = _with_location(PYYAML, harmful_calls=None)


def test_the_seeds_are_what_the_tests_assume():
    assert [f"{f.file}:{f.function}" for f in PYYAML.cve.location.vulnerable_functions] == [
        "yaml/constructor.py:FullConstructor.construct_python_object_new",
        "yaml/constructor.py:FullConstructor.construct_python_object",
        "yaml/constructor.py:FullConstructor.construct_python_module"]
    assert [f"{f.file}:{f.function}" for f in FIXTURE.cve.location.vulnerable_functions] == [
        "yaml/__init__.py:load"]
    assert not NO_VF.cve.location.vulnerable_functions
    assert FIXTURE.cve.location.vulnerable_functions           # the copy left the fixture alone
    assert EXCEPTED.cve.location.vulnerable_functions
    assert PYYAML.cve.location.harmful_calls == [
        "self.construct_python_object_apply", "self.make_python_instance", "self.find_python_module"]
    assert FIXTURE.cve.location.harmful_calls == ["loader.get_single_data"]
    assert EXCEPTED.cve.location.harmful_calls == ["asyncio.create_subprocess_exec"]
    assert NO_VF.cve.location.harmful_calls is None and FIXTURE.cve.location.harmful_calls


def _bundles():
    return [SeedBundle.load(p.parent) for p in sorted(REPO.glob("datasets/*/spec/seeds/*/seed.yaml"))]


def test_every_committed_seed_that_builds_vcca_with_vulnerable_functions_gives_harmful_calls():
    """The guard: the build refuses VCCA for a seed that lists vulnerable_functions and
    gives no harmful_calls (#143 review), so a committed VCCA seed must give them."""
    lacking = []
    for b in _bundles():
        seed = to_seed(b)
        if not any(m.target_justification.value == VCCA for m in seed.mutations):
            continue
        if seed.cve.location.vulnerable_functions and seed.cve.location.harmful_calls is None:
            lacking.append(b.seed.seed_id)
    assert lacking == []


def test_every_seed_with_harmful_calls_records_where_they_were_read():
    for b in _bundles():
        if b.seed.sink.harmful_calls is None:
            continue
        if b.split:          # how the value was found is in provenance.yaml (#190)
            how = ((load_provenance(b.seed_dir) or {}).get("how") or {}).get("seed.yaml") or {}
            p = how.get("sink.harmful_calls") or {}
            by, source = p.get("by"), p.get("source") or ""
        else:
            p = b.seed.provenance.get("sink.harmful_calls")
            by, source = (p.by, p.source) if p else (None, "")
        assert by == "human" and source.startswith("read from "), b.seed.seed_id


@pytest.mark.parametrize("value,error", [
    (["jinja2.Template"], None),
    (["urllib.request.urlopen", "eval"], None),
    ("entry", None),
    ([], "empty list"),
    ([""], "non-empty"),
    (["  "], "non-empty"),
    (["jinja2.Template("], "dotted callee"),
    ("Entry", "list of call names or 'entry'"),
])
def test_harmful_calls_values(value, error):
    data = FIXTURE.model_dump(mode="json")
    data["cve"]["location"]["harmful_calls"] = value
    if error is None:
        assert Seed.model_validate(data).cve.location.harmful_calls == value
        assert Sink(fq_call="a.b", vulnerable_functions=[{"a/b.py": "f"}],
                    harmful_calls=value).harmful_calls == value
        return
    with pytest.raises(ValueError, match=error):
        Seed.model_validate(data)
    with pytest.raises(ValueError, match=error):
        Sink(fq_call="a.b", vulnerable_functions=[{"a/b.py": "f"}], harmful_calls=value)


def test_harmful_calls_without_vulnerable_functions_do_not_load():
    data = FIXTURE.model_dump(mode="json")
    data["cve"]["location"]["vulnerable_functions"] = []
    with pytest.raises(ValueError, match="harmful_calls is set but there are no vulnerable_functions"):
        Seed.model_validate(data)
    with pytest.raises(ValueError, match="sink.harmful_calls is set but there are no vulnerable_functions"):
        Sink(fq_call="a.b", harmful_calls=["eval"])
    with pytest.raises(ValueError, match="no vulnerable_functions"):
        Sink(fq_call="a.b", harmful_calls="entry")


def test_the_v2_value_reaches_the_legacy_seed():
    b = SeedBundle.load(REPO / "datasets/realworld-direct/spec/seeds/titiler-multidim-ghsa-27vj-qcqg-25rc")
    assert b.seed.sink.harmful_calls == ["jinja2.Template"]
    assert to_seed(b).cve.location.harmful_calls == ["jinja2.Template"]


# --------------------------------------------------------------------------
# Mutation: no harmful_calls with vulnerable_functions refuses VCCA
# --------------------------------------------------------------------------

_VCCA_SPEC = MutationSpec(id="vcca", description="", form="constant_arg",
                          target_justification=VexJustification(VCCA))
_YAML_APP = "import yaml\n\ndef handle(body):\n    return yaml.load(body, Loader=yaml.FullLoader)\n"


def test_vcca_is_refused_when_the_seed_lists_vulnerable_functions_without_harmful_calls():
    """No silent fallback to the entry test: the reason is what the build loop writes
    into the mutant's `skipped` in metrics.json, as VCNP's refusal (#138)."""
    seed = _with_location(FIXTURE, harmful_calls=None)
    with pytest.raises(ValueError, match="vulnerable_code_cannot_be_controlled_by_adversary refused: "
                                         "the seed lists vulnerable_functions but no sink.harmful_calls"):
        apply_mutation(_YAML_APP, _VCCA_SPEC, seed)


@pytest.mark.parametrize("seed", [FIXTURE, _with_location(FIXTURE, harmful_calls="entry"), NO_VF],
                         ids=["list", "entry", "no vulnerable_functions"])
def test_vcca_is_built_with_harmful_calls_or_without_vulnerable_functions(seed):
    mut = apply_mutation(_YAML_APP, _VCCA_SPEC, seed)
    assert mut.new_source != _YAML_APP
