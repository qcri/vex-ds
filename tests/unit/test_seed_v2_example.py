"""The annotated v2 example seed (tests/fixtures/seeds_v2/) stays valid, buildable and
true to the paper seed its facts come from."""

from __future__ import annotations

import pytest
import yaml
from pydantic import ValidationError

from vexds.harvest.cli import validate_main
from vexds.paths import REPO_ROOT
from vexds.harvest.provenance import load as load_provenance, merged
from vexds.spec.v2 import FILES, PROVENANCE_FILE, SeedBundle, SeedFile

EXAMPLE = REPO_ROOT / "tests/fixtures/seeds_v2/ply-cve-2025-56005"
PAPER = REPO_ROOT / "tests/fixtures/seeds/ply_cve_2025_56005.yaml"   # legacy ply seed, kept when paper10-direct dropped ply (#111)


def test_the_example_is_valid_and_buildable():
    b = SeedBundle.load(EXAMPLE)
    assert b.buildable and b.unverified == []
    assert sorted(p.name for p in EXAMPLE.iterdir()) == sorted(f"{n}.yaml" for n in FILES)
    assert validate_main([str(EXAMPLE), "--buildable"]) == 0


def test_the_example_agrees_with_the_paper_seed():
    b = SeedBundle.load(EXAMPLE)
    paper = yaml.safe_load(PAPER.read_text())
    loc = paper["cve"]["location"]
    assert (b.seed.sink.module, b.seed.sink.fq_call) == (loc["module"], loc["fq_call"])
    assert b.seed.library.affected_version == paper["library"]["version"]
    assert b.seed.advisory.cwe == paper["cve"]["cwe"]
    launch = b.synth.app.launch
    assert (launch.http.port, launch.http.method, launch.http.path) == (
        paper["synth"]["expected_port"], paper["synth"]["poc"]["method"], paper["synth"]["poc"]["path"])
    vd = paper["verification"]["v_dyn"]
    assert b.verification.v_dyn.library_reach_function == vd["library_reach_function"]
    assert b.verification.v_stat.engine == paper["verification"]["v_stat"]["engine"]


def test_v2_has_no_reach_flag_and_a_missing_reach_function_is_not_buildable(tmp_path):
    """#12 (2026-10-14): the probe catalogue decides whether library_reach counts,
    so v2 refuses the old flag; a seed without the function loads but is a draft,
    and `unverified` names the field."""
    import shutil
    from vexds.spec.v2 import VerificationFile
    doc = yaml.safe_load((EXAMPLE / "verification.yaml").read_text())
    with pytest.raises(ValidationError, match="require_library_reach"):
        VerificationFile.model_validate({**doc, "v_dyn": {**doc["v_dyn"], "require_library_reach": True}})
    draft = tmp_path / EXAMPLE.name
    shutil.copytree(EXAMPLE, draft)
    doc["v_dyn"].pop("library_reach_function")
    doc["unverified"] = ["v_dyn.library_reach_function"]
    (draft / "verification.yaml").write_text(yaml.safe_dump(doc))
    b = SeedBundle.load(draft)
    assert not b.buildable and b.unverified == ["verification.v_dyn.library_reach_function"]
    assert validate_main([str(draft), "--buildable"]) == 1


PROVIDED = REPO_ROOT / "datasets/realworld-direct/spec/seeds/plagiarism-detection-c6aa6fa-ghsa-wf5f-4jwr-ppcp"


@pytest.mark.parametrize("folder, mode", [(EXAMPLE, "advisory"), (PROVIDED, "hard")],
                         ids=["synthesized-advisory", "provided-hard"])
def test_the_vstat_mode_follows_the_consumer(folder, mode):
    """2026-11-25-full-runs-and-vstat-rule: V_stat gates every synthesized program and no
    provided one, so a seed that sets the other mode does not load."""
    docs = {n: yaml.safe_load((folder / f"{n}.yaml").read_text()) or {} for n in FILES}
    split = (folder / PROVENANCE_FILE).is_file()
    SeedBundle.from_docs(docs, split=split)
    docs["verification"]["v_stat"]["mode"] = mode
    with pytest.raises(ValidationError, match="v_stat.mode is"):
        SeedBundle.from_docs(docs, split=split)


def _seed(**sink):
    doc = yaml.safe_load((EXAMPLE / "seed.yaml").read_text())
    doc["sink"].update(sink)
    return doc


def test_an_empty_list_counts_as_set_only_when_checked():
    doc = _seed(safe_alternatives=[])
    SeedFile(**doc)                                            # checked: "there is none"
    doc["provenance"]["sink.safe_alternatives"]["verified"] = False
    with pytest.raises(ValidationError, match="not listed in `unverified`"):
        SeedFile(**doc)
    doc["unverified"] = ["sink.safe_alternatives"]
    SeedFile(**doc)                                            # unchecked and declared so


@pytest.mark.parametrize("line", ["upstream_fix: none", "upstream_fix: 9.9.1",
                                  "upstream_fix: commit bcd90f0daf", "upstream_fix: '5.4'"])
def test_vulnerable_functions_with_their_source_are_accepted(line):
    """#138 review (2026-11-18): the list's source is recorded, the release or commit
    whose diff names it, or `none` (YAML reads it as the string, not null)."""
    doc = _seed(vulnerable_functions=[{"ply/yacc.py": "yacc"}])
    doc["library"].update(yaml.safe_load(line))
    assert SeedFile(**doc).library.upstream_fix == line.split(": ", 1)[1].strip("'")


@pytest.mark.parametrize("fix, error", [
    (None, "sink.vulnerable_functions is set but library.upstream_fix is not"),
    ("", "library.upstream_fix is empty"),
    ("None", "write \"none\", lowercase"),
])
def test_vulnerable_functions_without_their_source_are_refused(fix, error):
    doc = _seed(vulnerable_functions=[{"ply/yacc.py": "yacc"}])
    if fix is not None:
        doc["library"]["upstream_fix"] = fix
    with pytest.raises(ValidationError, match=error):
        SeedFile(**doc)


def test_no_list_needs_no_source():
    doc = _seed()
    assert not doc["sink"].get("vulnerable_functions") and "upstream_fix" not in doc["library"]
    SeedFile(**doc)


# ------------------------------------------------------------------ the harvester against the reference

# The live reference is a paper seed we still build: ply's advisory data no longer names a
# package, so harvesting CVE-2025-56005 cannot produce a draft any more (#84).
REFERENCE = REPO_ROOT / "datasets/paper10-direct/spec/seeds/snorkel-cve-2026-31223"

# Fields where the harvester's draft for snorkel does not match the reference yet, and why.
# When the harvester gets one right, the test fails and asks for it to be removed here.
KNOWN_GAPS = {
    ("seed", "sink.fq_call"): "the ranker picks the base class's BaseLabeler.load, not LabelModel.load",
    ("seed", "sink.module"): "follows from the fq_call pick (snorkel, not the label_model module)",
    ("seed", "sink.safe_alternatives"): "class default (json.loads, yaml.safe_load); the paper seed has json.loads",
    ("verification", "v_stat.engine"): "harvester default codeql; the paper seed ran semgrep",
    ("verification", "v_stat.mode"): "harvester sets advisory for deserialization; the paper seed leaves it unset",
    ("synth", "app.launch.http.port"): "harvester default 8000; ports are assigned per seed (P4, open)",
    ("synth", "app.launch.http.path"): "harvester default /; the paper app serves /load",
}
# Fields that must match exactly.
MUST_MATCH = [
    ("seed", "library.purl"), ("seed", "library.affected_version"), ("seed", "advisory.id"),
    ("seed", "advisory.cwe"), ("seed", "advisory.disclosed"), ("seed", "advisory.disclosed_by"),
    ("seed", "mutation_profile"), ("synth", "transitive"), ("synth", "consumer"),
    ("synth", "app.launch.transport"), ("verification", "v_dyn.witness"),
]


def _get(doc, dotted):
    for part in dotted.split("."):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


@pytest.mark.slow
def test_the_harvester_draft_against_the_reference():
    """Live: harvest CVE-2026-31223 (advisories over the network) and compare."""
    from vexds.harvest import emit_v2
    from vexds.harvest.facts import harvest

    h = harvest("CVE-2026-31223")
    if h.disposition == "not_buildable" or any("could not be reached" in g for g in h.gaps):
        pytest.skip(f"advisory sources unavailable: {h.gaps}")
    draft = {k: yaml.safe_load(yaml.safe_dump(v)) for k, v in emit_v2.build(h).items()}
    # the reference is split (#190): its moved values and provenance blocks put back
    prov = load_provenance(REFERENCE)
    ref = {n: merged(yaml.safe_load((REFERENCE / f"{n}.yaml").read_text()), prov, f"{n}.yaml")
           for n in FILES}
    for n in FILES:
        if (prov.get("how") or {}).get(f"{n}.yaml"):
            ref[n]["provenance"] = prov["how"][f"{n}.yaml"]

    for f, field in MUST_MATCH:
        assert _get(draft[f], field) == _get(ref[f], field), f"{f}.yaml {field}"
    assert set(ref["seed"]["advisory"]["dates"]) <= set(draft["seed"]["advisory"]["dates"])
    fixed = [f"{f}.yaml {field}" for (f, field) in KNOWN_GAPS
             if _get(draft[f], field) == _get(ref[f], field)]
    assert not fixed, f"the harvester now gets these right; remove them from KNOWN_GAPS: {fixed}"
