"""MITRE CWE/CAPEC labels (resources/cwe_catalog.json, issue #19)."""

from __future__ import annotations

import yaml

from vexds.build.writer import _weakness_labels
from vexds.paths import REPO_ROOT
from vexds.spec.cwe import build_catalog, catalog, labels

CWE_XML = b"""<?xml version="1.0"?>
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-7" Name="CWE" Version="9.9" Date="2099-01-01">
 <Weaknesses>
  <Weakness ID="502" Name="Deserialization of Untrusted Data" Status="Draft">
   <Common_Consequences>
    <Consequence><Scope>Integrity</Scope><Impact>Modify Application Data</Impact></Consequence>
    <Consequence><Scope>Availability</Scope><Impact>DoS: Resource Consumption (CPU)</Impact></Consequence>
   </Common_Consequences>
   <Related_Attack_Patterns><Related_Attack_Pattern CAPEC_ID="586"/></Related_Attack_Patterns>
  </Weakness>
  <Weakness ID="78" Name="OS Command Injection" Status="Stable"/>
 </Weaknesses>
</Weakness_Catalog>"""
CAPEC_XML = b"""<?xml version="1.0"?>
<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3" Name="CAPEC" Version="8.8" Date="2099-01-02">
 <Attack_Patterns><Attack_Pattern ID="586" Name="Object Injection"/></Attack_Patterns>
</Attack_Pattern_Catalog>"""


def test_build_catalog_reads_consequences_and_capec_names():
    cat = build_catalog(CWE_XML, CAPEC_XML)
    assert cat["source"]["cwe"]["version"] == "9.9" and cat["source"]["capec"]["version"] == "8.8"
    e = cat["cwe"]["CWE-502"]
    assert e["name"] == "Deserialization of Untrusted Data"
    assert e["consequences"][0] == {"scope": ["Integrity"], "impact": ["Modify Application Data"]}
    assert e["capec"] == [{"id": "CAPEC-586", "name": "Object Injection"}]
    assert cat["cwe"]["CWE-78"]["consequences"] == [] and list(cat["cwe"]) == ["CWE-78", "CWE-502"]


def test_the_shipped_catalog_covers_every_cwe_our_seeds_use():
    from vexds.spec.models import load_seed, seed_paths
    seeds = [p for d in [*REPO_ROOT.glob("datasets/paper10*/spec/seeds"), REPO_ROOT / "tests/fixtures/seeds"]
             for p in seed_paths(d)]
    used = {c for p in seeds for c in load_seed(p).cve.cwe}
    assert used and used <= set(catalog()["cwe"])


def test_labels_carry_the_catalogue_version_and_keep_unknown_ids():
    lab = labels(["CWE-918", "CWE-1035"])
    assert set(lab["catalog"]) == {"cwe", "capec"}
    ssrf, category = lab["weaknesses"]
    assert ssrf["name"].startswith("Server-Side Request Forgery")
    assert any(c["id"] == "CAPEC-664" for c in ssrf["capec"])
    assert category == {"id": "CWE-1035"}        # a MITRE category, not a weakness


def test_samples_get_the_labels_next_to_the_cwe_list():
    out = _weakness_labels(["CWE-502"])
    assert out["weaknesses"][0]["id"] == "CWE-502" and "weakness_catalog" in out


# ------------------------------------------------------------------ the Weakness line (#26 review)

def test_weakness_line_names_the_cwe_and_up_to_three_attack_patterns():
    from vexds.build.prompt import weakness_line
    line = weakness_line(["CWE-78"])
    assert line.startswith("CWE-78 Improper Neutralization of Special Elements used in an OS Command")
    assert line.count("CAPEC-") == 3


def test_weakness_line_drops_a_catch_all_when_a_specific_cwe_is_given():
    from vexds.build.prompt import weakness_line
    assert weakness_line(["CWE-20", "CWE-502"]) == weakness_line(["CWE-502"])
    alone = weakness_line(["CWE-20"])                  # alone: named, no arbitrary attack patterns
    assert alone == "CWE-20 Improper Input Validation"


def test_weakness_line_falls_back_to_the_ids_and_skips_categories_and_retired_entries():
    from vexds.build.prompt import weakness_line
    from vexds.spec.cwe import catalog
    assert weakness_line(["CWE-99999"]) == "CWE-99999"            # not in the catalogue
    assert weakness_line(["CWE-1035"]) == "CWE-1035"              # a category, not a weakness
    retired = next(k for k, v in catalog()["cwe"].items() if v["status"] == "Deprecated")
    assert weakness_line([retired]) == retired


def test_cwe_ids_are_normalised():
    from vexds.build.prompt import weakness_line
    from vexds.spec.cwe import labels, normalize
    assert [normalize(c) for c in ("cwe-78", "78", " CWE-78 ", "NVD-CWE-Other")] == \
        ["CWE-78", "CWE-78", "CWE-78", "NVD-CWE-Other"]
    assert weakness_line(["cwe-78"]) == weakness_line(["CWE-78"])
    assert labels(["78"])["weaknesses"][0]["name"].startswith("Improper Neutralization")


def test_a_missing_catalogue_fails_loudly(monkeypatch, tmp_path):
    import pytest
    from vexds.build import writer
    from vexds.spec import cwe

    cwe.catalog.cache_clear()
    monkeypatch.setattr(cwe, "CATALOG", tmp_path / "nope.json")
    try:
        with pytest.raises(RuntimeError, match="vexds seed import-cwe"):
            writer._weakness_labels(["CWE-78"])
    finally:
        cwe.catalog.cache_clear()


def test_a_seed_without_cwes_gets_no_weakness_line():
    from vexds.build.prompt import weakness_line
    assert weakness_line([]) == ""


def test_a_seed_with_no_cwe_leaves_no_empty_paragraph_in_the_poc_prompt():
    import yaml
    from vexds.build.prompt import _poc_messages
    from vexds.paths import REPO_ROOT
    from vexds.spec.models import Seed
    path = sorted((REPO_ROOT / "tests/fixtures/seeds").glob("*.yaml"))[0]
    seed = Seed.model_validate(yaml.safe_load(path.read_text()))
    seed.cve.cwe = []
    user = _poc_messages(seed, app_files={"app.py": "print('hi')\n"})[1]["content"]
    assert "Weakness:" not in user and "\n\n\n\n" not in user
