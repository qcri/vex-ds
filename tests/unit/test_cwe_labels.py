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
    seeds = [*REPO_ROOT.glob("datasets/paper10*/spec/seeds/*.yaml"), *REPO_ROOT.glob("tests/fixtures/seeds/*.yaml")]
    used = {c for p in seeds for c in yaml.safe_load(p.read_text())["cve"]["cwe"]}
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
