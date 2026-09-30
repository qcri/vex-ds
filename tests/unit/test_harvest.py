"""Seed harvesting (`vexds seed harvest`) and schema v2, offline.

Every advisory source is replaced by canned responses for a made-up CVE, so the
whole path (aggregate -> fix commit -> class -> c.api -> both writers) runs
without network.
"""

from __future__ import annotations

from datetime import date

import pytest
import yaml
from pydantic import ValidationError

from vexds.harvest import capi, emit_legacy, emit_v2, fixcommit, sources
from vexds.harvest.cli import validate_main
from vexds.harvest.facts import harvest
from vexds.spec.v2 import Advisory, SeedBundle

CVE = "CVE-2099-0001"
GHSA = "GHSA-aaaa-bbbb-cccc"
PROSE = ("demolib's demolib.loader.load_config function uses pickle to deserialize "
         "untrusted data, allowing arbitrary code execution.")
PATCH = """diff --git a/src/demolib/loader.py b/src/demolib/loader.py
--- a/src/demolib/loader.py
+++ b/src/demolib/loader.py
@@ -10,3 +10,3 @@ def load_config(path):
-    return pickle.load(f)
+    return json.load(f)
"""

RESPONSES = {
    sources.CVE_STATE.format(cve=CVE): {
        "cveMetadata": {"state": "PUBLISHED", "datePublished": "2099-01-10T00:00:00Z"}},
    sources.NVD.format(cve=CVE): {"vulnerabilities": [{"cve": {
        "published": "2099-01-12T10:00:00.000",
        "descriptions": [{"lang": "en", "value": PROSE}],
        "weaknesses": [{"description": [{"value": "CWE-502"}]}],
        "references": [{"url": "https://github.com/demo/demolib/commit/abcdef1234567"}]}}]},
    sources.OSV.format(id=CVE): {"id": CVE, "published": "2099-01-12T11:00:00Z", "aliases": [GHSA]},
    sources.OSV.format(id=GHSA): {
        "id": GHSA, "published": "2099-01-05T00:00:00Z",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "demolib"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
                      "versions": ["1.0.0", "1.1.0"]}]},
    sources.GHSA_BY_CVE.format(cve=CVE): [{
        "ghsa_id": GHSA, "cve_id": CVE, "published_at": "2099-01-05T08:00:00Z",
        "description": PROSE, "cwes": [{"cwe_id": "CWE-502"}],
        "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "demolib"}}]}],
    sources.PYPI.format(name="demolib"): {
        "info": {"name": "demolib"}, "releases": {"1.0.0": [], "1.1.0": [], "1.2.0": []}},
}


@pytest.fixture
def offline(monkeypatch, tmp_path):
    monkeypatch.setattr(sources, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(sources, "_get_json", lambda url, headers=None: RESPONSES.get(url))
    monkeypatch.setattr(sources, "_get", lambda url, headers=None: (404, None))
    monkeypatch.setattr(fixcommit, "_fetch_text",
                        lambda url: PATCH if url.endswith("abcdef1234567.patch") else None)
    return tmp_path


# ------------------------------------------------------------------ dates

def test_disclosed_is_the_earliest_date_and_ties_prefer_the_own_id():
    m = sources.MultiAdvisory(vuln_id=CVE, dates={
        f"nvd:{CVE}": "2099-01-12", f"ghsa:{GHSA}": "2099-01-05", f"osv:{GHSA}": "2099-01-05"})
    assert m.disclosed() == ("2099-01-05", f"ghsa:{GHSA}")        # tie: alphabetical
    m.dates[f"cve.org:{CVE}"] = "2099-01-05"
    assert m.disclosed() == ("2099-01-05", f"cve.org:{CVE}")      # tie: the CVE's own entry
    assert sources.MultiAdvisory(vuln_id=CVE).disclosed() == (None, None)


def test_v2_advisory_checks_disclosed_against_dates():
    base = {"id": CVE, "uri": "u", "cwe": ["CWE-502"]}
    dates = {f"nvd:{CVE}": date(2099, 1, 12), f"ghsa:{GHSA}": date(2099, 1, 5)}
    Advisory(**base, dates=dates, disclosed=date(2099, 1, 5), disclosed_by=f"ghsa:{GHSA}")
    with pytest.raises(ValidationError, match="earliest"):
        Advisory(**base, dates=dates, disclosed=date(2099, 1, 12), disclosed_by=f"nvd:{CVE}")
    with pytest.raises(ValidationError, match="disclosed_by"):
        Advisory(**base, dates=dates, disclosed=date(2099, 1, 5), disclosed_by=f"nvd:{CVE}")
    with pytest.raises(ValidationError, match="dates is empty"):
        Advisory(**base, disclosed=date(2099, 1, 5), disclosed_by=f"nvd:{CVE}")


# ------------------------------------------------------------------ c.api

def test_import_names_prefer_the_fix_commit_paths():
    fix = fixcommit.extract([PATCH.replace("src/demolib", "lib/yaml")])
    assert capi.import_names("pyyaml", fix)[0] == "yaml"
    # Without fix paths the dist name leads; stripped forms are extra candidates only.
    assert capi.import_names("pyjwt", {}) == ["pyjwt", "jwt"]
    assert capi.import_names("pydantic", {})[0] == "pydantic"


def test_raw_sink_is_relative_to_the_library():
    assert capi.is_raw_sink("pickle.loads", ["demolib"])
    assert capi.is_raw_sink("eval")
    assert not capi.is_raw_sink("yaml.load", ["yaml", "pyyaml"])   # pyyaml's own module
    assert not capi.is_raw_sink("PyJWKClient")                      # a library class


@pytest.mark.parametrize("junk", ["powershell.exe", "Microsoft.IdentityModel.Tokens", "p.text"])
def test_prose_junk_is_not_a_candidate(junk):
    names = [c.name for c in capi.propose_baseline(f"the {junk} call", {})]
    assert junk not in names


# ------------------------------------------------------------------ end to end

def test_harvest_facts(offline):
    h = harvest(CVE, use_cache=False)
    assert (h.pypi_name, h.import_name, h.affected_version, h.fixed_version) == \
        ("demolib", "demolib", "1.1.0", "1.2.0")
    assert h.cwe == ["CWE-502"] and h.category == "deserialization"
    # pickle.loads is a raw sink, so the fix-touched library function goes on top.
    assert h.top.name == "load_config" and "re-anchored from raw sink pickle.loads" in h.top.why
    assert h.disposition == "eligible"
    assert h.dates == {f"cve.org:{CVE}": "2099-01-10", f"ghsa:{GHSA}": "2099-01-05",
                       f"nvd:{CVE}": "2099-01-12", f"osv:{CVE}": "2099-01-12",
                       f"osv:{GHSA}": "2099-01-05"}
    assert (h.disclosed, h.disclosed_by) == ("2099-01-05", f"ghsa:{GHSA}")


def test_legacy_draft_validates_and_flags_every_harvested_value(offline):
    h = harvest(CVE, use_cache=False)
    path, ok, detail, flags = emit_legacy.write(h, offline / "legacy")
    assert ok, detail
    text = path.read_text()
    d = yaml.safe_load(text)
    assert d["cve"]["location"]["fq_call"] == "load_config"
    assert d["cve"]["disclosed"] == "2099-01-05"
    assert "fq_call: load_config  # NEEDS_HUMAN: AUTO-FILLED(harvest)" in text
    assert "prompt_template: 'TODO: synth prompt'  # NEEDS_HUMAN" in text
    assert flags == text.count("  # NEEDS_HUMAN:")         # one per flagged line, header excluded
    assert validate_main([str(path)]) == 0


def test_v2_draft_is_valid_but_not_buildable(offline):
    h = harvest(CVE, use_cache=False)
    seed_dir, res = emit_v2.write(h, offline / "v2")
    assert res["valid"], res["errors"]
    assert not res["buildable"]
    assert set(res["unverified"]) == {"seed.sink.module", "seed.sink.fq_call", "seed.sink.safe_alternatives",
                                      "synth.sink_recipe", "poc.payload",
                                      "verification.v_dyn.library_reach_function"}
    b = SeedBundle.load(seed_dir)
    assert b.seed.advisory.disclosed == date(2099, 1, 5)
    assert b.seed.sink.fq_call == "load_config"
    assert "component_not_present" in b.mutation.skip           # V_dyn cannot see absence yet
    assert "component_not_present" not in b.justifications
    assert b.seed.provenance["sink.fq_call"].candidates[0] == "load_config"
    assert validate_main([str(offline / "v2")]) == 0
    assert validate_main([str(offline / "v2"), "--buildable"]) == 1


def test_v2_rejects_a_category_the_cwes_do_not_give(offline):
    h = harvest(CVE, use_cache=False)
    seed_dir, _ = emit_v2.write(h, offline / "v2")
    seed = yaml.safe_load((seed_dir / "seed.yaml").read_text())
    seed["advisory"]["cwe"] = ["CWE-20"]                        # generic: maps to no class
    (seed_dir / "seed.yaml").write_text(yaml.safe_dump(seed))
    res = emit_v2.check(seed_dir)
    assert not res["valid"] and "no single category" in res["errors"][0]


def test_unknown_advisory_is_not_buildable(monkeypatch, tmp_path):
    monkeypatch.setattr(sources, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(sources, "_get_json", lambda url, headers=None: None)
    monkeypatch.setattr(sources, "_get", lambda url, headers=None: (404, None))
    h = harvest("CVE-2099-9999", use_cache=False)
    assert h.disposition == "not_buildable" and h.disclosed is None
    path, ok, detail, _ = emit_legacy.write(h, tmp_path / "legacy")
    # Written, flagged, but not loadable: with no class there is no exploit kind,
    # and the placeholder `unknown` is not in resources/exploit_kinds.yaml (#19).
    assert not ok and "unknown exploit kind" in detail
    assert "no publication date found" in path.read_text()
    _, res = emit_v2.write(h, tmp_path / "v2")
    assert not res["valid"]                                     # v2 invents nothing
