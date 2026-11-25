"""Which VEX entry is about the target CVE: the tool writes the GHSA/PYSEC id it got from OSV's
package query, and OSV does not always file a record under the CVE id (utcp-cli's
CVE-2026-45369 is only an alias of GHSA-33p6-5jxp-p3x4), so the entry ids are looked up too."""

from __future__ import annotations

import urllib.error

import pytest

from vexds.evaluate.generators.owasp_sbomvex import runner as owasp

OSV = {  # OSV's aliases per record id, as of 2026-11-25; CVE-2026-45369 has no record of its own
    "GHSA-33p6-5jxp-p3x4": ["CVE-2026-45369", "PYSEC-2026-560"],
    "GHSA-5v57-8rxj-3p2r": ["CVE-2026-45370", "PYSEC-2026-3395"],
    "CVE-2025-55214": ["GHSA-p7q8-grrj-3m8w", "PYSEC-2026-1273"],
}
UTCP_VEX = {"vulnerabilities": [
    {"id": "GHSA-5v57-8rxj-3p2r", "analysis": {"state": "not_affected",
                                               "justification": "vulnerable_code_not_in_execute_path"}},
    {"id": "GHSA-33p6-5jxp-p3x4", "analysis": {"state": "affected"}}]}


@pytest.fixture
def fake_osv(tmp_path, monkeypatch):
    monkeypatch.setattr(owasp, "CACHE", tmp_path)
    calls = []

    def urlopen(url, timeout=None):
        vid = url.rsplit("/", 1)[-1]
        calls.append(vid)
        if vid not in OSV:
            raise urllib.error.HTTPError(url, 404, "not found", {}, None)

        class R:
            def read(self):
                import json
                return json.dumps({"id": vid, "aliases": OSV[vid]}).encode()
        return R()
    monkeypatch.setattr(owasp.urllib.request, "urlopen", urlopen)
    return calls


def test_an_entry_whose_osv_record_names_the_cve_is_the_target(fake_osv):
    ids = owasp.target_ids("CVE-2026-45369", UTCP_VEX)
    assert "GHSA-33p6-5jxp-p3x4" in ids and "GHSA-5v57-8rxj-3p2r" not in ids
    assert owasp.vex_label(UTCP_VEX, ids)[0] == "affected"


def test_before_the_entry_lookup_the_same_vex_was_not_found(fake_osv):
    assert owasp.vex_label(UTCP_VEX, owasp.cve_aliases("CVE-2026-45369"))[0] == "not_found"


def test_a_cve_osv_files_under_its_own_id_still_matches_by_its_aliases(fake_osv):
    vex = {"vulnerabilities": [{"id": "GHSA-p7q8-grrj-3m8w", "analysis": {"state": "affected"}}]}
    assert "GHSA-p7q8-grrj-3m8w" in owasp.target_ids("CVE-2025-55214", vex)


def test_a_404_is_cached_and_an_outage_is_not(fake_osv, tmp_path, monkeypatch):
    assert owasp.osv_aliases("CVE-2026-45369") == []
    assert (tmp_path / "osv-aliases" / "CVE-2026-45369.json").is_file()
    n = len(fake_osv)
    owasp.osv_aliases("CVE-2026-45369")
    assert len(fake_osv) == n                       # served from the cache

    def down(url, timeout=None):
        raise urllib.error.URLError("offline")
    monkeypatch.setattr(owasp.urllib.request, "urlopen", down)
    assert owasp.osv_aliases("GHSA-9999-9999-9999") is None
    assert not (tmp_path / "osv-aliases" / "GHSA-9999-9999-9999.json").exists()
    assert owasp.cve_aliases("CVE-2099-0001") == {"CVE-2099-0001"}
