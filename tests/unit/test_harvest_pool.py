"""harvest/pool.py: the CVEs to harvest, from the OSV PyPI dump."""
import json
import zipfile

from vexds.harvest import pool


def _zip(tmp_path, records):
    p = tmp_path / "all.zip"
    with zipfile.ZipFile(p, "w") as z:
        for r in records:
            z.writestr(f"{r['id']}.json", json.dumps(r))
    return p


def _rec(id_, cve, pkg="lib", cwes=(), fixed="1.1", text="", **kw):
    return {"id": id_, "aliases": [cve], "summary": text, "details": "",
            "database_specific": {"cwe_ids": list(cwes)}, "published": "2026-01-02T00:00:00Z",
            "affected": [{"package": {"ecosystem": "PyPI", "name": pkg},
                          "ranges": [{"events": [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])}]}],
            **kw}


def test_records_of_one_cve_are_merged_and_classified(tmp_path):
    z = _zip(tmp_path, [
        _rec("GHSA-1", "CVE-2026-1", cwes=["CWE-22"]),
        _rec("PYSEC-1", "CVE-2026-1", text="path traversal in load", fixed=None),
        _rec("GHSA-2", "CVE-2020-2", pkg="other", text="Unpickling an untrusted file runs code", cwes=["CWE-20"]),
        _rec("GHSA-3", "CVE-2026-3", cwes=["CWE-79"]),                     # XSS: no witness
        _rec("GHSA-4", "CVE-2026-4", cwes=["CWE-400"]),                    # specific, out of scope
        _rec("GHSA-5", "CVE-2026-5", cwes=["CWE-22"], fixed=None),         # no fix
        _rec("MAL-1", "CVE-2026-6", cwes=["CWE-506"]),
        _rec("GHSA-7", "CVE-2026-7", cwes=["CWE-23"]),                     # a path variant
    ])
    rows, why = pool.build(pool.merge(z))
    got = {r["id"]: (r["kind"], r["class_from"]) for r in rows}
    assert got == {"CVE-2026-1": ("path_traversal", "reported CWE"),
                   "CVE-2020-2": ("deserialization_rce", "advisory prose"),
                   "CVE-2026-7": ("path_traversal", "reported CWE")}
    row = next(r for r in rows if r["id"] == "CVE-2026-1")
    assert row["records"] == ["GHSA-1", "PYSEC-1"] and row["fixed"] == ["1.1"]
    assert why["class cross_site_scripting: no V witness"] == 1 and why["no fixed release"] == 1
    assert why["specific CWE out of scope"] == 1


def test_since_and_cwe_only(tmp_path):
    z = _zip(tmp_path, [_rec("GHSA-1", "CVE-2026-1", cwes=["CWE-22"]),
                        _rec("GHSA-2", "CVE-2020-2", pkg="o", text="pickle load of untrusted data")])
    rows, _ = pool.build(pool.merge(z), since=2025)
    assert [r["id"] for r in rows] == ["CVE-2026-1"]
    rows, _ = pool.build(pool.merge(z), cwe_only=True)
    assert [r["id"] for r in rows] == ["CVE-2026-1"]


def test_main_excludes_and_writes_ids(tmp_path, capsys):
    z = _zip(tmp_path, [_rec("GHSA-1", "CVE-2026-1", cwes=["CWE-22"]),
                        _rec("GHSA-2", "CVE-2026-2", pkg="o", cwes=["CWE-918"])])
    ex = tmp_path / "done.txt"
    ex.write_text("CVE-2026-1\n")
    out = tmp_path / "ids.txt"
    assert pool.main(["--osv-zip", str(z), "--exclude", str(ex), "--ids-out", str(out)]) == 0
    assert out.read_text() == "CVE-2026-2\n" and "in an --exclude file" in capsys.readouterr().out
