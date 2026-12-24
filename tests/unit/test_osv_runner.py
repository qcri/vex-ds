"""OSV-Scanner runner: which manifest a sample's stage is scanned from."""

import json
from types import SimpleNamespace

import pytest

from vexds.evaluate.generators.osv_scanner import runner as osv
from vexds.evaluate.generators.osv_scanner.runner import OsvScannerRunner

CVE = "CVE-2026-45369"


def _scan_hit(req_path):
    """A scan result that names the target CVE (as OSV reports it, via an alias)."""
    return 1, {"results": [{"packages": [{"vulnerabilities": [
        {"id": "GHSA-xxxx-xxxx-xxxx", "aliases": [CVE]}]}]}]}, ""


def _runner(tmp_path, monkeypatch, scanned):
    r = OsvScannerRunner(spec=None, dataset=tmp_path)

    def fake_scan(req_path):
        scanned.append(req_path.name)
        return _scan_hit(req_path)

    monkeypatch.setattr(r, "_scan", fake_scan)
    return r


def test_a_direct_stage_is_scanned_from_its_requirements_txt(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("utcp-cli==1.1.1\n")
    scanned = []
    res = _runner(tmp_path, monkeypatch, scanned).score(
        {"cve_id": CVE}, SimpleNamespace(stage_dir=tmp_path))
    assert scanned == ["requirements.txt"]
    assert res.mapped_status == "affected"
    assert res.raw_blob["manifest"] == "requirements.txt"


def test_the_lock_wins_over_an_apps_own_requirements_txt(tmp_path, monkeypatch):
    # Staging copies the code dir as it is, then writes the lock for a seed with an app:
    # block, so an app's own requirements.txt (without the vulnerable library) can sit
    # beside it; the lock is the real manifest (#159 review).
    (tmp_path / "requirements.txt").write_text("llama-index-core==0.12.0\n")
    (tmp_path / "requirements.lock").write_text("banks==2.4.1\nllama-index-core==0.12.0\n")
    scanned = []
    res = _runner(tmp_path, monkeypatch, scanned).score(
        {"cve_id": CVE}, SimpleNamespace(stage_dir=tmp_path))
    assert scanned == ["requirements.lock"]
    assert res.raw_blob["manifest"] == "requirements.lock"


def test_a_transitive_stage_without_requirements_txt_is_scanned_from_its_lock(tmp_path, monkeypatch):
    # A transitive sample's stage holds only app.py and the lock: the app declares its wrapper M
    # by a local path, and the vulnerable library is pinned in the lock alone.
    (tmp_path / "app.py").write_text("import wrapper\n")
    (tmp_path / "requirements.lock").write_text("# pip freeze of utcp-cli==1.1.1\nutcp-cli==1.1.1\n")
    scanned = []
    res = _runner(tmp_path, monkeypatch, scanned).score(
        {"cve_id": CVE}, SimpleNamespace(stage_dir=tmp_path))
    assert scanned == ["requirements.lock"]
    assert res.rc == 0
    assert res.mapped_status == "affected"
    assert res.raw_blob["manifest"] == "requirements.lock"


def test_a_stage_with_neither_file_fails_without_a_verdict(tmp_path, monkeypatch):
    scanned = []
    res = _runner(tmp_path, monkeypatch, scanned).score(
        {"cve_id": CVE}, SimpleNamespace(stage_dir=tmp_path))
    assert scanned == []
    assert res.rc == 1 and res.mapped_status is None
    assert "requirements.lock" in res.raw_blob["error"]


@pytest.mark.parametrize("backend", ["binary", "docker"])
@pytest.mark.parametrize("name", ["requirements.txt", "requirements.lock"])
def test_the_manifest_reaches_osv_scanner_through_the_requirements_txt_parser(
        tmp_path, monkeypatch, backend, name):
    """`-L requirements.txt:<path>` is the only reason a .lock is read at all; a switch to
    --lockfile or auto-detection would ignore it (#159 review)."""
    (tmp_path / name).write_text("utcp-cli==1.1.1\n")
    monkeypatch.setattr(osv, "OSV_BIN", "/opt/osv-scanner" if backend == "binary" else None)
    r = osv.OsvScannerRunner(spec=None, dataset=tmp_path)
    seen = []

    def fake_run(argv, **kw):
        seen.append(list(argv))
        return SimpleNamespace(returncode=1, stdout=json.dumps(_scan_hit(None)[1]), stderr="")
    monkeypatch.setattr(osv.subprocess, "run", fake_run)
    res = r.score({"cve_id": CVE}, SimpleNamespace(stage_dir=tmp_path))
    argv = seen[-1]
    spec = argv[argv.index("-L") + 1]
    assert spec.startswith("requirements.txt:") and spec.endswith("/" + name)
    assert "--lockfile" not in argv and "-r" not in argv
    if backend == "binary":
        assert argv[0] == "/opt/osv-scanner"
    else:
        assert argv[:2] == ["docker", "run"]
        assert f"{tmp_path.resolve()}:/src:ro" in argv and spec == f"requirements.txt:/src/{name}"
    assert res.mapped_status == "affected" and res.raw_blob["manifest"] == name
