"""OSV-Scanner runner: which manifest a sample's stage is scanned from."""

from types import SimpleNamespace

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
    (tmp_path / "requirements.lock").write_text("utcp-cli==1.1.1\n")
    scanned = []
    res = _runner(tmp_path, monkeypatch, scanned).score(
        {"cve_id": CVE}, SimpleNamespace(stage_dir=tmp_path))
    assert scanned == ["requirements.txt"]
    assert res.mapped_status == "affected"
    assert res.raw_blob["manifest"] == "requirements.txt"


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
