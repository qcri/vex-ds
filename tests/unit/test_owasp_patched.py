"""The patched OWASP entry: its own cache key, the patch file it names, and the library-only SBOM
(#155 defect #11)."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

from vexds.evaluate.generators.base import make_runner
from vexds.evaluate.generators.owasp_sbomvex import runner as owasp
from vexds.evaluate.generators.registry import load_generator, load_registry
from vexds.paths import REPO_ROOT

SHIPPED, PATCHED = "owasp-sbomvex-gemma4-26b-a4b", "owasp-sbomvex-gemma4-26b-a4b-patched"


def test_the_patched_entry_is_the_shipped_one_plus_the_patch_and_the_library_sbom():
    a, b = load_generator(SHIPPED).raw, load_generator(PATCHED).raw
    for k in ("generator_model", "source_commit", "model", "docker_network", "llm"):
        assert a[k] == b[k], k
    assert b["sbom"] == "library" and a.get("sbom", "closure") == "closure"
    keys = [(s.generator, s.generator_model, s.generator_version) for s in load_registry().values()]
    assert len(keys) == len(set(keys))


def test_the_patch_file_is_the_one_the_entry_names():
    raw = load_generator(PATCHED).raw
    data = (REPO_ROOT / raw["patch"]).read_bytes()
    assert hashlib.sha256(data).hexdigest()[:12] == raw["patch_sha256_12"]
    assert raw["patch_sha256_12"] in raw["generator_version"]
    for tag in ("P1", "P2", "P3", "P4", "P5"):
        assert f"vexds patch {tag}" in data.decode()


def _dataset(tmp_path, purl):
    seed_dir = tmp_path / "ds" / "seed-a"
    (seed_dir / "synth").mkdir(parents=True)
    (seed_dir / "seed.json").write_text(json.dumps({"library": {"purl": purl, "version": "1"}}))
    return tmp_path / "ds", {"sample_id": "s1", "cve_id": "CVE-2020-14343", "repo_path": "seed-a/synth"}


def test_seed_library_is_the_normalised_pypi_name(tmp_path):
    ds, sample = _dataset(tmp_path, "pkg:pypi/PyYAML")
    assert owasp.seed_library(ds, sample) == "pyyaml"
    ds, sample = _dataset(tmp_path / "b", "pkg:pypi/pdfminer.six")
    assert owasp.seed_library(ds, sample) == "pdfminer-six"


def _sbom_written(tmp_path, monkeypatch, name, purl, lock):
    ds, sample = _dataset(tmp_path, purl)
    r = make_runner(load_generator(name), ds)
    work = tmp_path / "view"
    work.mkdir(exist_ok=True)
    (work / "requirements.lock").write_text(lock)
    monkeypatch.setattr(owasp, "tool_view", lambda *a, **k: work)
    monkeypatch.setattr(subprocess, "run",
                        lambda argv, **kw: SimpleNamespace(returncode=1, stdout="", stderr=""))
    r.score(sample, SimpleNamespace(stage_dir=work))
    sbom = json.loads((r.run_dir / "s1" / "io" / "sbom.json").read_text())
    return [c["name"] for c in sbom["components"]]


LOCK = "config-ingest @ file:///x\npdfminer-six==20221105\nPyYAML==5.3.1\nrequests==2.31.0\n"


def test_the_patched_entry_lists_only_the_vulnerable_library(tmp_path, monkeypatch):
    assert _sbom_written(tmp_path, monkeypatch, PATCHED, "pkg:pypi/PyYAML", LOCK) == ["pyyaml"]
    assert _sbom_written(tmp_path / "b", monkeypatch, PATCHED, "pkg:pypi/pdfminer.six", LOCK) == ["pdfminer-six"]


def test_the_shipped_entry_keeps_the_whole_closure(tmp_path, monkeypatch):
    assert _sbom_written(tmp_path, monkeypatch, SHIPPED, "pkg:pypi/PyYAML", LOCK) == [
        "pdfminer-six", "pyyaml", "requests"]
