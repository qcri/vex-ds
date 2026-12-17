"""The fixed run from a fix commit (Jawed, 2026-12-10): a fix that never reached PyPI
(templated_dictionary CVE-2023-6395: 1.4.1 is not on PyPI) is installed as
`<dist> @ git+<repo>@<commit>`, with the same consumer and PoC. No Docker here: the
seed parsing, the image tags, the pip requirement strings, the resolved.json check
and the harvester. The real image build runs in the slow suite only.
"""

from __future__ import annotations

import json
import subprocess
import sys
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from vexds import sandbox as sb
from vexds.harvest import emit_v2, sources
from vexds.harvest.facts import harvest
from vexds.sandbox import docker as dockersandbox
from vexds.spec.adapt import to_seed
from vexds.spec.models import AppSpec, FixedCommit, Library
from vexds.spec.v2 import Library as LibraryV2
from vexds.spec.v2 import SeedBundle
from vexds.verify import gate
from vexds.verify.probes import FIXED_PROBE, ROLE_DECIDES_AFFECTED, ProbeResult

REPO = "https://github.com/xsuchy/templated-dictionary"
SHA = "bcd90f0dafa365575c4b101e6f5d98c4ef4e4b69"
REF = f"git+{REPO}@{SHA}"


# ---- the seed -------------------------------------------------------------------------

def test_a_fixed_commit_is_a_repo_and_a_full_hash():
    c = FixedCommit(repo=REPO, commit=SHA)
    assert c.ref == REF
    for bad in ({"repo": REPO, "commit": SHA[:10]},           # a short hash names no single tree
                {"repo": "http://github.com/x/y", "commit": SHA},
                {"repo": REPO + "@main", "commit": SHA},
                {"repo": REPO, "commit": SHA, "branch": "main"}):
        with pytest.raises(ValidationError):
            FixedCommit(**bad)


def test_the_fixed_install_is_the_release_else_the_commit():
    assert Library(purl="pkg:pypi/x", version="1.2", fixed_version="1.4.1").fixed_install == "1.4.1"
    assert Library(purl="pkg:pypi/x", version="1.2",
                   fixed_commit={"repo": REPO, "commit": SHA}).fixed_install == REF
    assert Library(purl="pkg:pypi/x", version="1.2").fixed_install is None
    with pytest.raises(ValidationError, match="both set"):
        Library(purl="pkg:pypi/x", version="1.2", fixed_version="1.4.1",
                fixed_commit={"repo": REPO, "commit": SHA})


def test_a_v2_seed_carries_the_commit_to_the_seed_the_pipeline_reads(tmp_path):
    from vexds.paths import REPO_ROOT
    import shutil
    import yaml
    src = REPO_ROOT / "datasets/paper10-direct/spec/seeds/templated_dictionary-cve-2023-6395"
    if not src.is_dir():
        pytest.skip("seed not in this checkout")
    d = tmp_path / src.name
    shutil.copytree(src, d)
    doc = yaml.safe_load((d / "seed.yaml").read_text())
    assert "fixed_version" not in doc["library"]
    doc["library"]["fixed_commit"] = {"repo": REPO, "commit": SHA}
    (d / "seed.yaml").write_text(yaml.safe_dump(doc))
    seed = to_seed(SeedBundle.load(d))
    assert seed.library.fixed_version is None and seed.library.fixed_install == REF
    with pytest.raises(ValidationError, match="both set"):
        LibraryV2(**{**doc["library"], "fixed_version": "1.4.1"})


# ---- the requirement and the tags ----------------------------------------------------------

def test_the_requirement_is_unchanged_for_a_release_and_a_direct_reference_for_a_commit():
    assert sb.library_requirement("templated_dictionary", "1.2") == "templated_dictionary==1.2"
    assert sb.library_requirement("templated_dictionary", REF) == f"templated_dictionary @ {REF}"
    assert sb.commit_of(REF) == SHA and sb.commit_of("1.2") is None
    assert sb.parse_library_pin("pyyaml==6.0.1") == ("pyyaml", "6.0.1")
    assert sb.parse_library_pin(f"templated_dictionary @ {REF}") == ("templated_dictionary", REF)
    with pytest.raises(ValueError):
        sb.parse_library_pin(f"templated_dictionary @ git+{REPO}@main")


def test_the_cve_image_tag_of_a_commit_carries_the_hash():
    release = dockersandbox.cve_image_tag("pkg:pypi/templated_dictionary", "1.2", "3.11")
    commit = dockersandbox.cve_image_tag("pkg:pypi/templated_dictionary", REF, "3.11")
    assert release == "vexds-cve:templated_dictionary_1_2_py3_11_v0-2-0"   # as before
    assert commit == f"vexds-cve:templated_dictionary_git_{SHA}_py3_11_v0-2-0"
    other = dockersandbox.cve_image_tag("pkg:pypi/templated_dictionary", REF.replace(SHA, "0" * 40), "3.11")
    assert other != commit and len(commit.split(":", 1)[1]) <= 128


def test_the_app_image_tag_of_a_commit_pin_carries_the_hash(tmp_path):
    lock = tmp_path / "requirements.lock"
    lock.write_text("jinja2==3.1.4\ntemplated_dictionary==1.2\n")
    spec = AppSpec(source=str(tmp_path), lockfile=str(lock), library_pin="templated_dictionary==1.2")
    fixed = spec.model_copy(update={"library_pin": f"templated_dictionary @ {REF}"})
    t_rel, t_fix = dockersandbox.app_image_tag(spec, "3.11"), dockersandbox.app_image_tag(fixed, "3.11")
    assert "templated_dictionary_1_2" in t_rel
    assert f"templated_dictionary_git_{SHA}" in t_fix and "github" not in t_fix
    assert t_rel != t_fix and len(t_fix.split(":", 1)[1]) <= 128


def test_a_commit_pin_is_forced_in_without_deps_and_a_release_pin_as_before():
    assert dockersandbox.library_pin_install("pyyaml==6.0.1", "C") == \
        "RUN C pip install --disable-pip-version-check pyyaml==6.0.1"
    assert dockersandbox.library_pin_install(f"templated_dictionary @ {REF}", "C") == \
        f"RUN C pip install --disable-pip-version-check --force-reinstall --no-deps " \
        f"'templated_dictionary @ {REF}'"


def test_resolved_json_checks_the_installed_commit(tmp_path):
    """The emitter reads the commit from the dist's direct_url.json: the commit's version
    can be the affected release's (templated_dictionary's fix commit says 1.2). Here the
    dist (pytest) is installed from an index, so no commit: the build must fail."""
    emitter = tmp_path / "emit.py"
    emitter.write_text(dockersandbox._RESOLVED_EMITTER)
    lock = tmp_path / "lock"
    lock.write_text("")
    out = tmp_path / "resolved.json"
    import pytest as _pytest
    ok = subprocess.run([sys.executable, str(emitter), str(lock), f"pytest=={_pytest.__version__}", str(out)],
                        capture_output=True, text=True)
    assert ok.returncode == 0 and json.loads(out.read_text())["library_pin_satisfied"] is True
    bad = subprocess.run([sys.executable, str(emitter), str(lock), f"pytest @ git+https://x.test/p@{SHA}", str(out)],
                         capture_output=True, text=True)
    payload = json.loads(out.read_text())
    assert bad.returncode == 1 and "NOT satisfied" in bad.stderr
    assert payload["library_pin_satisfied"] is False and payload["library_commit"] is None


# ---- the fixed run ------------------------------------------------------------------------

def _commit_seed(app=None):
    from vexds.spec.models import Seed
    import yaml
    from pathlib import Path
    seed = Seed.model_validate(yaml.safe_load(
        (Path(__file__).resolve().parents[2] / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))
    lib = seed.library.model_copy(update={"fixed_version": None,
                                          "fixed_commit": FixedCommit(repo=REPO, commit=SHA)})
    return seed.model_copy(update={"library": lib, "app": app})


def _sandbox(tmp_path):
    wd = tmp_path / "wd"
    wd.mkdir()
    (wd / "app.py").write_text("print('app')\n")
    return SimpleNamespace(workdir=wd, backend="docker")


def _reading() -> dict:
    return ProbeResult(FIXED_PROBE, "control", True, ROLE_DECIDES_AFFECTED,
                       evidence={"effect_seen": False, "app_ran": True}).to_dict()


def test_the_fixed_run_installs_the_commit_and_records_it(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(dockersandbox, "ensure_cve_image",
                        lambda purl, version, **k: seen.update(version=version) or "img")
    monkeypatch.setattr(dockersandbox, "run_verify_container",
                        lambda image, wd, **k: seen.update(seed=json.loads((wd / "seed.json").read_text()))
                        or {"fixed": _reading()})
    r = gate.fixed_run(_sandbox(tmp_path), _commit_seed())
    assert seen["version"] == REF and seen["seed"]["library"]["version"] == REF
    assert r.measured and r.triggered and r.evidence["fixed_version"] == REF


def test_a_closure_gets_the_commit_pin_and_keeps_its_app(tmp_path, monkeypatch):
    app = AppSpec(source="apps/x", lockfile="apps/x/requirements.lock", library_pin="pyyaml==5.3.1")
    specs = []
    monkeypatch.setattr(dockersandbox, "ensure_app_image", lambda spec, **k: specs.append(spec) or "img")
    monkeypatch.setattr(dockersandbox, "run_verify_container", lambda *a, **k: {"fixed": _reading()})
    gate.fixed_run(_sandbox(tmp_path), _commit_seed(app=app))
    assert specs[0].library_pin == f"pyyaml @ {REF}"
    assert (specs[0].source, specs[0].lockfile) == (app.source, app.lockfile)


def test_a_failed_commit_build_is_unavailable_and_names_the_commit(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("git clone failed")
    monkeypatch.setattr(dockersandbox, "ensure_cve_image", boom)
    r = gate.fixed_run(_sandbox(tmp_path), _commit_seed())
    assert not r.measured and gate.unavailable_kind(r.evidence["reason"]) == "image did not build"
    assert r.evidence["fixed_version"] == REF


def test_the_paper_report_shows_a_fixed_run_from_a_commit():
    from vexds.evaluate.metrics import paper
    rows = [{"seed_id": "t", "kind": "synthetic-direct", "admitted": True, "fixed_run": "clean",
             "fixed_run_installed": REF},
            {"seed_id": "b", "kind": "synthetic-direct", "admitted": True, "fixed_run": "clean",
             "fixed_run_installed": "2.4.2"}]
    fr = paper.fixed_runs(rows)
    assert fr["installed"] == {"b": "2.4.2", "t": REF} and fr["from_commit"] == ["t"]
    assert paper.fixed_run_line(fr).endswith("; 1 fixed run(s) installed a fix commit")
    assert paper.fixed_run_facts({"fixed_run": "clean", "fixed_run_installed": REF}, None)[2] == REF


# ---- the harvester ----------------------------------------------------------------------------

def _m(monkeypatch, info=None, **kw):
    monkeypatch.setattr(sources, "_pypi_json", lambda name: {"info": info or {}, "releases": {"1.2": []}})
    return sources.MultiAdvisory(vuln_id="CVE-2023-6395", pypi_name="templated_dictionary", **kw)


def test_the_harvester_takes_the_osv_range_fix_commit_first(monkeypatch):
    m = _m(monkeypatch, info={"home_page": REPO}, fixed="1.4.1",
           fix_commits=[f"{REPO}/commit/{SHA}"], git_repos=[f"{REPO}|0|{'0740bd0c' * 5}"])
    commit, note = sources.fixed_commit(m)
    assert commit == {"repo": REPO, "commit": "0740bd0c" * 5}
    assert "OSV repository range" in note and "the one PyPI names" in note


def test_the_harvester_keeps_only_commits_of_the_projects_repo(monkeypatch):
    other = "https://github.com/Linuxfabrik/monitoring-plugins/commit/" + "2" * 40
    m = _m(monkeypatch, info={"project_urls": {"Source": REPO}}, fix_commits=[other, f"{REPO}/commit/{SHA}"])
    assert sources.fixed_commit(m)[0] == {"repo": REPO, "commit": SHA}
    m = _m(monkeypatch, info={"home_page": REPO}, fix_commits=[other])
    assert sources.fixed_commit(m) == (None, None)
    # a short hash is not installed
    m = _m(monkeypatch, git_repos=[f"{REPO}|0|bcd90f0daf"])
    assert sources.fixed_commit(m) == (None, None)


CVE = "CVE-2099-0001"


def test_a_harvested_seed_gets_the_commit_when_pypi_lacks_the_fix(monkeypatch, tmp_path):
    from tests.unit import test_harvest as th
    responses = dict(th.RESPONSES)
    responses[sources.PYPI.format(name="demolib")] = {
        "info": {"name": "demolib", "home_page": "https://github.com/demo/demolib"},
        "releases": {"1.0.0": [], "1.1.0": []}}
    osv = json.loads(json.dumps(responses[sources.OSV.format(id=th.GHSA)]))
    osv["affected"][0]["ranges"].append({"type": "GIT", "repo": "https://github.com/demo/demolib",
                                         "events": [{"introduced": "0"}, {"fixed": SHA}]})
    responses[sources.OSV.format(id=th.GHSA)] = osv
    monkeypatch.setattr(sources, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(sources, "_get_json", lambda url, headers=None: responses.get(url))
    monkeypatch.setattr(sources, "_get", lambda url, headers=None: (404, None))
    monkeypatch.setattr(th.fixcommit, "_fetch_text", lambda url: None)
    h = harvest(CVE, use_cache=False)
    seed_dir, res = emit_v2.write(h, tmp_path / "v2")
    assert res["valid"], res["errors"]
    seed = SeedBundle.load(seed_dir).seed
    assert seed.library.fixed_version is None
    assert seed.library.fixed_commit.ref == f"git+https://github.com/demo/demolib@{SHA}"
    assert seed.provenance["library.fixed_commit"].by == "auto"
    assert seed.provenance["library.fixed_version"].source.startswith(f"UNSET ({sources.FIXED_NOT_ON_PYPI})")
