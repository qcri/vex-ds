"""A staged real app's call may be in any of its files, not only app.py (#63 point 5):
V_spec checks every file of an affected parent and names where the call is; V_stat runs
on a clean copy of the app's files."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.spec.models import Seed, VSpecSpec, load_seed
from vexds.verify.spec import staged_app_files, v_spec_files

REPO = Path(__file__).resolve().parents[2]
READER = 'import fsspec\n\ndef get_filesystem(url):\n    return fsspec.filesystem("reference", fo=url)\n'
LAUNCHER = "import uvicorn\nfrom pkg.main import app\nuvicorn.run(app)\n"


def _workdir(tmp_path):
    for rel, text in {"app.py": LAUNCHER, "pkg/__init__.py": "", "pkg/reader.py": READER,
                      "poc.py": 'import fsspec\nfsspec.filesystem("memory")\n',   # the PoC: not the app
                      "run_harness.py": "x = 1\n", "_vexds_runner.py": "x = 1\n",
                      "requirements.lock": "fsspec==2024.9.0\n",
                      "pkg/__pycache__/reader.cpython-311.py": "x = 1\n",
                      "tests/test_reader.py": READER, "pkg/test_io.py": READER,   # the app's tests
                      "docs/conf.py": "x = 1\n"}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp_path


def test_the_apps_files_are_every_py_file_but_the_harnesss_and_its_tests(tmp_path):
    assert sorted(staged_app_files(_workdir(tmp_path))) == ["app.py", "pkg/__init__.py", "pkg/reader.py"]


def test_v_spec_finds_the_call_in_another_file_and_names_it(tmp_path):
    spec = VSpecSpec(affected_must_contain_call_to="fsspec.filesystem")
    files = staged_app_files(_workdir(tmp_path))
    r = v_spec_files(files, spec, expect_present=True)
    assert r.ok and r.location_calls_found == 1 and "pkg/reader.py (1)" in r.detail
    r = v_spec_files({**files, "pkg/broken.py": "def (:\n"}, spec, expect_present=True)
    assert r.ok and "not parsed: pkg/broken.py" in r.detail
    assert not v_spec_files({"app.py": LAUNCHER}, spec, expect_present=True).ok


def test_an_error_inside_v_spec_is_raised_not_counted_as_unparsed(tmp_path, monkeypatch):
    from vexds.verify import spec as vspec
    monkeypatch.setattr(vspec, "v_spec", lambda *a, **k: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        v_spec_files({"app.py": LAUNCHER}, VSpecSpec(affected_must_contain_call_to="fsspec.filesystem"),
                      expect_present=True)


def _staged_seed():
    d = load_seed(REPO / "datasets/paper10-direct/spec/seeds/pyyaml-cve-2020-14343").model_dump(mode="json")
    d["cve"]["location"].update(module="fsspec", symbol="filesystem", fq_call="fsspec.filesystem")
    d["verification"]["v_spec"] = {"affected_must_contain_call_to": "fsspec.filesystem"}
    d["app"] = {"source": "app/", "lockfile": "app/requirements.lock"}
    return Seed.model_validate(d)


def test_the_gate_checks_a_staged_apps_files_on_the_affected_parent(tmp_path, monkeypatch):
    from vexds.verify import gate
    seen = {}

    def fake_stat(path, spec, **kw):
        seen["stat_path"], seen["stat_files"] = path, sorted(
            p.relative_to(path).as_posix() for p in Path(path).rglob("*.py"))
        return gate.VStatResult(ok=True, rule="semgrep:fsspec.filesystem(...)", issues_for_rule=1, raw={}, detail="")
    monkeypatch.setattr(gate, "v_stat", fake_stat)
    monkeypatch.setattr(gate, "v_dyn_baselined", lambda *a, **k: SimpleNamespace(ok=True))
    monkeypatch.setattr(gate, "VerdictBreakdown", lambda **k: SimpleNamespace(**k))
    wd = _workdir(tmp_path)
    sb = SimpleNamespace(workdir=wd, backend="host")
    v = gate.verify(sb, _staged_seed(), LAUNCHER, expect_affected=True)
    assert v.v_spec.ok and "pkg/reader.py (1)" in v.v_spec.detail
    assert seen["stat_files"] == ["app.py", "pkg/__init__.py", "pkg/reader.py"]      # no poc.py
    assert seen["stat_path"] != wd


def test_a_seed_without_an_app_block_keeps_the_app_py_check(tmp_path, monkeypatch):
    from vexds.verify import gate
    seed = _staged_seed().model_copy(update={"app": None})
    monkeypatch.setattr(gate, "v_stat", lambda path, spec, **kw: gate.VStatResult(
        ok=True, rule="r", issues_for_rule=1, raw={"path": str(path)}, detail=""))
    monkeypatch.setattr(gate, "v_dyn_baselined", lambda *a, **k: SimpleNamespace(ok=True))
    monkeypatch.setattr(gate, "VerdictBreakdown", lambda **k: SimpleNamespace(**k))
    v = gate.verify(SimpleNamespace(workdir=_workdir(tmp_path), backend="host"), seed, LAUNCHER,
                    expect_affected=True)
    assert not v.v_spec.ok and v.v_stat.raw["path"].endswith("app.py")


def _verify_mutant(tmp_path, monkeypatch, justification):
    from vexds.verify import gate
    monkeypatch.setattr(gate, "v_stat", lambda path, spec, **kw: gate.VStatResult(
        ok=True, rule="r", issues_for_rule=0, raw={}, detail=""))
    monkeypatch.setattr(gate, "v_dyn_baselined", lambda *a, **k: SimpleNamespace(ok=True))
    monkeypatch.setattr(gate, "VerdictBreakdown", lambda **k: SimpleNamespace(**k))
    return gate.verify(SimpleNamespace(workdir=_workdir(tmp_path), backend="host"), _staged_seed(),
                       LAUNCHER, expect_affected=False, justification=justification)


def test_a_mutant_that_rewrites_app_py_is_refused_when_another_file_keeps_the_call(tmp_path, monkeypatch):
    """#71 review: the mutation rewrites app.py; reader.py still calls the sink."""
    from vexds.spec.models import VexJustification
    v = _verify_mutant(tmp_path, monkeypatch, VexJustification.vulnerable_code_not_in_execute_path)
    assert not v.v_spec.ok and "rewrote app.py only" in v.v_spec.detail and "pkg/reader.py" in v.v_spec.detail


def test_a_library_side_mutant_of_a_staged_app_is_not_refused_by_that_check(tmp_path, monkeypatch):
    from vexds.spec.models import VexJustification
    v = _verify_mutant(tmp_path, monkeypatch, VexJustification.component_not_present)
    assert "rewrote app.py only" not in v.v_spec.detail


# A real app reached transitively (P -> M -> L): app.py only starts the app, and the
# call to M is in the app's own package (titiler-eopf: titiler/eopf/main.py calls
# titiler.xarray's TilerFactory).
FACTORY_MAIN = "from mlib.factory import TilerFactory\n\nmd = TilerFactory()\n"


def _transitive_seed():
    d = _staged_seed().model_dump(mode="json")
    d["cve"]["location"].update(reach_via=["TilerFactory"], transitive=True)
    d["verification"]["v_spec"] = {"affected_must_contain_call_to": "mlib.factory.TilerFactory"}
    return Seed.model_validate(d)


def _verify_transitive(tmp_path, monkeypatch, app_py, *, expect_affected=True):
    from vexds.verify import gate
    wd = _workdir(tmp_path)
    (wd / "app.py").write_text(app_py)
    (wd / "pkg/main.py").write_text(FACTORY_MAIN)
    monkeypatch.setattr(gate, "v_stat", lambda path, spec, **kw: gate.VStatResult(
        ok=True, rule="r", issues_for_rule=1, raw={"path": str(path)}, detail=""))
    monkeypatch.setattr(gate, "v_dyn_baselined", lambda *a, **k: SimpleNamespace(ok=True))
    monkeypatch.setattr(gate, "VerdictBreakdown", lambda **k: SimpleNamespace(**k))
    return gate.verify(SimpleNamespace(workdir=wd, backend="host"), _transitive_seed(), app_py,
                       expect_affected=expect_affected)


def test_a_transitive_staged_app_whose_app_py_only_starts_it_is_checked_over_its_files(tmp_path, monkeypatch):
    v = _verify_transitive(tmp_path, monkeypatch, LAUNCHER)
    assert v.v_spec.ok and "pkg/main.py (1)" in v.v_spec.detail
    assert v.v_stat.raw["path"].endswith("app.py")          # V_stat is unchanged


def test_a_transitive_app_py_that_makes_the_call_keeps_the_app_py_check(tmp_path, monkeypatch):
    v = _verify_transitive(tmp_path, monkeypatch, FACTORY_MAIN)
    assert v.v_spec.ok and "app file(s)" not in v.v_spec.detail


def test_a_transitive_mutant_does_not_fall_back_to_the_apps_files(tmp_path, monkeypatch):
    from vexds.verify import spec as vspec
    called = []
    monkeypatch.setattr(vspec, "v_spec_files", lambda *a, **k: called.append(1))
    from vexds.verify import gate
    monkeypatch.setattr(gate, "v_spec_files", lambda *a, **k: called.append(1))
    _verify_transitive(tmp_path, monkeypatch, LAUNCHER, expect_affected=False)
    assert called == []
