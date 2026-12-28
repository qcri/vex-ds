"""A staged real app's call may be in any of its files, not only app.py (#63 point 5):
V_spec checks every file of an affected parent and names where the call is; V_stat runs
on a clean copy of the app's files."""

import sys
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
    monkeypatch.setattr(gate, "v_dyn", lambda *a, **k: SimpleNamespace(ok=True))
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
        ok=True, rule="r", issues_for_rule=1, detail="", raw={"path": str(path), "files": sorted(
            q.relative_to(path).as_posix() for q in path.rglob("*.py")) if path.is_dir() else None}))
    monkeypatch.setattr(gate, "v_dyn", lambda *a, **k: SimpleNamespace(ok=True))
    monkeypatch.setattr(gate, "VerdictBreakdown", lambda **k: SimpleNamespace(**k))
    v = gate.verify(SimpleNamespace(workdir=_workdir(tmp_path), backend="host"), seed, LAUNCHER,
                    expect_affected=True)
    assert not v.v_spec.ok and v.v_stat.raw["path"].endswith("app.py")


def _verify_mutant(tmp_path, monkeypatch, justification):
    from vexds.verify import gate
    monkeypatch.setattr(gate, "v_stat", lambda path, spec, **kw: gate.VStatResult(
        ok=True, rule="r", issues_for_rule=0, raw={}, detail=""))
    monkeypatch.setattr(gate, "v_dyn", lambda *a, **k: SimpleNamespace(ok=True))
    monkeypatch.setattr(gate, "VerdictBreakdown", lambda **k: SimpleNamespace(**k))
    return gate.verify(SimpleNamespace(workdir=_workdir(tmp_path), backend="host"), _staged_seed(),
                       LAUNCHER, expect_affected=False, justification=justification)


def test_a_mutant_that_leaves_a_call_in_another_file_is_refused(tmp_path, monkeypatch):
    """#71 review, then #109: every app file is checked, so the call left in reader.py fails."""
    from vexds.spec.models import VexJustification
    v = _verify_mutant(tmp_path, monkeypatch, VexJustification.vulnerable_code_not_in_execute_path)
    assert not v.v_spec.ok and "FAILS: pkg/reader.py: expected every `fsspec.filesystem` call to sit " \
        "under `if False:`; 0/1 satisfy" in v.v_spec.detail


# A transitive seed (P -> M -> L) in the real seed shape (#101 review): the V_spec
# target is L's call (`yaml.load`), `reach_via` is M's wrapper, and M is a local
# package in the workdir. One check whoever wrote the app: the app's files, M left
# out, call the wrapper and never `yaml.load`.
PARSE_APP = ("from flask import Flask, request\nfrom config_ingest import parse_config\n\n"
             "app = Flask(__name__)\n\n@app.route('/ingest', methods=['POST'])\ndef ingest():\n"
             "    return str(parse_config(request.get_data(as_text=True)))\n")
NO_WRAPPER_APP = ("from flask import Flask, request\n\napp = Flask(__name__)\n\n"
                  "@app.route('/ingest', methods=['POST'])\ndef ingest():\n    return request.get_data()\n")
DIRECT_APP = ("import yaml\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n"
              "@app.route('/ingest', methods=['POST'])\ndef ingest():\n"
              "    return str(yaml.load(request.get_data(as_text=True), Loader=yaml.Loader))\n")
M_INIT = "import yaml\n\ndef parse_config(text):\n    return yaml.load(text, Loader=yaml.Loader)\n"


def _transitive_seed(consumer=None):
    d = load_seed(REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343_transitive.yaml").model_dump(mode="json")
    assert d["verification"]["v_spec"]["affected_must_contain_call_to"] == "yaml.load"
    assert d["cve"]["location"]["reach_via"] == ["config_ingest.parse_config"]
    d["app"].update(source="app/", lockfile="app/requirements.lock", consumer=consumer)
    return Seed.model_validate(d)


def _verify_transitive(tmp_path, monkeypatch, files, *, consumer=None, expect_affected=True):
    from vexds.spec.models import VexJustification
    from vexds.verify import gate
    for rel, text in {"config_ingest/__init__.py": M_INIT, "poc.py": "x = 1\n",
                      "run_harness.py": "x = 1\n", **files}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    monkeypatch.setattr(gate, "v_stat", lambda path, spec, **kw: gate.VStatResult(
        ok=True, rule="r", issues_for_rule=1, detail="", raw={"path": str(path), "files": sorted(
            q.relative_to(path).as_posix() for q in path.rglob("*.py")) if path.is_dir() else None}))
    monkeypatch.setattr(gate, "v_dyn", lambda *a, **k: SimpleNamespace(ok=True))
    monkeypatch.setattr(gate, "VerdictBreakdown", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr("vexds.store.progstore.build_manifest", lambda *a, **k: "pyyaml==5.3.1\n")
    # V_stat is stubbed; an empty venv gives #103's closure scan no site-packages.
    sandbox = SimpleNamespace(workdir=tmp_path, backend="host", venv_dir=tmp_path / "no-venv",
                              python=sys.executable)
    return gate.verify(sandbox, _transitive_seed(consumer), files["app.py"], expect_affected=expect_affected,
                       justification=None if expect_affected else VexJustification.vulnerable_code_not_present)


def test_a_transitive_parent_passes_when_app_py_calls_the_wrapper(tmp_path, monkeypatch):
    v = _verify_transitive(tmp_path, monkeypatch, {"app.py": PARSE_APP})
    assert v.v_spec.ok, v.v_spec.detail
    assert v.v_spec.location_calls_found == 1
    assert "app.py (1)" in v.v_spec.detail and "M = config_ingest" in v.v_spec.detail


def test_a_transitive_parent_fails_when_the_app_never_calls_the_wrapper(tmp_path, monkeypatch):
    """Jawed's example: M's own call to L must not stand in for the app -> M link."""
    v = _verify_transitive(tmp_path, monkeypatch, {"app.py": NO_WRAPPER_APP})
    assert not v.v_spec.ok and "the app's files call no wrapper" in v.v_spec.detail


def test_a_transitive_parent_fails_when_the_app_calls_the_library_itself(tmp_path, monkeypatch):
    v = _verify_transitive(tmp_path, monkeypatch, {"app.py": DIRECT_APP})
    assert not v.v_spec.ok and "the app calls `yaml.load` itself" in v.v_spec.detail
    both = PARSE_APP.replace("import parse_config", "import parse_config\nfrom yaml import load as l") \
        + "\ndef other(b):\n    return l(b)\n"
    v = _verify_transitive(tmp_path, monkeypatch, {"app.py": both})
    assert not v.v_spec.ok and "only through M: app.py (1)" in v.v_spec.detail          # half direct


def test_the_apps_own_helper_named_like_the_library_call_is_not_a_direct_call(tmp_path, monkeypatch):
    """#101 re-review: a `def load(path)` in app.py is not `yaml.load`."""
    app = PARSE_APP.replace("def ingest():", "def load(path):\n    return open(path).read()\n\n"
                            "@app.route('/file', methods=['POST'])\ndef from_file():\n"
                            "    return str(parse_config(load('cfg.yaml')))\n\n"
                            "@app.route('/ingest2', methods=['POST'])\ndef ingest():")
    v = _verify_transitive(tmp_path, monkeypatch, {"app.py": app})
    assert v.v_spec.ok and v.v_spec.location_calls_found == 2, v.v_spec.detail


def test_m_is_not_checked_wherever_it_calls_the_library(tmp_path, monkeypatch):
    """M is a dependency, not the product: neither M without a call to L, nor M calling L
    from a second file, changes the verdict, and M's files are not the app's."""
    no_call = {"config_ingest/__init__.py": "import json\n\ndef parse_config(text):\n    return json.loads(text)\n"}
    split = {"config_ingest/__init__.py": "from .loader import parse_config\n",
             "config_ingest/loader.py": M_INIT}
    for m in (no_call, split):
        v = _verify_transitive(tmp_path, monkeypatch, {"app.py": PARSE_APP, **m})
        assert v.v_spec.ok and "(1 app file(s), M = config_ingest)" in v.v_spec.detail, v.v_spec.detail
        for rel in m:
            (tmp_path / rel).unlink()


def test_a_transitive_parent_follows_an_aliased_wrapper_import(tmp_path, monkeypatch):
    app = PARSE_APP.replace("import parse_config", "import parse_config as pc").replace("parse_config(request", "pc(request")
    assert _verify_transitive(tmp_path, monkeypatch, {"app.py": app}).v_spec.ok


def test_a_real_app_calls_the_wrapper_from_another_file_and_app_py_only_starts_the_server(tmp_path, monkeypatch):
    """A real app (titiler-eopf's shape): app.py starts the server, main.py calls M.
    Who wrote the app does not change V_spec; V_stat reads the app's files when it is provided."""
    launcher = "import uvicorn\nfrom svc.main import app\n\nuvicorn.run(app)\n"
    main = ("from fastapi import FastAPI, Request\nfrom config_ingest import parse_config\n\n"
            "app = FastAPI()\n\n@app.post('/ingest')\nasync def ingest(r: Request):\n"
            "    return str(parse_config((await r.body()).decode()))\n")
    files = {"app.py": launcher, "svc/__init__.py": "", "svc/main.py": main}
    for consumer in ("provided", None):
        v = _verify_transitive(tmp_path, monkeypatch, files, consumer=consumer)
        assert v.v_spec.ok and "svc/main.py (1)" in v.v_spec.detail, v.v_spec.detail
        # V_stat reads what V_spec checked: all of a real app's files (C3 audit M2), app.py
        # (with M beside it and the closure) for SYNTH's program
        if consumer == "provided":
            # with the wrapper M, which this helper stages beside the app
            assert v.v_stat.raw["files"] == sorted([*files, "config_ingest/__init__.py"]), v.v_stat.raw
        else:
            assert v.v_stat.raw["path"].endswith("app.py")


def test_m_is_found_only_where_it_defines_the_wrapper(tmp_path):
    """titiler-eopf: the app's code is `titiler/eopf/`, M (`titiler.xarray`) is a pip
    package. `titiler/` is not M, so main.py stays one of the app's files."""
    from vexds.verify.spec import v_spec_through_m, wrapper_package
    main = ("from titiler.xarray.factory import TilerFactory\n\n"
            "def routes(app):\n    app.include_router(TilerFactory().router)\n")
    (tmp_path / "titiler/eopf").mkdir(parents=True)
    (tmp_path / "titiler/eopf/main.py").write_text(main)
    rv = ["titiler.xarray.factory.TilerFactory"]
    assert wrapper_package(rv, tmp_path) is None
    r = v_spec_through_m(staged_app_files(tmp_path), None, "fsspec.url_to_fs", rv)
    assert r.ok and "titiler/eopf/main.py (1)" in r.detail, r.detail
    # A copy of M next to the app is M, not the app's code (#101 re-review).
    (tmp_path / "titiler/xarray").mkdir()
    (tmp_path / "titiler/xarray/factory.py").write_text(
        "import fsspec\n\nclass TilerFactory:\n    def open(self, url):\n        return fsspec.url_to_fs(url)\n")
    assert wrapper_package(rv, tmp_path) == "titiler/xarray/factory.py"
    r = v_spec_through_m(staged_app_files(tmp_path), "titiler/xarray/factory.py", "fsspec.url_to_fs", rv)
    assert r.ok and "(1 app file(s)" in r.detail, r.detail


def test_a_transitive_mutant_keeps_the_check_on_m(tmp_path, monkeypatch):
    """Mutants are unchanged: a SYNTH transitive mutant is checked on M's mutated file."""
    from vexds.spec.models import VexJustification
    from vexds.verify import gate
    called = []
    monkeypatch.setattr(gate, "v_spec_files", lambda *a, **k: called.append(1))
    monkeypatch.setattr(gate, "v_spec_through_m", lambda *a, **k: called.append(1))
    mutated_m = "import yaml\n\ndef parse_config(text):\n    return yaml.safe_load(text)\n"
    v = _verify_transitive(tmp_path, monkeypatch, {"app.py": PARSE_APP, "config_ingest/__init__.py": mutated_m},
                           expect_affected=False)
    assert called == [] and v.v_spec.ok and "absence of `yaml.load`" in v.v_spec.detail


def test_who_wrote_the_app_follows_the_seed_unless_it_says():
    from vexds.spec.models import is_provided_app
    assert not is_provided_app(_transitive_seed())               # committed transitive seeds: synthesized
    assert is_provided_app(_transitive_seed("provided"))
    assert is_provided_app(_staged_seed())                       # a direct `app:` seed: a real app
    direct = _staged_seed().model_dump(mode="json")
    direct["app"]["consumer"] = "synthesized"
    assert not is_provided_app(Seed.model_validate(direct))
    assert not is_provided_app(_staged_seed().model_copy(update={"app": None}))
