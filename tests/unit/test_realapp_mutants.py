"""Mutants of a staged real app (#109): the form rewrites every app file that calls the
location, all or nothing; V_spec checks every file; CNP guards only the calls when M
imports without L; VCCA rewrites a `**` dict literal of the same function; and the
runtime probes (`sink_args_constant`, `library_not_reached`).

The apps are trimmed copies of titiler-multidim at 1f31282 (`titiler/xarray/reader.py`,
direct, fsspec) and dtale at 650a746 (`dtale/views.py`, `dtale/cli/loaders/
parquet_loader.py`, transitive through pandas to pyarrow)."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.build.mutate import apply_mutation_files
from vexds.spec.models import MutationSpec, Seed, VexJustification, VSpecSpec, load_seed
from vexds.verify import dyn
from vexds.verify.feature_off import raise_lines
from vexds.verify.spec import (_star_dict_literal, app_sink_sites, cnp_call_only, cnp_import_module,
                               v_spec_mutant_files)

import libcst as cst

REPO = Path(__file__).resolve().parents[2]

TITILER_READER = '''"""ZarrReader."""

import re
from typing import Optional

import fsspec
import s3fs


def parse_protocol(src_path: str, reference: Optional[bool] = False):
    match = re.match(r"^(s3|https|http)", src_path)
    protocol = "file"
    if match:
        protocol = match.group(0)
    if reference:
        protocol = "reference"
    return protocol


def get_filesystem(
    src_path: str,
    protocol: str,
    xr_engine: str,
    anon: bool = True,
):
    if protocol == "s3":
        s3_filesystem = s3fs.S3FileSystem()
        return s3fs.S3Map(root=src_path, s3=s3_filesystem)
    elif protocol == "reference":
        reference_args = {"fo": src_path, "remote_options": {"anon": anon}}
        return fsspec.filesystem("reference", **reference_args).get_mapper("")
    elif protocol in ["https", "http", "file"]:
        filesystem = fsspec.filesystem(protocol)  # type: ignore
        return (
            filesystem.open(src_path)
            if xr_engine == "h5netcdf"
            else filesystem.get_mapper(src_path)
        )
    else:
        raise ValueError(f"Unsupported protocol: {protocol}")
'''
TITILER_APP = ('import os\nimport sys\n\nimport uvicorn  # noqa: E402\n\n'
               'from titiler.xarray.main import app  # noqa: E402\n\n'
               'if __name__ == "__main__":\n    uvicorn.run(app, host="127.0.0.1", port=8000)\n')
TITILER_MAIN = 'from fastapi import FastAPI\n\napp = FastAPI()\n'

DTALE_VIEWS = '''import os

import pandas as pd
from flask import request

from dtale.app import load_new_data


def upload():
    if not request.files:
        raise Exception("No file data loaded!")
    for filename in request.files:
        contents = request.files[filename]
        _, ext = os.path.splitext(filename)
        if ext in [".csv", ".tsv"]:
            df = pd.read_csv(contents)
            return load_new_data(df, "csv")
        if "parquet" in filename:
            df = pd.read_parquet(contents)
            return load_new_data(df, "df = pd.read_parquet('{}')".format(filename))
        raise Exception("File type of {} is not supported!".format(ext))
'''
DTALE_LOADER = '''import pandas as pd

LOADER_KEY = "parquet"


def loader_func(**kwargs):
    try:
        import pyarrow  # noqa: F401
    except ImportError:
        try:
            import fastparquet  # noqa: F401
        except ImportError:
            raise ImportError("In order to use the parquet loader you must install pyarrow!")

    path = kwargs.pop("path")
    return pd.read_parquet(path, **{k: v for k, v in kwargs.items() if k in ("engine",)})
'''
DTALE_APP = 'import dtale.app\n\nif __name__ == "__main__":\n    dtale.app.show(port=8000)\n'
DTALE_OTHER = 'import pandas as pd\n\n\ndef frame():\n    return pd.DataFrame()\n'

TITILER = {"app.py": TITILER_APP, "titiler/__init__.py": "", "titiler/xarray/__init__.py": "",
           "titiler/xarray/main.py": TITILER_MAIN, "titiler/xarray/reader.py": TITILER_READER}
DTALE = {"app.py": DTALE_APP, "dtale/__init__.py": "", "dtale/views.py": DTALE_VIEWS,
         "dtale/cli/loaders/parquet_loader.py": DTALE_LOADER, "dtale/utils.py": DTALE_OTHER}
PARQUET_FILES = ["dtale/cli/loaders/parquet_loader.py", "dtale/views.py"]


def _seed(kind: str) -> Seed:
    d = load_seed(REPO / "datasets/paper10-direct/spec/seeds/pyyaml-cve-2020-14343").model_dump(mode="json")
    d["mutation_profile"] = "unsafe_parser"
    d["app"] = {"source": "app/", "lockfile": "app/requirements.lock", "consumer": "provided"}
    if kind == "titiler":
        d["library"].update(purl="pkg:pypi/fsspec", version="2024.9.0")
        d["cve"]["location"].update(module="fsspec", symbol="filesystem", fq_call="fsspec.filesystem",
                                    reach_via=[], transitive=False)
        d["verification"]["v_spec"] = {"affected_must_contain_call_to": "fsspec.filesystem"}
    else:
        d["library"].update(purl="pkg:pypi/pyarrow", version="13.0.0")
        d["cve"]["location"].update(module="pyarrow.parquet", symbol="read_table",
                                    fq_call="parquet.read_table", reach_via=["pandas.read_parquet"],
                                    transitive=True)
        d["verification"]["v_spec"] = {"affected_must_contain_call_to": "pandas.read_parquet"}
    return Seed.model_validate(d)


def _spec(j: VexJustification) -> MutationSpec:
    return MutationSpec(id=f"m-{j.value}", target_justification=j, description="test")


def _sites(seed, files):
    loc = seed.cve.location
    return app_sink_sites(files, loc.fq_call, loc.reach_via)


def _mutate(kind, files, j, **kw):
    seed = _seed(kind)
    return seed, apply_mutation_files(seed, _spec(j), files, _sites(seed, files), **kw)


def _spec_kwargs(seed, j, manifest="pyarrow==13.0.0\nfsspec==2024.9.0\n"):
    loc = seed.cve.location
    return dict(expect_present=False, justification=j, reach_via=tuple(loc.reach_via),
                manifest=manifest, library=seed.library.purl.split("/")[-1],
                location_module=cnp_import_module(loc) if loc.reach_via else loc.module)


def _staged(files, overrides):
    return {**files, **{k: v for k, v in overrides.items() if isinstance(v, str)}}


# --------------------------------------------------------------------------
# Where the calls are
# --------------------------------------------------------------------------


def test_the_sites_are_the_app_files_that_call_the_location():
    assert _sites(_seed("titiler"), TITILER) == {"titiler/xarray/reader.py": 2}
    # Transitive: the app's calls to M (pandas.read_parquet), not to pyarrow.
    assert _sites(_seed("dtale"), DTALE) == {p: 1 for p in PARQUET_FILES}


# --------------------------------------------------------------------------
# VCNIEP: the dead guard in every file, and the negative control
# --------------------------------------------------------------------------


def test_vcniep_guards_every_file_and_v_spec_accepts_it():
    j = VexJustification.vulnerable_code_not_in_execute_path
    seed, mut = _mutate("dtale", DTALE, j)
    assert sorted(mut.file_overrides) == PARQUET_FILES
    for rel in PARQUET_FILES:
        assert "if False:" in mut.file_overrides[rel]
    assert mut.new_source == DTALE_APP
    r = v_spec_mutant_files(_staged(DTALE, mut.file_overrides), seed.verification.v_spec,
                            **_spec_kwargs(seed, j))
    assert r.ok and r.location_calls_found == 2, r.detail


def test_a_mutant_that_rewrote_only_views_py_is_rejected_naming_the_other_file():
    j = VexJustification.vulnerable_code_not_in_execute_path
    seed, mut = _mutate("dtale", DTALE, j)
    half = {**DTALE, "dtale/views.py": mut.file_overrides["dtale/views.py"]}
    r = v_spec_mutant_files(half, seed.verification.v_spec, **_spec_kwargs(seed, j))
    assert not r.ok and "FAILS: dtale/cli/loaders/parquet_loader.py" in r.detail, r.detail


def test_one_file_the_form_cannot_rewrite_refuses_the_whole_mutant():
    j = VexJustification.vulnerable_code_not_in_execute_path
    files = {**DTALE, "dtale/boot.py": "import pandas as pd\n\nDF = pd.read_parquet('x.parquet')\n"}
    with pytest.raises(ValueError, match="dtale/boot.py: .*module level"):
        _mutate("dtale", files, j)


def test_no_app_file_with_a_call_refuses_the_mutant():
    with pytest.raises(ValueError, match="no app file calls"):
        _mutate("dtale", {"app.py": DTALE_APP}, VexJustification.vulnerable_code_not_in_execute_path)


# --------------------------------------------------------------------------
# CNP: calls only when M imports without L
# --------------------------------------------------------------------------


def test_cnp_calls_only_keeps_the_imports_and_guards_each_call():
    j = VexJustification.component_not_present
    seed, mut = _mutate("dtale", DTALE, j, manifest="pandas==2.1.1\npyarrow==13.0.0\n", cnp_call_only=True)
    assert mut.uninstall == "pyarrow" and sorted(mut.file_overrides) == PARQUET_FILES
    views = mut.file_overrides["dtale/views.py"]
    assert "import pandas as pd\n" in views and "pd is not None" not in views
    assert ("try:\n                df = pd.read_parquet(contents)\n            except ImportError:\n"
            '                raise NotImplementedError("feature disabled")') in views
    staged = _staged(DTALE, mut.file_overrides)
    target = seed.verification.v_spec.affected_must_contain_call_to
    assert cnp_call_only(staged, target, seed.cve.location.reach_via, "pandas")
    r = v_spec_mutant_files(staged, seed.verification.v_spec,
                            **_spec_kwargs(seed, j, "pandas==2.1.1\npyarrow==13.0.0\n"), cnp_call_only=True)
    assert r.ok, r.detail
    # The parent is not a call-only mutant: its calls are unguarded.
    r = v_spec_mutant_files(DTALE, seed.verification.v_spec,
                            **_spec_kwargs(seed, j, "pyarrow==13.0.0\n"), cnp_call_only=True)
    assert not r.ok and "not inside a `try:`" in r.detail


def test_a_call_the_call_only_guard_missed_is_named_by_the_call_only_check():
    """#124 second look, LOW-b: one file left as the parent's keeps the mode call-only,
    so the refusal names that file's unguarded call, not the import-guard rules."""
    j = VexJustification.component_not_present
    seed, mut = _mutate("dtale", DTALE, j, manifest="pandas==2.1.1\npyarrow==13.0.0\n", cnp_call_only=True)
    staged = {**_staged(DTALE, mut.file_overrides), "dtale/views.py": DTALE["dtale/views.py"]}
    target = seed.verification.v_spec.affected_must_contain_call_to
    assert cnp_call_only(staged, target, seed.cve.location.reach_via, "pandas")
    r = v_spec_mutant_files(staged, seed.verification.v_spec,
                            **_spec_kwargs(seed, j, "pandas==2.1.1\npyarrow==13.0.0\n"), cnp_call_only=True)
    assert not r.ok and "dtale/views.py: " in r.detail and "not inside a `try:`" in r.detail
    assert "parquet_loader.py: " not in r.detail and "is not None" not in r.detail
    assert not cnp_call_only(DTALE, target, seed.cve.location.reach_via, "pandas")   # the parent


def test_an_apps_own_optional_import_does_not_hide_the_call_only_guard():
    """dtale-run7: dtale's own `try: from pandas._testing import ...` (datasets.py) made
    the gate check the call-only mutant by the import-guard rules. The mode is read
    from the calls, so it stays call-only."""
    j = VexJustification.component_not_present
    seed, mut = _mutate("dtale", DTALE, j, manifest="pandas==2.1.1\npyarrow==13.0.0\n", cnp_call_only=True)
    staged = {**_staged(DTALE, mut.file_overrides), "dtale/datasets.py": (
        "def time_dataframe():\n    try:\n        from pandas._testing import makeTimeDataFrame\n"
        "    except ImportError:\n        from pandas.util.testing import makeTimeDataFrame\n"
        "    return makeTimeDataFrame()\n")}
    assert cnp_call_only(staged, seed.verification.v_spec.affected_must_contain_call_to,
                         seed.cve.location.reach_via, "pandas")


def test_the_call_only_raise_is_found_by_the_verifier_and_the_runner_alike():
    _, mut = _mutate("dtale", DTALE, VexJustification.component_not_present,
                     manifest="pyarrow==13.0.0\n", cnp_call_only=True)
    runner = dyn._COVERAGE_RUNNER
    start = runner.index("def _feature_off_lines(src):")
    end = runner.index("def _feature_off_library(defs):")
    ns = {"ast": ast}
    exec(runner[start:end], ns)
    exec(runner[runner.index("def _is_off_raise(st):"):end], ns)
    for rel in PARQUET_FILES:
        src = mut.file_overrides[rel]
        lines = raise_lines(src)
        assert len(lines) == 1 and src.splitlines()[lines[0] - 1].strip().startswith("raise NotImplementedError")
        assert ns["_feature_off_lines"](src) == lines


def test_cnp_guarding_the_imports_needs_every_file_that_imports_m_guarded():
    """Without the call-only mode, a file importing M with no call would stop the app in
    the image without L: the mutation refuses it up front (#109 review, point 5), and
    V_spec would too."""
    j = VexJustification.component_not_present
    with pytest.raises(ValueError, match="dtale/utils.py import `pandas` without calling"):
        _mutate("dtale", DTALE, j, manifest="pyarrow==13.0.0\n")
    seed, mut = _mutate("dtale", {k: v for k, v in DTALE.items() if k != "dtale/utils.py"}, j,
                        manifest="pyarrow==13.0.0\n")
    staged = _staged(DTALE, mut.file_overrides)
    assert not cnp_call_only(staged, seed.verification.v_spec.affected_must_contain_call_to,
                             seed.cve.location.reach_via, "pandas")
    r = v_spec_mutant_files(staged, seed.verification.v_spec, **_spec_kwargs(seed, j, "pyarrow==13.0.0\n"))
    assert not r.ok and "dtale/utils.py: imports `pandas` without try/except ImportError" in r.detail


# --------------------------------------------------------------------------
# VCCA: a `**` dict literal of the same function; dtale refused
# --------------------------------------------------------------------------

TITILER_BENIGN = [{"qualname": "filesystem", "args": [
    {"name": "protocol", "repr": "'reference'", "literal": True},
    {"name": "storage_options",
     "repr": "{'fo': 'https://example.org/ok.json', 'remote_options': {'anon': True}}", "literal": True}]}]


def test_vcca_rewrites_the_dict_literal_unpacked_into_the_sink():
    j = VexJustification.vulnerable_code_cannot_be_controlled_by_adversary
    seed, mut = _mutate("titiler", TITILER, j, sink_calls=TITILER_BENIGN)
    reader = mut.file_overrides["titiler/xarray/reader.py"]
    assert ('reference_args = {"fo": \'https://example.org/ok.json\', '
            '"remote_options": {\'anon\': True}}') in reader
    assert "fsspec.filesystem('reference', **reference_args)" in reader
    assert "fsspec.filesystem('reference')  # type: ignore" in reader       # the other call's protocol
    assert {v["argument"] for v in mut.benign_values} == {"fo", "remote_options", 0}
    r = v_spec_mutant_files(_staged(TITILER, mut.file_overrides), seed.verification.v_spec,
                            **_spec_kwargs(seed, j))
    assert r.ok and r.location_calls_found == 2, r.detail
    # The parent: the dict reads the request, so the call is not constant.
    r = v_spec_mutant_files(TITILER, seed.verification.v_spec, **_spec_kwargs(seed, j))
    assert not r.ok


@pytest.mark.parametrize("change", [
    'reference_args["fo"] = src_path\n        ',
    'reference_args.update(fo=src_path)\n        ',
    'reference_args = dict(fo=src_path)\n        ',
    # #124 second look, LOW-a: a change through one of its values.
    'reference_args["remote_options"].update({"key": src_path})\n        ',
    'set_key(reference_args["remote_options"], src_path)\n        ',
])
def test_a_dict_changed_or_built_otherwise_maps_to_no_literal(change):
    reader = TITILER_READER.replace("        return fsspec.filesystem(\"reference\"",
                                    "        " + change + "return fsspec.filesystem(\"reference\"")
    with pytest.raises(NotImplementedError, match="maps to no single recorded parameter"):
        _mutate("titiler", {**TITILER, "titiler/xarray/reader.py": reader},
                VexJustification.vulnerable_code_cannot_be_controlled_by_adversary,
                sink_calls=TITILER_BENIGN)


def test_the_dict_literal_is_found_only_in_the_calls_own_function():
    tree = cst.parse_module("D = {'fo': 1}\n\ndef f(x):\n    return g(**D)\n\n"
                            "def h(x):\n    d = {'fo': x}\n    return g(**d)\n")
    calls = [n for n in _walk_calls(tree)]
    assert _star_dict_literal(tree, calls[0], "D") is None
    assert isinstance(_star_dict_literal(tree, calls[1], "d"), cst.Dict)


def _walk_calls(tree):
    out = []

    class _V(cst.CSTVisitor):
        def visit_Call(self, node):
            out.append(node)

    tree.visit(_V())
    return out


def test_vcca_on_dtale_is_refused_the_upload_is_no_literal():
    benign = [{"qualname": "read_parquet", "args": [
        {"name": "path", "repr": "<FileStorage: 'ok.parquet' ('application/octet-stream')>",
         "literal": False}]}]
    with pytest.raises(NotImplementedError, match="not a plain literal"):
        _mutate("dtale", DTALE, VexJustification.vulnerable_code_cannot_be_controlled_by_adversary,
                sink_calls=benign)


# --------------------------------------------------------------------------
# VCNP: the app is left alone, the calls counted over every file
# --------------------------------------------------------------------------


def test_vcnp_counts_the_calls_over_all_files(tmp_path):
    from vexds.verify.vcnp import check_installed
    lib = tmp_path / "fsspec/implementations"
    lib.mkdir(parents=True)
    (lib / "reference.py").write_text(
        'class ReferenceFileSystem:\n    def _process_gen(self, gens):\n'
        '        raise NotImplementedError("feature disabled")\n')
    rec = {"fq_call": "fsspec.filesystem",
           "dummies": [{"file": "fsspec/implementations/reference.py",
                        "function": "ReferenceFileSystem._process_gen"}]}
    ok, detail = check_installed(rec, TITILER, tmp_path, manifest="fsspec==2024.6.1\n",
                                 library="fsspec")
    assert ok and "2 call(s)" in detail, detail
    assert not check_installed(rec, TITILER_APP, tmp_path)[0]       # app.py alone has none


# --------------------------------------------------------------------------
# The runtime probes
# --------------------------------------------------------------------------


def _probe_ctx(trace, poc_calls=None, reach_file="fsspec", reached=False):
    from vexds.verify.probes import ProbeContext
    seed = _seed("titiler")
    spec = seed.verification.v_dyn.model_copy(update={"library_reach_file": reach_file})
    return ProbeContext(sandbox=SimpleNamespace(), seed=seed, spec=spec, workdir=Path("."),
                        trace=trace, poc_sink_calls=poc_calls, library_function_reached=reached)


def test_sink_args_constant_compares_the_poc_run_with_the_benign_run():
    from vexds.verify.probes import SinkArgsConstantProbe
    p = SinkArgsConstantProbe("sink_args_constant", "justification", "decides_not_affected")
    same = p.check(_probe_ctx({"sink_calls": TITILER_BENIGN}, TITILER_BENIGN))
    assert same.measured and same.triggered
    attack = [{"qualname": "filesystem", "args": [
        {"name": "protocol", "repr": "'reference'", "literal": True},
        {"name": "storage_options", "repr": "{'fo': 'http://evil/ref.json'}", "literal": True}]}]
    differ = p.check(_probe_ctx({"sink_calls": TITILER_BENIGN}, attack))
    assert differ.measured and not differ.triggered and differ.evidence["differ"] == attack
    missed = p.check(_probe_ctx({"sink_calls": TITILER_BENIGN}, []))
    assert missed.measured and not missed.triggered and "never reached" in missed.evidence["reason"]
    assert not p.check(_probe_ctx({"sink_calls": TITILER_BENIGN}, None)).measured


def test_library_not_reached_reads_library_reach_the_other_way():
    from vexds.verify.probes import LibraryNotReachedProbe
    p = LibraryNotReachedProbe("library_not_reached", "justification", "decides_not_affected")
    assert p.check(_probe_ctx({}, reached=False)).triggered
    assert not p.check(_probe_ctx({}, reached=True)).triggered
    assert not p.check(_probe_ctx({}, reach_file=None)).measured


@pytest.mark.parametrize("justification,extra", [
    ("vulnerable_code_not_in_execute_path", {"library_not_reached": "decides_not_affected"}),
    ("component_not_present", {"library_not_reached": "decides_not_affected"}),
    ("vulnerable_code_not_present", {}),
    ("vulnerable_code_cannot_be_controlled_by_adversary", {"poc_sink_args": "recorded"}),
    (None, {}),
])
def test_the_new_probes_are_taken_only_on_their_mutants(justification, extra):
    from vexds.verify.probes import benign_probes_for, probes_for
    seed = _seed("titiler")
    names = {p.name: p.role for p in probes_for(seed, justification)}
    assert {k: names[k] for k in ("library_not_reached", "poc_sink_args") if k in names} == extra
    benign = {p.name: p.role for p in benign_probes_for(expect_affected=justification is None,
                                                       justification=justification)}
    if justification == "vulnerable_code_cannot_be_controlled_by_adversary":
        assert benign["sink_args_constant"] == "decides_not_affected"
    else:
        assert "sink_args_constant" not in benign


# --------------------------------------------------------------------------
# The gate on a real app's mutant
# --------------------------------------------------------------------------


def _gate(tmp_path, monkeypatch, kind, files, j, vcnp=None):
    from vexds.verify import gate
    for rel, text in {**files, "poc.py": "x = 1\n", "run_harness.py": "x = 1\n"}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    seen = {}

    def fake_stat(path, spec, **kw):
        seen["files"] = sorted(p.relative_to(path).as_posix() for p in Path(path).rglob("*.py"))
        return gate.VStatResult(ok=True, rule="r", issues_for_rule=0, raw={}, detail="")
    monkeypatch.setattr(gate, "v_stat", fake_stat)
    monkeypatch.setattr(gate, "v_dyn_baselined", lambda *a, **k: SimpleNamespace(ok=True))
    monkeypatch.setattr(gate, "VerdictBreakdown", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr("vexds.store.progstore.build_manifest", lambda *a, **k: "pyarrow==13.0.0\n")
    import sys
    sandbox = SimpleNamespace(workdir=tmp_path, backend="host", venv_dir=tmp_path / "no-venv",
                              python=sys.executable)
    v = gate.verify(sandbox, _seed(kind), files["app.py"],
                    expect_affected=False, justification=j, vcnp=vcnp)
    return v, seen


def test_the_gate_checks_a_real_transitive_apps_cnp_mutant_over_all_its_files(tmp_path, monkeypatch):
    j = VexJustification.component_not_present
    _, mut = _mutate("dtale", DTALE, j, manifest="pyarrow==13.0.0\n", cnp_call_only=True)
    v, seen = _gate(tmp_path, monkeypatch, "dtale", _staged(DTALE, mut.file_overrides), j)
    assert v.v_spec.ok and "dtale/views.py (1)" in v.v_spec.detail, v.v_spec.detail
    # V_stat reads the mutant's files: here a copy of them (the host test has no
    # installed closure); in the image, app.py with the app's packages beside it.
    assert seen["files"] == sorted(DTALE)


def test_the_gate_rejects_a_real_apps_mutant_with_a_call_left(tmp_path, monkeypatch):
    j = VexJustification.vulnerable_code_not_in_execute_path
    _, mut = _mutate("dtale", DTALE, j)
    v, _ = _gate(tmp_path, monkeypatch, "dtale",
                 {**DTALE, "dtale/views.py": mut.file_overrides["dtale/views.py"]}, j)
    assert not v.v_spec.ok and "parquet_loader.py" in v.v_spec.detail


# --------------------------------------------------------------------------
# The build: the parent's app.py, and a refused CNP's reason
# --------------------------------------------------------------------------


def test_the_mutants_start_from_the_parents_app_py_not_the_last_obfuscation(tmp_path):
    """titiler-multidim, 2026-11-10: the alias_imports obfuscation of the parent was the
    last program in the workdir, and both mutants shipped its app.py."""
    from vexds.build.run import real_app_files
    for rel, text in {**TITILER, "app.py": "import os as os_2b55bb\n"}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    files = real_app_files(tmp_path, TITILER_APP)
    assert files["app.py"] == TITILER_APP
    assert files["titiler/xarray/reader.py"] == TITILER_READER


@pytest.mark.parametrize("stderr,reason", [
    # titiler-multidim, run3: the step's line, then BuildKit's error summary repeating it.
    ("#5 [2/2] RUN pip uninstall -y fsspec && pip check\n"
     "#5 0.401 Found existing installation: fsspec 2024.9.0\n"
     "#5 0.509 s3fs 2024.9.0 requires fsspec, which is not installed.\n"
     "------\n > [2/2] RUN pip uninstall -y fsspec && pip check:\n"
     "0.509 s3fs 2024.9.0 requires fsspec, which is not installed.\n",
     "pip check: s3fs 2024.9.0 requires fsspec, which is not installed."),
    # titiler-multidim, run4: the RUN line quotes the filter's phrases; only pip check's line counts.
    ("#5 [2/2] RUN pip uninstall -y fsspec && { pip check 2>&1 || true; } | awk '/^[^ ]+ [^ ]+ requires "
     "[^ ]+, which is not installed\\.$/ { next } { print; bad = 1 } END { exit bad }'\n"
     "#5 0.509 s3fs 2024.9.0 requires fsspec, which is not installed.\n"
     "#5 ERROR: process \"/bin/sh -c pip uninstall -y fsspec && { pip check 2>&1 || true; } | awk "
     "'/ requires [^ ]+, which is not installed\\.$/ {next}'\" did not complete successfully: exit code: 1\n",
     "pip check: s3fs 2024.9.0 requires fsspec, which is not installed."),
    ("#5 1.2 dash 2.14.0 has requirement plotly>=5.0.0, but you have plotly 4.9.0.\n",
     "pip check: dash 2.14.0 has requirement plotly>=5.0.0, but you have plotly 4.9.0."),
    # No pip check line (dtale, run4): the step's own lines, pip's warnings left out.
    ("#6 0.6 Found existing installation: pyarrow 13.0.0\n#6 0.7 Uninstalling pyarrow-13.0.0:\n"
     "#6 0.9 Successfully uninstalled pyarrow-13.0.0\n"
     "#6 0.9 WARNING: Running pip as the 'root' user can result in broken permissions and conflicting "
     "behaviour with the system package manager. It is recommended to use a virtual environment instead: "
     "https://pip.pypa.io/warnings/venv. Use the --root-user-action option if you know what you are doing\n"
     "#6 1.4 ERROR: Could not open requirements file\n#6 ERROR: process did not complete successfully\n",
     "ERROR: Could not open requirements file"),
])
def test_why_the_image_without_l_did_not_build(stderr, reason):
    from vexds.sandbox.docker import _uninstall_failure
    assert _uninstall_failure(stderr) == reason


def test_a_seeds_skips_and_its_profiles_none_reach_the_build():
    """Cathrine on #109: every refusal is recorded per app with its reason; the seed's
    `skip:` ones and the profile's `none` ones too."""
    from vexds.spec.v2 import SeedBundle
    from vexds.spec.adapt import mutation_skips
    b = SeedBundle.load(REPO / "datasets/paper10-direct/spec/seeds/pyyaml-cve-2020-14343")
    b.mutation.skip = {"vulnerable_code_not_present": "compiled"}
    got = mutation_skips(b)
    assert got["vulnerable_code_not_present"] == "compiled"
    assert "no sound input filter" in got["inline_mitigations_already_exist"]
    assert not set(got) & set(b.justifications)


def test_a_refused_cnp_names_what_pip_check_found(monkeypatch):
    from vexds.sandbox import docker as dockersandbox
    stderr = ("#5 0.512 Found existing installation: fsspec 2024.9.0\n"
              "#5 1.734 s3fs 2024.9.0 requires fsspec==2024.9.0.*, which is not installed.\n"
              "#5 1.734 s3fs 2024.9.0 requires fsspec==2024.9.0.*, which is not installed.\n"
              "ERROR: failed to build: failed to solve: process did not complete successfully\n")
    monkeypatch.setattr(dockersandbox, "_image_exists", lambda tag: False)
    monkeypatch.setattr(dockersandbox, "docker_build",
                        lambda *a, **k: SimpleNamespace(returncode=1, stderr=stderr))
    with pytest.raises(RuntimeError) as exc:
        dockersandbox.ensure_uninstalled_image("vexds-cve:x_v0-2-0", "fsspec")
    assert str(exc.value) == ("image without fsspec failed to build: pip check: "
                              "s3fs 2024.9.0 requires fsspec==2024.9.0.*, which is not installed.")


def test_a_transitive_apps_v_stat_keeps_app_py_when_it_reads_the_closure(tmp_path, monkeypatch):
    """dtale, 2026-11-10: the closure staging copies app.py as a file and the app's
    packages beside it, so it gets app.py's path, not a folder of copies."""
    from vexds.verify import gate
    monkeypatch.setattr(gate, "_sandbox_site_packages", lambda sb: tmp_path / "site")
    seed = _seed("dtale")
    seed = seed.model_copy(update={"verification": seed.verification.model_copy(update={
        "v_stat": seed.verification.v_stat.model_copy(update={"engine": "codeql"})})})
    for rel, text in {**DTALE, "poc.py": "x = 1\n"}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    seen = {}
    monkeypatch.setattr(gate, "v_stat", lambda path, spec, **kw: seen.update(path=path, root=kw.get(
        "source_root")) or gate.VStatResult(ok=True, rule="r", issues_for_rule=0, raw={}, detail=""))
    monkeypatch.setattr(gate, "v_dyn_baselined", lambda *a, **k: SimpleNamespace(ok=True))
    monkeypatch.setattr(gate, "VerdictBreakdown", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr("vexds.store.progstore.build_manifest", lambda *a, **k: "pyarrow==13.0.0\n")
    gate.verify(SimpleNamespace(workdir=tmp_path, backend="host", venv_dir=None, python=None), seed,
                DTALE_APP, expect_affected=False,
                justification=VexJustification.vulnerable_code_not_in_execute_path)
    assert seen["path"] == tmp_path / "app.py" and seen["root"] == tmp_path / "site"


# --------------------------------------------------------------------------
# vex-ds-v4-07's pre-review of #109 (.claude/review-109-pre.md)
# --------------------------------------------------------------------------


def test_library_not_reached_decides_only_where_library_reach_can_measure():
    """Point 1: utcp-cli transitive (no reach file, excepted in probes.yaml) kept its
    VCNIEP and CNP mutants on main; an unmeasured decisive probe would reject them."""
    from vexds.verify.dyn import _probe_verdict
    from vexds.verify.probes import LibraryNotReachedProbe, probes_for
    from vexds.verify.probes.registry import library_reach_exception
    utcp = load_seed(REPO / "datasets/paper10/spec/seeds/utcp-cli-cve-2026-45369-transitive")
    assert library_reach_exception(utcp.seed_id)          # excepted in probes.yaml
    for j in ("vulnerable_code_not_in_execute_path", "component_not_present"):
        roles = {p.name: p.role for p in probes_for(utcp, j)}
        assert roles["library_not_reached"] == "recorded"
        assert {p.name: p.role for p in probes_for(_seed("titiler"), j)}["library_not_reached"] \
            == "decides_not_affected"
    r = LibraryNotReachedProbe("library_not_reached", "justification", "recorded").check(
        _probe_ctx({}, reach_file=None))
    assert not r.measured and _probe_verdict([r], expect_reached=False) == (True, [])


def test_sink_args_constant_leaves_out_the_apps_startup_calls():
    """Point 2: ply's VCCA app calls `yacc.yacc(outputdir=tempfile.mkdtemp())` at
    startup, a new path in each process; the request's call is constant in both runs."""
    from vexds.verify.probes import PocSinkArgsProbe, SinkArgsConstantProbe

    def calls(tmp):
        return [{"qualname": "yacc", "t": 1.0, "args": [
                    {"name": "outputdir", "repr": repr(tmp), "literal": True}]},
                {"qualname": "yacc", "t": 10.0, "args": [
                    {"name": "picklefile", "repr": "b''", "literal": True}]}]
    poc_ctx = _probe_ctx({"sink_calls": calls("/tmp/tmpBBBB")})
    poc_ctx.request_started_at = 5.0
    poc = PocSinkArgsProbe("poc_sink_args", "justification", "recorded").check(poc_ctx)
    assert [c["t"] for c in poc.evidence["calls"]] == [10.0] and poc.evidence["startup_calls"] == 1
    benign_ctx = _probe_ctx({"sink_calls": calls("/tmp/tmpAAAA")}, poc.evidence["calls"])
    benign_ctx.request_started_at = 5.0
    p = SinkArgsConstantProbe("sink_args_constant", "justification", "decides_not_affected")
    assert p.check(benign_ctx).triggered
    # A CLI run: every call is the request's, so the two temp paths differ.
    cli = _probe_ctx({"sink_calls": calls("/tmp/tmpAAAA")}, calls("/tmp/tmpBBBB"))
    assert not p.check(cli).triggered


def test_sink_args_constant_compares_the_whole_value_by_hash():
    """#124 review (Copilot, rerun.py:199): two values that share their first 2000
    characters differ by their hash; a runner without hashes falls back to the repr."""
    from vexds.verify.probes import SinkArgsConstantProbe
    shown = repr("a" * 2500)[:2000]

    def call(sha):
        return {"qualname": "load", "t": 10.0, "args": [{"name": "s", "repr": shown, "sha256": sha}]}
    p = SinkArgsConstantProbe("sink_args_constant", "justification", "decides_not_affected")
    ctx = _probe_ctx({"sink_calls": [call("aa" * 32)]}, [call("bb" * 32)])
    r = p.check(ctx)
    assert r.measured and not r.triggered
    assert p.check(_probe_ctx({"sink_calls": [call("aa" * 32)]}, [call("aa" * 32)])).triggered
    old = {"qualname": "load", "args": [{"name": "s", "repr": "'x'"}]}
    assert p.check(_probe_ctx({"sink_calls": [old]}, [dict(old)])).triggered


def test_a_dropped_request_time_call_leaves_sink_args_constant_unmeasured():
    """#124 review (Copilot, rerun.py:228): a call past the runner's per-name cap was
    never compared, so VCCA cannot be admitted on it. A drop before the request (the
    app's startup) does not count for an HTTP app; for a CLI run every drop does."""
    from vexds.verify.dyn import _probe_verdict
    from vexds.verify.probes import PocSinkArgsProbe, SinkArgsConstantProbe
    same = [{"qualname": "load", "t": 10.0, "args": [{"name": "s", "repr": "'x'", "sha256": "aa" * 32}]}]
    late = {"load": {"n": 1, "last_t": 11.0}}
    early = {"load": {"n": 7, "last_t": 2.0}}
    p = SinkArgsConstantProbe("sink_args_constant", "justification", "decides_not_affected")
    poc = PocSinkArgsProbe("poc_sink_args", "justification", "recorded")
    for drops, measured in ((late, False), (early, True)):
        ctx = _probe_ctx({"sink_calls": same, "sink_calls_dropped": drops}, same)
        ctx.request_started_at = 5.0
        r = p.check(ctx)
        assert r.measured is measured and (r.triggered or not measured)
        assert poc.check(ctx).measured is measured
    r = p.check(_probe_ctx({"sink_calls": same, "sink_calls_dropped": early}, same))   # CLI
    assert not r.measured and "dropped" in r.evidence
    assert _probe_verdict([r], expect_reached=False)[0] is False


def _titiler_reader(change):
    return {**TITILER, "titiler/xarray/reader.py": TITILER_READER.replace(
        '        return fsspec.filesystem("reference", **reference_args).get_mapper("")',
        change)}


def test_a_second_tainted_star_argument_is_refused_at_mutation():
    """Point 3: `**opts` beside the rewritten `**reference_args` is the request's."""
    files = _titiler_reader('        opts = {"x": src_path}\n        opts["y"] = 1\n'
                            '        return fsspec.filesystem("reference", **reference_args, **opts)')
    with pytest.raises(NotImplementedError, match=r"through `\*\*`, which maps to no single"):
        _mutate("titiler", files, VexJustification.vulnerable_code_cannot_be_controlled_by_adversary,
                sink_calls=TITILER_BENIGN)


@pytest.mark.parametrize("change", [
    'alias = reference_args\n        alias["fo"] = src_path\n        ',          # an alias
    'def inner():\n            reference_args["fo"] = src_path\n        inner()\n        ',   # nested
    'helper(reference_args)\n        ',                                          # a callee
])
def test_a_dict_reachable_another_way_is_refused_at_mutation(change):
    """Point 4: the literal's entries are constants, but the dict is reachable through
    another name, a nested def or a call, which can still write the request in."""
    files = _titiler_reader('        ' + change + 'return fsspec.filesystem("reference", '
                            '**reference_args).get_mapper("")')
    with pytest.raises(NotImplementedError, match="only read there"):
        _mutate("titiler", files, VexJustification.vulnerable_code_cannot_be_controlled_by_adversary,
                sink_calls=TITILER_BENIGN)


def test_a_direct_apps_cnp_mutant_is_never_judged_as_call_only(tmp_path, monkeypatch):
    """Point 6: a direct app guards L's import; one that guarded only its calls is
    rejected by V_spec for the import, not judged by the call-only rule."""
    from vexds.build.mutate import _apply_guard_calls_on_import_error
    j = VexJustification.component_not_present
    seed = _seed("titiler")
    reader, _ = _apply_guard_calls_on_import_error(TITILER_READER, seed.cve.location)
    v, _ = _gate(tmp_path, monkeypatch, "titiler", {**TITILER, "titiler/xarray/reader.py": reader}, j)
    assert not v.v_spec.ok and "import of `fsspec` is not wrapped in try/except ImportError" in v.v_spec.detail


def test_a_transitive_call_only_cnp_result_carries_via_and_names_the_wrapper():
    """After #121: the call-only branch returns through v_spec's `result()`, so a
    transitive CNP witness keeps `via` and its detail names the wrapper, not fq_call."""
    from vexds.verify.spec import v_spec
    j = VexJustification.component_not_present
    seed, mut = _mutate("dtale", DTALE, j, manifest="pyarrow==13.0.0\n", cnp_call_only=True)
    kw = _spec_kwargs(seed, j, "pyarrow==13.0.0\n")
    ok = v_spec(mut.file_overrides["dtale/views.py"], seed.verification.v_spec, **kw, cnp_call_only=True)
    assert ok.ok and ok.via == ("pandas.read_parquet",), ok
    bad = v_spec(DTALE_VIEWS, seed.verification.v_spec, **kw, cnp_call_only=True)
    assert not bad.ok and bad.via == ("pandas.read_parquet",)
    assert "`pandas.read_parquet` call(s) not inside a `try:`" in bad.detail
    assert "parquet.read_table" not in bad.detail


def test_an_obfuscation_archives_its_own_app_py_not_the_mutants(tmp_path, monkeypatch):
    """#124 review (Copilot, run.py:1344): a real app's mutant whose call is in app.py
    lists app.py in `file_overrides`; forwarded to the obfuscation's archive, it was
    written over the obfuscated app.py that was verified. The mutant's other files
    still go with each obfuscation."""
    from vexds.build import run
    from vexds.spec.models import VexStatus
    from vexds.verify.gate import VDynResult, VerdictBreakdown, VSpecResult, VStatResult
    monkeypatch.setattr(run, "supported_obfuscators", lambda: ["rename_locals"])
    monkeypatch.setattr(run, "apply_obfuscator", lambda src, oid, **kw: SimpleNamespace(
        new_source=src + "# obf\n", obfuscator_id=oid, description="d"))
    monkeypatch.setattr(run, "verify", lambda *a, **kw: VerdictBreakdown(
        v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=VDynResult(ok=True, location_reached=False, side_effect_observed=False, runnable=True,
                         server_exit_code=0, duration_s=0.1, detail="dyn", probes=[])))
    archived = {}
    monkeypatch.setattr(run, "_archive_program", lambda *a, **kw: archived.update(kw))
    synth = SimpleNamespace(provenance=lambda: {"app": {"prompt_id": "staged", "model": None}}, poc_py=None)
    run._emit_obfs(_seed("dtale"), None, "parent-id", "x = 1\n", None, VexStatus.not_affected,
                   VexJustification.vulnerable_code_not_in_execute_path, tmp_path, synth, [],
                   parent_name="mut-vcniep",
                   extra_overrides={"app.py": "x = 2\n", "dtale/views.py": "y = 1\n"})
    assert archived["source"] == "x = 1\n# obf\n"
    assert archived["extra_file_overrides"] == {"dtale/views.py": "y = 1\n"}


def test_a_real_transitive_mutants_result_keeps_via_and_its_witness_names_the_wrapper():
    """#124 review (Copilot, spec.py:1514): the result over all of dtale's files dropped
    `via`, so its witness named fq_call (`parquet.read_table`, which only pandas calls)
    instead of the app's call to `pandas.read_parquet`. A direct app has none."""
    from vexds.build.writer import _build_witness
    from vexds.spec.models import VexStatus
    from vexds.verify.dyn import VDynResult
    from vexds.verify.gate import VerdictBreakdown
    from vexds.verify.stat import VStatResult
    j = VexJustification.vulnerable_code_not_in_execute_path
    seed, mut = _mutate("dtale", DTALE, j)
    r = v_spec_mutant_files(_staged(DTALE, mut.file_overrides), seed.verification.v_spec,
                            **_spec_kwargs(seed, j))
    assert r.ok and r.via == ("pandas.read_parquet",), r.detail
    bd = VerdictBreakdown(
        v_spec=r, v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=VDynResult(ok=True, location_reached=False, side_effect_observed=False, runnable=True,
                         server_exit_code=0, duration_s=0.1, detail="dyn", probes=[]))
    w = _build_witness(VexStatus.not_affected, bd, location_symbol=seed.cve.location.fq_call,
                       justification=j)
    assert "`pandas.read_parquet`" in w.struct["rule"] and w.struct["via"] == ["pandas.read_parquet"]
    tseed, tmut = _mutate("titiler", TITILER, j)
    assert v_spec_mutant_files(_staged(TITILER, tmut.file_overrides), tseed.verification.v_spec,
                               **_spec_kwargs(tseed, j)).via == ()
