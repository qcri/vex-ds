"""Mutants of a staged real app (#109): the form rewrites every app file that calls the
location, all or nothing; V_spec checks every file; CNP guards only the calls when M
imports without L; VCCA rewrites a `**` dict literal of the same function; and the
runtime probes (`sink_args_constant`, `library_not_reached`).

The apps are trimmed copies of titiler-multidim at 1f31282 (`titiler/xarray/reader.py`,
direct, fsspec) and dtale at 650a746 (`dtale/views.py`, `dtale/cli/loaders/
parquet_loader.py`, transitive through pandas to pyarrow)."""

from vdyn_fakes import v_dyn as fake_v_dyn
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.build.mutate import apply_mutation_files
from vexds.spec.models import MutationSpec, Seed, VexJustification, VSpecSpec, load_seed
from vdyn_fakes import site_lines as raise_lines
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


def test_the_call_only_raise_is_found_by_the_verifier_and_the_tracer_alike():
    _, mut = _mutate("dtale", DTALE, VexJustification.component_not_present,
                     manifest="pyarrow==13.0.0\n", cnp_call_only=True)
    for rel in PARQUET_FILES:
        src = mut.file_overrides[rel]
        lines = raise_lines(src)
        assert len(lines) == 1 and src.splitlines()[lines[0] - 1].strip().startswith("raise NotImplementedError")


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
    seed, mut = _mutate("titiler", TITILER, j, c_p_calls=TITILER_BENIGN)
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
                c_p_calls=TITILER_BENIGN)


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
                c_p_calls=benign)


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
    monkeypatch.setattr(gate, "v_dyn", lambda *a, **k: SimpleNamespace(ok=True))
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
        dockersandbox.ensure_uninstalled_image("vexds-cve:x_v0-2-1", "fsspec")
    assert str(exc.value) == ("image without fsspec failed to build: pip check: "
                              "s3fs 2024.9.0 requires fsspec==2024.9.0.*, which is not installed.")


def _transitive_v_stat_sees(tmp_path, monkeypatch, files: dict, *, expect_affected: bool):
    """The files V_stat is given for a provided transitive app that reads the closure, and
    the source root it gets: (sorted relative paths, source_root)."""
    from vexds.verify import gate
    monkeypatch.setattr(gate, "_sandbox_site_packages", lambda sb: tmp_path / "site")
    seed = _seed("dtale")
    seed = seed.model_copy(update={"verification": seed.verification.model_copy(update={
        "v_stat": seed.verification.v_stat.model_copy(update={"engine": "codeql"})})})
    for rel, text in {**files, "poc.py": "x = 1\n"}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    seen = {}

    def fake_v_stat(path, spec, **kw):
        seen.update(files=sorted(q.relative_to(path).as_posix() for q in path.rglob("*.py"))
                    if path.is_dir() else [path.name], root=kw.get("source_root"))
        return gate.VStatResult(ok=True, rule="r", issues_for_rule=0, raw={}, detail="")
    monkeypatch.setattr(gate, "v_stat", fake_v_stat)
    monkeypatch.setattr(gate, "v_dyn", lambda *a, **k: SimpleNamespace(ok=True))
    monkeypatch.setattr(gate, "VerdictBreakdown", lambda **k: SimpleNamespace(**k))
    monkeypatch.setattr("vexds.store.progstore.build_manifest", lambda *a, **k: "pyarrow==13.0.0\n")
    monkeypatch.setattr(gate, "v_spec_through_m", lambda *a, **k: SimpleNamespace(ok=True))
    gate.verify(SimpleNamespace(workdir=tmp_path, backend="host", venv_dir=None, python=None), seed,
                DTALE_APP, expect_affected=expect_affected,
                justification=None if expect_affected else VexJustification.vulnerable_code_not_in_execute_path)
    return seen["files"], seen["root"]


@pytest.mark.parametrize("expect_affected", [True, False], ids=["affected", "mutant"])
def test_a_transitive_apps_v_stat_reads_all_its_files_with_the_closure(tmp_path, monkeypatch, expect_affected):
    """C3 audit M2: a provided transitive app's V_stat gets all of the app's own files, not
    app.py and the packages beside it. Code in a folder without __init__.py and a top-level
    module beside app.py are part of the program; the PoC is not."""
    files = {**DTALE, "server/routes.py": DTALE_VIEWS, "helpers.py": DTALE_OTHER}
    seen, root = _transitive_v_stat_sees(tmp_path, monkeypatch, files, expect_affected=expect_affected)
    assert seen == sorted(files) and root == tmp_path / "site"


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
                c_p_calls=TITILER_BENIGN)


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
                c_p_calls=TITILER_BENIGN)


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
    from vexds.verify.gate import VerdictBreakdown, VSpecResult, VStatResult
    monkeypatch.setattr(run, "supported_obfuscators", lambda: ["rename_locals"])
    monkeypatch.setattr(run, "apply_obfuscator", lambda src, oid, **kw: SimpleNamespace(
        new_source=src + "# obf\n", obfuscator_id=oid, description="d"))
    monkeypatch.setattr(run, "verify", lambda *a, **kw: VerdictBreakdown(
        v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=fake_v_dyn(ok=True, detail="dyn")))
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
    from vexds.verify.gate import VerdictBreakdown
    from vexds.verify.stat import VStatResult
    j = VexJustification.vulnerable_code_not_in_execute_path
    seed, mut = _mutate("dtale", DTALE, j)
    r = v_spec_mutant_files(_staged(DTALE, mut.file_overrides), seed.verification.v_spec,
                            **_spec_kwargs(seed, j))
    assert r.ok and r.via == ("pandas.read_parquet",), r.detail
    bd = VerdictBreakdown(
        v_spec=r, v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=fake_v_dyn(ok=True, detail="dyn"))
    w = _build_witness(VexStatus.not_affected, bd, location_symbol=seed.cve.location.fq_call,
                       justification=j)
    assert "`pandas.read_parquet`" in w.struct["rule"] and w.struct["via"] == ["pandas.read_parquet"]
    tseed, tmut = _mutate("titiler", TITILER, j)
    assert v_spec_mutant_files(_staged(TITILER, tmut.file_overrides), tseed.verification.v_spec,
                               **_spec_kwargs(tseed, j)).via == ()


# ---- C3 audit M3: an obfuscation of a real app rewrites its call-site files too ----

def _obf_run(tmp_path, monkeypatch, files: dict[str, str], *, seed=None, refuse_in: str | None = None):
    """_emit_obfs over a staged real app in `tmp_path` with rename_locals only; returns
    (what verify saw in the workdir per call, archived kwargs, metrics entries)."""
    from vexds.build import run
    from vexds.build.obfuscate import ObfuscationRefused, apply_obfuscator
    from vexds.spec.models import VexStatus
    from vexds.verify.gate import VerdictBreakdown, VSpecResult, VStatResult
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    monkeypatch.setattr(run, "supported_obfuscators", lambda: ["rename_locals"])

    def obfuscate(src, oid, **kw):
        if refuse_in is not None and src == files[refuse_in]:
            exc = ObfuscationRefused("rename-back differs")
            exc.new_source = src + "# broken\n"
            raise exc
        return apply_obfuscator(src, oid, **kw)
    monkeypatch.setattr(run, "apply_obfuscator", obfuscate)
    seen = []

    def fake_verify(sandbox, seed, source, **kw):
        seen.append({rel: (sandbox.workdir / rel).read_text() for rel in files if rel != "app.py"})
        return VerdictBreakdown(
            v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
            v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
            v_dyn=fake_v_dyn(ok=True, detail="dyn"))
    monkeypatch.setattr(run, "verify", fake_verify)
    archived, refused = {}, {}
    monkeypatch.setattr(run, "_archive_program", lambda *a, **kw: archived.update(kw))
    monkeypatch.setattr(run, "_refuse_variant", lambda *a, **kw: refused.update(kw))
    monkeypatch.setattr(run, "write_sample", lambda *a, **kw: tmp_path / "sample.json")
    synth = SimpleNamespace(provenance=lambda: {"app": {"prompt_id": "staged", "model": None}}, poc_py=None)
    metrics = []
    run._emit_obfs(seed or _seed("dtale"), SimpleNamespace(workdir=tmp_path), "parent-id", files["app.py"],
                   None, VexStatus.affected, None, tmp_path, synth, metrics, parent_name="synth")
    return seen, archived, refused, metrics


def test_a_real_apps_obfuscation_rewrites_the_files_that_call_the_location(tmp_path, monkeypatch):
    """The call is in dtale/views.py, not in app.py (the launch glue): the variant rewrites
    views.py, V sees it staged, the workdir gets the app's own file back, and the archive
    and metrics.json carry it. A file with no call is left as it is."""
    seen, archived, _, metrics = _obf_run(tmp_path, monkeypatch, DTALE)
    assert len(seen) == 1
    assert seen[0]["dtale/views.py"] != DTALE["dtale/views.py"]          # V saw the rewrite
    assert seen[0]["dtale/utils.py"] == DTALE["dtale/utils.py"]          # no call: unchanged
    assert (tmp_path / "dtale/views.py").read_text() == DTALE["dtale/views.py"]   # restored
    assert archived["extra_file_overrides"]["dtale/views.py"] == seen[0]["dtale/views.py"]
    assert "dtale/views.py" in metrics[0]["files"] and metrics[0]["label_preserved"]


def test_a_refused_rewrite_of_a_real_apps_file_refuses_the_variant(tmp_path, monkeypatch):
    seen, archived, refused, metrics = _obf_run(tmp_path, monkeypatch, DTALE, refuse_in="dtale/views.py")
    assert seen == [] and archived == {}
    assert metrics[0]["refused"].startswith("dtale/views.py: rename-back differs")
    assert refused["extra_file_overrides"]["dtale/views.py"].endswith("# broken\n")
    assert (tmp_path / "dtale/views.py").read_text() == DTALE["dtale/views.py"]


def test_a_synthesized_programs_obfuscation_still_rewrites_app_py_only(tmp_path, monkeypatch):
    from vexds.build.run import obf_app_files
    seed = load_seed(REPO / "datasets/paper10-direct/spec/seeds/pyyaml-cve-2020-14343")
    assert obf_app_files(seed, SimpleNamespace(workdir=tmp_path), "x = 1\n",
                         {"helper.py": "import yaml\nyaml.load('a')\n"}) == {}


CONVERTER_VIEWS = '''import convlib


def handle(path):
    converter = convlib.make_converter()
    out = converter.convert(path)
    return out
'''


def test_a_real_transitive_apps_obfuscation_keeps_the_wrappers_local_receiver(tmp_path, monkeypatch):
    """#203 review: the wrapper (`reach_via`) is called on a local variable. rename_locals
    keeps that receiver, so the variant still calls `converter.convert` and V_spec finds the
    wrapper; the app's other locals are still renamed."""
    d = _seed("dtale").model_dump(mode="json")
    d["cve"]["location"]["reach_via"] = ["converter.convert"]
    d["verification"]["v_spec"] = {"affected_must_contain_call_to": "converter.convert"}
    files = {"app.py": DTALE_APP, "conv/__init__.py": "", "conv/views.py": CONVERTER_VIEWS}
    seen, archived, _, metrics = _obf_run(tmp_path, monkeypatch, files, seed=Seed.model_validate(d))
    variant = seen[0]["conv/views.py"]
    assert variant != CONVERTER_VIEWS and "out =" not in variant     # other locals renamed
    assert "converter = convlib.make_converter()" in variant and "converter.convert(path)" in variant
    assert archived["extra_file_overrides"]["conv/views.py"] == variant


def test_a_failed_write_while_staging_puts_back_the_files_already_written(tmp_path, monkeypatch):
    """#203 review: the second call-site file fails to write; the first one, already
    rewritten in the workdir, is put back before the error goes up."""
    real = Path.write_text
    writes = []

    def write_text(self, text, *a, **kw):
        if self.name.endswith(".py") and str(self).startswith(str(tmp_path)) and text not in DTALE.values():
            writes.append(self.name)
            if len(writes) == 2:
                raise OSError("disk full")
        return real(self, text, *a, **kw)
    monkeypatch.setattr(Path, "write_text", write_text)
    with pytest.raises(OSError, match="disk full"):
        _obf_run(tmp_path, monkeypatch, DTALE)
    assert len(writes) == 2
    for rel, text in DTALE.items():
        assert (tmp_path / rel).read_text() == text, rel
