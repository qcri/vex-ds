"""VCNP's renamed dummy (wiki/concepts/mutation-vcnp.md; Jawed, 2026-10-21): the
body becomes the feature-off raise shared with the dead guard and CNP
(wiki/decisions/2026-10-21-feature-off-expected-error.md); the library-first
V_spec on the installed file; the runner finding the raise in the library; the
probes' roles; the `dummy_function` form; the archive and replay records.
(The rename itself is in test_vcnp_rename.py.)"""

from __future__ import annotations

import ast
import json
import os
import textwrap
import types
from pathlib import Path

import pytest
import yaml

from vexds.build.mutate import apply_mutation
from vexds.build.vcnp_dummy import apply_dummies, resolve_fq_call
from vexds.spec.models import MutationSpec, Seed, VexJustification
from vexds.store import progstore
from vexds.verify.feature_off import MESSAGE
from vexds.verify.probes import (
    FEATURE_OFF_HANDLED_PROBE, FEATURE_OFF_REACH_PROBE, HANDLED_PROBE, ROLE_LIVENESS,
    ROLE_SUPPORTING, benign_probes_for, probes_for)
from vexds.verify.vcnp import VCNP_KEYS, check_installed, find_function, is_dummy

REPO = Path(__file__).resolve().parents[2]
SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))
VCNP = "vulnerable_code_not_present"

LIB = textwrap.dedent('''\
    """A library file."""
    import functools

    def traced(fn):
        return functools.wraps(fn)(lambda *a, **k: fn(*a, **k))

    def helper(x):
        return x * 2

    class Protocol:
        """The protocol."""

        @traced
        def substitute(self, command: str, args: dict) -> str:
            """Put the arguments into the command."""
            if not args:
                raise ValueError("no args")
            return command.format(**args)

        async def run(self, script, *, timeout=60.0):
            return script

        class Inner:
            def deep(self):
                return 1

    def outer():
        def nested():
            return 2
        return nested()
    ''')


def _load(source: str):
    mod = types.ModuleType("lib_under_test")
    exec(compile(source, "lib_under_test.py", "exec"), mod.__dict__)
    return mod


# ------------------------------------------------------------------ the dummy

def test_only_the_body_changes():
    out = apply_dummies(LIB, ["Protocol.substitute"])
    before, after = LIB.splitlines(), out.splitlines()
    start = before.index("    def substitute(self, command: str, args: dict) -> str:")
    assert after[:start + 1] == before[:start + 1]          # decorator and signature kept
    assert after[start + 2:] == before[start + 1 + 4:]      # 4 body lines -> 1 raise
    fn = find_function(ast.parse(out), "Protocol.substitute")
    assert is_dummy(fn)


def test_the_dummy_raises_the_feature_off_error():
    mod = _load(apply_dummies(LIB, ["helper"]))
    with pytest.raises(NotImplementedError, match=MESSAGE):
        mod.helper(1)


def test_async_methods_and_nested_classes_keep_their_kind():
    out = apply_dummies(LIB, ["Protocol.run", "Protocol.Inner.deep"])
    tree = ast.parse(out)
    assert isinstance(find_function(tree, "Protocol.run"), ast.AsyncFunctionDef)
    assert is_dummy(find_function(tree, "Protocol.Inner.deep"))


@pytest.mark.parametrize("functions, msg", [
    (["Protocol.missing"], "not a function or method"),
    (["outer.nested"], "not a function or method"),       # nested in a function: refused
    ([], "no dummy target"),
])
def test_bad_targets_are_refused(functions, msg):
    with pytest.raises(ValueError, match=msg):
        apply_dummies(LIB, functions)


@pytest.mark.parametrize("body", [
    "raise NotImplementedError('todo')",
    "raise NotImplementedError('feature disabled') from None",
    "x = 1\n    raise NotImplementedError('feature disabled')",
    "raise RuntimeError('feature disabled')",
])
def test_only_the_exact_raise_is_a_dummy(body):
    fn = ast.parse(f"def f():\n    {body}\n").body[0]
    assert not is_dummy(fn)


def test_the_real_pyyaml_full_load_becomes_a_dummy():
    import yaml as real
    out = apply_dummies(Path(real.__file__).read_text(), ["full_load"])
    assert is_dummy(find_function(ast.parse(out), "full_load"))


# ------------------------------------------------------------------ V_spec on the installed file

def _record(**kw):
    rec = {"file": "lib/proto.py", "old": "helper", "new": "helper_v2", "dummy": "helper_v2",
           "fq_call": "proto.helper", "new_fq_call": "proto.helper_v2"}
    rec.update(kw)
    return rec


def test_check_installed_reads_the_library_under_site_packages(tmp_path):
    lib = tmp_path / "lib" / "proto.py"
    lib.parent.mkdir()
    lib.write_text(apply_dummies(LIB, ["helper"]).replace("def helper(", "def helper_v2("))
    app = "from lib import proto\nproto.helper_v2(1)\n"
    ok, detail = check_installed(_record(), app, tmp_path)
    assert ok, detail
    assert not check_installed(_record(file="lib/gone.py"), app, tmp_path)[0]
    ok, detail = check_installed({k: v for k, v in _record().items() if k != "dummy"}, app, tmp_path)
    assert not ok and "lacks dummy" in detail
    assert set(_record()) == set(VCNP_KEYS)


# ------------------------------------------------------------------ the runner, library side

def _runner_fns():
    """The runner's `_feature_off_library` and its helpers, run here (the runner
    runs in the app's Python, without vexds)."""
    from vexds.verify.dyn import _COVERAGE_RUNNER
    tree = ast.parse(_COVERAGE_RUNNER)
    names = {"_feature_off_library", "_feature_off_lines", "_is_off_raise"}
    fns = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name in names]
    import sys
    ns = {"ast": ast, "os": os, "sys": sys}
    exec(compile(ast.Module(body=fns, type_ignores=[]), "runner", "exec"), ns)
    return ns["_feature_off_library"]


def test_the_runner_finds_the_named_library_raise(tmp_path, monkeypatch):
    lib = tmp_path / "lib" / "proto.py"
    lib.parent.mkdir()
    out = apply_dummies(LIB, ["Protocol.substitute"])
    lib.write_text(out)
    monkeypatch.syspath_prepend(str(tmp_path))
    find = _runner_fns()
    line = find_function(ast.parse(out), "Protocol.substitute").body[0].lineno
    assert find([{"file": "lib/proto.py", "function": "Protocol.substitute"}]) == [
        (os.path.realpath(lib), line)]
    # not a dummy, not there, not named: nothing
    assert find([{"file": "lib/proto.py", "function": "helper"}]) == []
    assert find([{"file": "lib/nope.py", "function": "helper"}]) == []
    assert find([]) == []


# ------------------------------------------------------------------ roles

def test_the_feature_off_probes_decide_for_vcnp():
    roles = lambda probes: {p.name: p.role for p in probes}
    assert roles(probes_for(SEED, VCNP))[FEATURE_OFF_REACH_PROBE] == ROLE_LIVENESS
    benign = roles(benign_probes_for(expect_affected=False, justification=VCNP))
    assert benign[FEATURE_OFF_HANDLED_PROBE] == ROLE_LIVENESS
    assert benign[HANDLED_PROBE] == ROLE_SUPPORTING
    assert "vcnp_dummy_reached" not in roles(probes_for(SEED, VCNP))


# ------------------------------------------------------------------ the form, end to end on PyYAML

def _installed_pyyaml(fq_call: str) -> dict:
    """What `sandbox.docker.read_installed` returns, read from this venv's PyYAML."""
    import yaml as real
    pkg = Path(real.__file__).parent
    file, qual, is_class = resolve_fq_call("yaml", fq_call)
    site = str(pkg.parent)
    return {"def": [str(Path(file).relative_to(site)), qual, is_class], "site": site,
            "files": {f"yaml/{p.relative_to(pkg)}": p.read_text() for p in pkg.rglob("*.py")}}


def test_dummy_function_keeps_the_name_and_the_app():
    """No rename (Jawed, 2026-10-22): fq_call keeps its name, its body becomes the
    feature-off raise, the app is the parent's; the library's own callers
    (`full_load`) reach the dummy too."""
    app = "import yaml\n\ndef handle(body):\n    return yaml.load(body, Loader=yaml.Loader)\n"
    spec = MutationSpec(id="vcnp", description="", form="dummy_function",
                        target_justification=VexJustification.vulnerable_code_not_present)
    mut = apply_mutation(app, spec, SEED, installed=_installed_pyyaml("yaml.load"))
    assert mut.new_source == app
    assert mut.vcnp == {"file": "yaml/__init__.py", "old": "load", "new": "load",
                        "dummy": "load", "fq_call": "yaml.load", "new_fq_call": "yaml.load"}
    assert set(mut.library_files) == {"yaml/__init__.py"}
    lib = mut.library_files["yaml/__init__.py"]
    assert is_dummy(find_function(ast.parse(lib), "load"))
    assert "return load(stream, FullLoader)" in lib           # full_load still calls it
    from vexds.verify.vcnp import renamed_dummy_applied
    ok, detail = renamed_dummy_applied(lib, app, old="load", new="load", dummy="load",
                                       fq_call="yaml.load", new_fq_call="yaml.load")
    assert ok, detail
    ok, detail = renamed_dummy_applied(lib, "import yaml\n", old="load", new="load", dummy="load",
                                       fq_call="yaml.load", new_fq_call="yaml.load")
    assert not ok and "no call" in detail


def test_dummy_function_refuses_an_app_without_the_call():
    spec = MutationSpec(id="vcnp", description="", form="dummy_function",
                        target_justification=VexJustification.vulnerable_code_not_present)
    with pytest.raises(ValueError, match="no call"):
        apply_mutation("import yaml\n", spec, SEED, installed=_installed_pyyaml("yaml.load"))


def test_dummy_function_needs_the_installed_library():
    spec = MutationSpec(id="vcnp", description="", form="dummy_function",
                        target_justification=VexJustification.vulnerable_code_not_present)
    with pytest.raises(ValueError, match="needs the installed library"):
        apply_mutation("import yaml\nyaml.load(b)\n", spec, SEED)


# ------------------------------------------------------------------ archive and replay

def test_the_library_is_archived_and_read_back(tmp_path):
    rec = _record()
    progstore.write_library(tmp_path, {"lib/proto.py": "x = 1\n"}, rec, "/usr/local/lib/python3.11/site-packages")
    files, vcnp, site = progstore.read_library(tmp_path)
    assert files == {"lib/proto.py": "x = 1\n"} and vcnp == rec
    assert site.endswith("site-packages")
    assert progstore.read_library(tmp_path / "none") is None


def test_a_library_file_that_changed_since_the_build_is_refused(tmp_path):
    progstore.write_library(tmp_path, {"lib/proto.py": "x = 1\n"}, _record(), "/site")
    assert "sha256" in json.loads((tmp_path / progstore.LIBRARY_FILE).read_text())
    (tmp_path / progstore.LIBRARY_DIR / "lib/proto.py").write_text("x = 2\n")
    with pytest.raises(ValueError, match="recorded hash"):
        progstore.read_library(tmp_path)


def test_replay_installs_the_library_where_its_own_image_has_it(tmp_path):
    """Not at the build image's site-packages path: wherever the package is found
    in the replay image (#57 review, 7d); a tampered file stops the build."""
    import hashlib
    import subprocess
    import sys
    site = tmp_path / "other-site"
    (site / "lib").mkdir(parents=True)
    (site / "lib/__init__.py").write_text("")
    (site / "lib/proto.py").write_text("x = 1\n")
    lib = tmp_path / "_vcnp_lib"
    lib.mkdir()
    (lib / "0.py").write_text("x = 'dummy'\n")
    (lib / "install.py").write_text(progstore._VCNP_INSTALL)

    def install(digest):
        (lib / "files.json").write_text(json.dumps([["lib/proto.py", digest]]))
        return subprocess.run([sys.executable, str(lib / "install.py")], capture_output=True,
                              text=True, env={"PYTHONPATH": str(site), "PATH": "/usr/bin:/bin"})

    assert install("0" * 64).returncode != 0
    assert (site / "lib/proto.py").read_text() == "x = 1\n"
    good = hashlib.sha256((lib / "0.py").read_bytes()).hexdigest()
    assert install(good).returncode == 0
    assert (site / "lib/proto.py").read_text() == "x = 'dummy'\n"


def test_the_harness_carries_the_record_only_for_vcnp():
    with_rec = progstore.build_harness_spec(SEED, expect_affected=False,
                                            justification=VexJustification.vulnerable_code_not_present,
                                            vcnp=_record())
    assert with_rec["vcnp"] == _record()
    plain = progstore.build_harness_spec(SEED, expect_affected=True, justification=None)
    assert "vcnp" not in plain
    assert json.dumps(plain)                                # still plain JSON
