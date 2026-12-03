"""VCNP's dummies (wiki/concepts/mutation-vcnp.md): each vulnerable function's
body becomes the feature-off raise shared with the dead guard and CNP
(wiki/decisions/2026-10-21-feature-off-expected-error.md), in place; the
library-first V_spec on the installed files; the runner finding the raise in the
library; the probes' roles; the `dummy_function` form, on fq_call or on the
seed's `vulnerable_functions`; the archive and replay records."""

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
from vexds.build.vcnp_dummy import apply_dummies, dummy_targets, resolve_fq_call
from vexds.spec.models import MutationSpec, Seed, VexJustification, load_stored_seed
from vexds.store import progstore
from vexds.verify.feature_off import MESSAGE
from vexds.verify.probes import (
    FEATURE_OFF_HANDLED_PROBE, FEATURE_OFF_REACH_PROBE, HANDLED_PROBE, ROLE_DECIDES_NOT_AFFECTED,
    ROLE_RECORDED, benign_probes_for, probes_for)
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

#: The manifest of the program, which still declares L (#180).
DECLARED = {"manifest": "proto==1.0\n", "library": "proto"}


def _record(**kw):
    rec = {"fq_call": "proto.helper",
           "dummies": [{"file": "lib/proto.py", "function": "helper", "door": True}]}
    rec.update(kw)
    return rec


def test_check_installed_reads_the_library_under_site_packages(tmp_path):
    lib = tmp_path / "lib" / "proto.py"
    lib.parent.mkdir()
    lib.write_text(apply_dummies(LIB, ["helper", "Protocol.substitute"]))
    app = "from lib import proto\nproto.helper(1)\n"
    ok, detail = check_installed(_record(), app, tmp_path, **DECLARED)
    assert ok and "manifest: declares `proto`" in detail, detail
    two = _record(dummies=[{"file": "lib/proto.py", "function": "helper", "door": True},
                           {"file": "lib/proto.py", "function": "Protocol.substitute"}])
    ok, detail = check_installed(two, app, tmp_path, **DECLARED)
    assert ok and "are dummies" in detail, detail
    assert not check_installed(_record(dummies=[{"file": "lib/gone.py", "function": "helper"}]),
                               app, tmp_path)[0]
    ok, detail = check_installed(_record(dummies=[{"file": "lib/proto.py", "function": "Protocol.run"}]),
                                 app, tmp_path)
    assert not ok and "not a dummy" in detail
    ok, detail = check_installed(_record(), "import os\n", tmp_path)   # the app must still call it
    assert not ok and "no call" in detail
    ok, detail = check_installed({"fq_call": "proto.helper"}, app, tmp_path)
    assert not ok and "lacks dummies" in detail
    assert set(_record()) == set(VCNP_KEYS)


def test_check_installed_needs_the_manifest_to_still_declare_the_library(tmp_path):
    """The writer's rule for VCNP (`build.writer.STRUCT_RULES`): the dummies are in
    the installed L, and the manifest still declares L, checked as for CNP
    (`spec.manifest_mentions`, #180)."""
    lib = tmp_path / "lib" / "proto.py"
    lib.parent.mkdir()
    lib.write_text(apply_dummies(LIB, ["helper"]))
    app = "from lib import proto\nproto.helper(1)\n"
    ok, detail = check_installed(_record(), app, tmp_path,
                                 manifest="# pinned\nProto==1.0\nrequests==2.31.0\n",
                                 library="proto")
    assert ok and "manifest: declares `proto`" in detail, detail
    ok, detail = check_installed(_record(), app, tmp_path,
                                 manifest="requests==2.31.0\n", library="proto")
    assert not ok and detail == "manifest: no longer declares `proto`", detail
    ok, detail = check_installed(_record(), app, tmp_path, library="proto")
    assert not ok and detail == "manifest: no manifest supplied to check", detail


def test_check_installed_counts_the_wrapper_call_when_m_is_a_dependency(tmp_path):
    """M in site-packages (handoff/2026-11-05-transitive-m-as-dependency): app.py calls
    the wrapper, which reaches fq_call inside M; without reach_via it has no call."""
    lib = tmp_path / "lib" / "proto.py"
    lib.parent.mkdir()
    lib.write_text(apply_dummies(LIB, ["helper"]))
    app = "from config_ingest import parse_config\nparse_config(body)\n"
    assert not check_installed(_record(), app, tmp_path)[0]
    ok, detail = check_installed(_record(), app, tmp_path, ["config_ingest.parse_config"],
                                 **DECLARED)
    assert ok and "or `config_ingest.parse_config`" in detail, detail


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
    assert roles(probes_for(SEED, VCNP))[FEATURE_OFF_REACH_PROBE] == ROLE_DECIDES_NOT_AFFECTED
    benign = roles(benign_probes_for(expect_affected=False, justification=VCNP))
    assert benign[FEATURE_OFF_HANDLED_PROBE] == ROLE_DECIDES_NOT_AFFECTED
    assert benign[HANDLED_PROBE] == ROLE_RECORDED
    assert "vcnp_dummy_reached" not in roles(probes_for(SEED, VCNP))


# ------------------------------------------------------------------ the form, end to end on PyYAML

PYYAML_DECLARED = {"manifest": "pyyaml==5.3.1\n", "library": "pyyaml"}


def _installed_pyyaml(fq_call: str) -> dict:
    """What `sandbox.docker.read_installed` returns, read from this venv's PyYAML."""
    import yaml as real
    pkg = Path(real.__file__).parent
    file, qual, is_class = resolve_fq_call("yaml", fq_call)
    site = str(pkg.parent)
    return {"def": [str(Path(file).relative_to(site)), qual, is_class], "site": site,
            "files": {f"yaml/{p.relative_to(pkg)}": p.read_text() for p in pkg.rglob("*.py")}}


def test_dummy_function_keeps_the_name_and_the_app(tmp_path):
    """No rename (Jawed, 2026-10-22): fq_call keeps its name, its body becomes the
    feature-off raise, the app is the parent's; the library's own callers
    (`full_load`) reach the dummy too. The fixture seed lists fq_call's own def
    (the door)."""
    app = "import yaml\n\ndef handle(body):\n    return yaml.load(body, Loader=yaml.Loader)\n"
    mut = apply_mutation(app, _VCNP_SPEC, SEED, installed=_installed_pyyaml("yaml.load"))
    assert mut.new_source == app
    from vexds.build.vcnp_dummy import source_sha256
    assert mut.vcnp == {"fq_call": "yaml.load",
                        "dummies": [{"file": "yaml/__init__.py", "function": "load", "door": True}],
                        "originals": {"yaml/__init__.py": source_sha256(
                            _installed_pyyaml("yaml.load")["files"]["yaml/__init__.py"])}}
    assert set(mut.library_files) == {"yaml/__init__.py"}
    lib = mut.library_files["yaml/__init__.py"]
    assert is_dummy(find_function(ast.parse(lib), "load"))
    assert "return load(stream, FullLoader)" in lib           # full_load still calls it
    (tmp_path / "yaml").mkdir()
    (tmp_path / "yaml" / "__init__.py").write_text(lib)
    ok, detail = check_installed(mut.vcnp, app, tmp_path, **PYYAML_DECLARED)
    assert ok, detail


def test_dummy_function_of_a_transitive_app_whose_m_is_a_dependency():
    """M in site-packages: app.py calls only the wrapper, which reaches yaml.load in M
    (one-seed pyyaml test, 2026-11-08: refused with "the app has no call")."""
    data = SEED.model_dump(mode="json")
    data["cve"]["location"].update(transitive=True, reach_via=["config_ingest.parse_config"])
    data["app"] = {"source": "app/", "lockfile": "app/requirements.lock"}
    seed = Seed.model_validate(data)
    app = "from config_ingest import parse_config\n\ndef handle(body):\n    return parse_config(body)\n"
    mut = apply_mutation(app, _VCNP_SPEC, seed, installed=_installed_pyyaml("yaml.load"))
    assert mut.new_source == app and set(mut.library_files) == {"yaml/__init__.py"}


#: CVE-2020-14343: PyYAML 5.4 moves these three tags off FullConstructor.
PYYAML_FIX = [{"yaml/constructor.py": f"FullConstructor.{f}"}
              for f in ("construct_python_object_new", "construct_python_object",
                        "construct_python_module")]


def _seed_with(functions) -> Seed:
    data = SEED.model_dump(mode="json")
    data["cve"]["location"]["vulnerable_functions"] = functions
    if not functions:
        data["cve"]["location"].pop("harmful_calls", None)    # it needs the list (#143 review)
    return Seed.model_validate(data)


def test_dummy_function_replaces_the_seeds_vulnerable_functions(tmp_path):
    """Option (b) of #62 (Jawed, 2026-10-25): the dummies replace the functions the
    fix changes, deeper than the call the app makes, so the bug is gone through
    every door while a normal document still parses."""
    import subprocess
    import sys
    app = "import yaml\n\ndef handle(body):\n    return yaml.load(body, Loader=yaml.FullLoader)\n"
    installed = _installed_pyyaml("yaml.load")
    mut = apply_mutation(app, _VCNP_SPEC, _seed_with(PYYAML_FIX), installed=installed)
    assert mut.new_source == app
    assert set(mut.library_files) == {"yaml/constructor.py"}
    assert mut.vcnp["fq_call"] == "yaml.load"
    assert [(d["function"], d["door"]) for d in mut.vcnp["dummies"]] == [
        (f"FullConstructor.{f}", False) for f in
        ("construct_python_object_new", "construct_python_object", "construct_python_module")]
    pkg = tmp_path / "yaml"
    for rel, text in {**installed["files"], **mut.library_files}.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    assert check_installed(mut.vcnp, app, tmp_path, **PYYAML_DECLARED)[0]
    probe = textwrap.dedent("""
        import yaml
        assert yaml.full_load("a: [1, 2]") == {"a": [1, 2]}
        try:
            yaml.unsafe_load("!!python/object/new:os.getcwd []")
        except NotImplementedError as exc:
            print("off", exc)
    """)
    run = subprocess.run([sys.executable, "-c", probe], cwd=tmp_path, capture_output=True,
                         text=True, env={**os.environ, "PYTHONPATH": str(tmp_path)})
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == f"off {MESSAGE}"
    assert pkg.is_dir()


_JWKS = {"jwt/jwks_client.py": "class PyJWKClient:\n    def __init__(self, uri):\n"
                                "        self.uri = uri\n\n    def get_jwk_set(self):\n"
                                "        return {}\n"}


@pytest.mark.parametrize("function, door", [
    ("PyJWKClient.__init__", True), ("PyJWKClient", True), ("PyJWKClient.get_jwk_set", False)])
def test_a_class_and_its_init_are_the_same_door(function, door):
    """fq_call `jwt.PyJWKClient` is a class: the app's call runs its `__init__`, so a
    seed naming the constructor (or the class) names the door; another method lies
    deeper (Cathrine on #66, 2026-10-26). An empty list is refused, with no fallback
    to fq_call's def (#138 review, 2026-11-18)."""
    seed_fn = _seed_with([{"jwt/jwks_client.py": function}]).cve.location.vulnerable_functions
    fq_def = ("jwt/jwks_client.py", "PyJWKClient", True)
    [target] = dummy_targets(seed_fn, fq_def, _JWKS)
    assert target.door is door
    with pytest.raises(ValueError, match="no vulnerable_functions given"):
        dummy_targets([], fq_def, _JWKS)


@pytest.mark.parametrize("seed_dir", ["paper10-direct/spec/seeds/pyjwt-cve-2026-48522",
                                      "paper10/spec/seeds/pyjwt-cve-2026-48522-transitive"])
def test_pyjwt_seeds_name_fetch_data_the_call_the_fix_check_protects(seed_dir):
    """2.13.0 only adds a scheme check to `PyJWKClient.__init__`; the harmful
    `urlopen` runs in `fetch_data`, so that is the vulnerable function (rule 4's
    check-only case, P10, 2026-11-17). It resolves as a method lying deeper than
    the class the app calls, not as the door."""
    from vexds.spec.models import load_seed
    seed_fn = load_seed(REPO / "datasets" / seed_dir).cve.location.vulnerable_functions
    assert [(f.file, f.function) for f in seed_fn] == [("jwt/jwks_client.py", "PyJWKClient.fetch_data")]
    files = {"jwt/jwks_client.py": _JWKS["jwt/jwks_client.py"]
             + "\n    def fetch_data(self):\n        return urlopen(self.uri)\n"}
    [target] = dummy_targets(seed_fn, ("jwt/jwks_client.py", "PyJWKClient", True), files)
    assert (target.function, target.is_class, target.door) == ("PyJWKClient.fetch_data", False, False)


def test_dummy_function_refuses_a_vulnerable_function_not_in_the_library():
    with pytest.raises(ValueError, match="not defined in yaml/constructor.py"):
        apply_mutation("import yaml\nyaml.load(b)\n", _VCNP_SPEC,
                       _seed_with([{"yaml/constructor.py": "FullConstructor.gone"}]),
                       installed=_installed_pyyaml("yaml.load"))
    with pytest.raises(ValueError, match="not among"):
        apply_mutation("import yaml\nyaml.load(b)\n", _VCNP_SPEC,
                       _seed_with([{"file": "yaml/nope.py", "function": "x"}]),
                       installed=_installed_pyyaml("yaml.load"))


def test_vulnerable_functions_take_both_spellings():
    loc = _seed_with([{"yaml/constructor.py": "A.b"}, {"file": "yaml/x.py", "function": "c"}]).cve.location
    assert [(f.file, f.function) for f in loc.vulnerable_functions] == [
        ("yaml/constructor.py", "A.b"), ("yaml/x.py", "c")]
    data = SEED.model_dump(mode="json")
    del data["cve"]["location"]["vulnerable_functions"]
    del data["cve"]["location"]["harmful_calls"]
    assert Seed.model_validate(data).cve.location.vulnerable_functions == []


def test_vulnerable_functions_need_their_source_but_a_stored_seed_is_read_as_written():
    """A seed YAML's list needs `library.upstream_fix` (#138 review, 2026-11-18); a
    seed.json a build froze before the field existed still loads."""
    data = SEED.model_dump(mode="json")
    data["library"].pop("upstream_fix")
    with pytest.raises(ValueError, match="cve.location.vulnerable_functions is set but library.upstream_fix"):
        Seed.model_validate(data)
    assert load_stored_seed(data).library.upstream_fix is None


_VCNP_SPEC = MutationSpec(id="vcnp", description="", form="dummy_function",
                          target_justification=VexJustification.vulnerable_code_not_present)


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


def _fixed(seed: Seed, version: str | None) -> Seed:
    data = seed.model_dump(mode="json")
    data["library"]["fixed_version"] = version
    return Seed.model_validate(data)


@pytest.mark.parametrize("fixed", [None, "5.4"])
def test_an_empty_vulnerable_functions_list_refuses_vcnp(fixed):
    """#138 review (Mohannad; Jawed, 2026-11-18): no fallback to fq_call's own def,
    with or without a fixed version. fq_call's def need not be what the fix changes
    (P7, #133: owlmixin's fix also changes load_yamlf), so VCNP is refused."""
    app = "import yaml\n\ndef handle(body):\n    return yaml.load(body, Loader=yaml.FullLoader)\n"
    with pytest.raises(ValueError, match="needs vulnerable_functions: the functions the fix "
                                         "changes, or for a CVE with no upstream fix"):
        apply_mutation(app, _VCNP_SPEC, _fixed(_seed_with([]), fixed),
                       installed=_installed_pyyaml("yaml.load"))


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


def test_an_async_generator_target_is_refused():
    """Its dummy would be a plain coroutine: `async for` fails before the raise runs."""
    from vexds.build.vcnp_dummy import DummyTarget, dummy_in_place
    src = textwrap.dedent("""
        async def stream(x):
            yield x

        async def call(x):
            return x

        def gen(x):
            def inner():
                yield 1
            return inner
    """)
    with pytest.raises(ValueError, match="async generator"):
        dummy_in_place({"lib/s.py": src}, [DummyTarget("lib/s.py", "stream")])
    # a coroutine, and a function whose nested def yields, are fine
    out = dummy_in_place({"lib/s.py": src}, [DummyTarget("lib/s.py", "call"), DummyTarget("lib/s.py", "gen")])
    tree = ast.parse(out["lib/s.py"])
    assert is_dummy(find_function(tree, "call")) and is_dummy(find_function(tree, "gen"))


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

    def install(digest, *original):
        (lib / "files.json").write_text(json.dumps([["lib/proto.py", digest, *original]]))
        return subprocess.run([sys.executable, str(lib / "install.py")], capture_output=True,
                              text=True, env={"PYTHONPATH": str(site), "PATH": "/usr/bin:/bin"})

    assert install("0" * 64).returncode != 0
    assert (site / "lib/proto.py").read_text() == "x = 1\n"
    good = hashlib.sha256((lib / "0.py").read_bytes()).hexdigest()
    # the file it replaces must be the one the mutant was built from
    from vexds.build.vcnp_dummy import source_sha256
    other = install(good, source_sha256("x = 2\n"))
    assert other.returncode != 0 and "not the one the mutant was built from" in other.stderr
    assert (site / "lib/proto.py").read_text() == "x = 1\n"
    assert install(good, source_sha256("x = 1\n")).returncode == 0
    assert (site / "lib/proto.py").read_text() == "x = 'dummy'\n"
    (site / "lib/proto.py").write_text("x = 1\n")
    assert install(good, None).returncode == 0                 # a record without originals
    assert (site / "lib/proto.py").read_text() == "x = 'dummy'\n"


def test_the_harness_carries_the_record_only_for_vcnp():
    with_rec = progstore.build_harness_spec(SEED, expect_affected=False,
                                            justification=VexJustification.vulnerable_code_not_present,
                                            vcnp=_record())
    assert with_rec["vcnp"] == _record()
    plain = progstore.build_harness_spec(SEED, expect_affected=True, justification=None)
    assert "vcnp" not in plain
    assert json.dumps(plain)                                # still plain JSON


def _installed_site(root, eol="\n"):
    """A site-packages with `lib` installed as pip leaves it: bytecode compiled and a
    RECORD line (hash, size) per file, each line ending in `eol` (pip writes CRLF)."""
    import base64
    import compileall
    import csv
    import hashlib
    site = root / "site"
    (site / "lib").mkdir(parents=True)
    (site / "lib/__init__.py").write_text("")
    (site / "lib/proto.py").write_text("def f():\n    return 'vulnerable'\n")
    compileall.compile_dir(str(site / "lib"), quiet=1)
    dist = site / "lib-1.0.dist-info"
    dist.mkdir()
    rows = [[rel, "sha256=" + base64.urlsafe_b64encode(
                hashlib.sha256((site / rel).read_bytes()).digest()).rstrip(b"=").decode(),
             str((site / rel).stat().st_size)] for rel in ("lib/__init__.py", "lib/proto.py")]
    rows += [[p.relative_to(site).as_posix(), "", ""] for p in sorted((site / "lib/__pycache__").iterdir())]
    rows.append(["lib-1.0.dist-info/RECORD", "", ""])
    with open(dist / "RECORD", "w", newline="") as f:
        csv.writer(f, lineterminator=eol).writerows(rows)
    return site


def _record_matches(site, rel):
    import base64
    import csv
    import hashlib
    data = (site / rel).read_bytes()
    rows = {r[0]: r[1:] for r in csv.reader((site / "lib-1.0.dist-info/RECORD").open())}
    want = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return rows[rel] == [want, str(len(data))]


def _pyc_strings(site, stem):
    """The string constants of the functions in `stem`'s cached bytecode."""
    import marshal
    (pyc,) = (site / "lib/__pycache__").glob(stem + ".*.pyc")
    code = marshal.loads(pyc.read_bytes()[16:])
    return {c for f in code.co_consts if hasattr(f, "co_consts") for c in f.co_consts if isinstance(c, str)}


def test_replay_install_leaves_no_stale_bytecode_or_record(tmp_path):
    """#133: the replaced module's `.pyc` held the vulnerable code and RECORD the old
    hash, so a tool reading bytecode or RECORD never saw the stub."""
    import hashlib
    import subprocess
    import sys
    site = _installed_site(tmp_path)
    assert "vulnerable" in _pyc_strings(site, "proto")
    lib = tmp_path / "_vcnp_lib"
    lib.mkdir()
    new = "def f():\n    raise NotImplementedError('dummy')\n"
    (lib / "0.py").write_text(new)
    (lib / "install.py").write_text(progstore._VCNP_INSTALL)
    (lib / "files.json").write_text(json.dumps([["lib/proto.py", hashlib.sha256(new.encode()).hexdigest(), None]]))
    run = subprocess.run([sys.executable, str(lib / "install.py")], capture_output=True, text=True,
                         env={"PYTHONPATH": str(site), "PATH": "/usr/bin:/bin"})
    assert run.returncode == 0, run.stderr
    strings = _pyc_strings(site, "proto")
    assert "dummy" in strings and "vulnerable" not in strings
    assert _record_matches(site, "lib/proto.py")
    assert _record_matches(site, "lib/__init__.py")                 # other lines kept


def test_build_image_refresh_script_takes_site_and_files(tmp_path):
    """The build-time VCNP image (`ensure_patched_image`) runs the same refresh."""
    import subprocess
    import sys
    from vexds.sandbox.docker import _REFRESH_SCRIPT
    site = _installed_site(tmp_path)
    (site / "lib/proto.py").write_text("def f():\n    raise NotImplementedError('dummy')\n")
    script = tmp_path / "refresh.py"
    script.write_text(_REFRESH_SCRIPT)
    run = subprocess.run([sys.executable, str(script), str(site), "lib/proto.py"],
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    assert "vulnerable" not in _pyc_strings(site, "proto")
    assert _record_matches(site, "lib/proto.py")


@pytest.mark.parametrize("eol", ["\r\n", "\n"])
def test_refresh_keeps_the_record_line_ending_and_drops_a_legacy_pyc(tmp_path, eol):
    """#135 review: pip writes RECORD with CRLF; rewriting it with LF marked the patched
    dist as the only one in the image with an LF RECORD. A `<module>.pyc` next to the
    file (legacy layout) still held the old code."""
    import py_compile
    import subprocess
    import sys
    from vexds.sandbox.docker import _REFRESH_SCRIPT
    site = _installed_site(tmp_path, eol=eol)
    py_compile.compile(str(site / "lib/proto.py"), cfile=str(site / "lib/proto.pyc"))
    (site / "lib/proto.py").write_text("def f():\n    raise NotImplementedError('dummy')\n")
    script = tmp_path / "refresh.py"
    script.write_text(_REFRESH_SCRIPT)
    run = subprocess.run([sys.executable, str(script), str(site), "lib/proto.py"],
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    assert not (site / "lib/proto.pyc").exists()
    raw = (site / "lib-1.0.dist-info/RECORD").read_bytes()
    lines = raw.split(b"\n")[:-1]
    assert lines and all(line.endswith(b"\r") == (eol == "\r\n") for line in lines)
    assert _record_matches(site, "lib/proto.py")


def test_vcnp_image_tag_names_the_refresh_script(monkeypatch):
    """An image built before a change to the refresh is not reused: the tag hashes the
    script with the files."""
    from vexds.sandbox import docker
    monkeypatch.setattr(docker, "_image_exists", lambda tag: True)
    args = ("vexds-seed_v0-2-0", {"lib/proto.py": "x = 1\n"}, "/site", "lib")
    before = docker.ensure_patched_image(*args)
    monkeypatch.setattr(docker, "_REFRESH_SCRIPT", docker._REFRESH_SCRIPT + "\n# changed\n")
    after = docker.ensure_patched_image(*args)
    assert before != after
    assert before.startswith("vexds-seed_vcnp_") and before.endswith("_v0-2-0")
