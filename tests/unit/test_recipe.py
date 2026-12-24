"""The verified sink_recipe (#54): the check, the source probe, the retry loop
and both writers. The probe scripts run here on a fake package instead of in
the per-CVE container; the model is a stub."""

import base64
import json
import subprocess
import sys
from types import SimpleNamespace as NS

import pytest

from vexds.harvest.provenance import how
import yaml

from tests.unit.test_harvest import CVE, offline  # noqa: F401 -- the fixture
from vexds.harvest import emit_legacy, emit_v2, judge, recipe as RC, resolve as R
from vexds.harvest.facts import harvest

FAKE = '''import pickle
import time
from json import (dumps,
                  loads)
def load(data):
    return pickle.loads(data) if isinstance(data, bytes) else data
async def aload(data):
    return load(data)
def strict(data):
    if not isinstance(data, dict):
        raise TypeError("strict wants a dict")
    return _inner(data)
def _inner(d):
    raise ValueError("rejected later")
def substitute(template, args):
    for k, v in args.items():
        template = template.replace(f"UTCP_ARG_{k}_UTCP_END", v)
    return template
def run_cmd(template, args):
    return substitute(template, args)
class Proto:
    def __init__(self, name):
        self.name = name
    async def call_tool(self, caller, tool, args, template):
        return load(args.get("cmd"))
def ops(d, decode=False):
    """monai's pickle_operations: the encode path pickles, the decode path unpickles."""
    return {k: (pickle.loads(v) if decode else pickle.dumps(v)) for k, v in d.items()}
def shell(cmd):
    """terminal-controller: returns the command's output, not the command."""
    return {"stdout": cmd.upper()[::-1], "code": 0}
def timed(cmd):
    """terminal-controller's real result: the output and how long it took."""
    return {"stdout": cmd.upper()[::-1], "duration": time.perf_counter_ns()}
def by_suffix(d, key="_t", decode=False):
    """monai's real rule: only values under a key ending with the suffix are unpickled."""
    return {k: (pickle.loads(v) if decode and k.endswith(key) else v) for k, v in d.items()}
'''


@pytest.fixture
def fakelib(tmp_path):
    (tmp_path / "demolib").mkdir()
    (tmp_path / "demolib" / "__init__.py").write_text(FAKE)
    return tmp_path


def _run(fakelib, script, *args):
    out = subprocess.run([sys.executable, "-c", script, *args], cwd=fakelib,
                         env={"PYTHONPATH": str(fakelib)}, capture_output=True, text=True, check=True)
    return json.loads(out.stdout.strip().splitlines()[-1])


def _check(fakelib, qual, rec, harmless, reach=""):
    b = lambda s: base64.b64encode(s.encode()).decode()
    return _run(fakelib, RC._CHECK, "demolib", qual, b(rec), b(harmless), reach, "demolib")


def _both(fakelib, qual, rec, one, two, reach=""):
    """The three runs (the two inputs, then the first again) and the verdict, as make_recipe does."""
    a, b = _check(fakelib, qual, rec, one, reach), _check(fakelib, qual, rec, two, reach)
    again = _check(fakelib, qual, rec, one, reach)
    return a, b, RC.verdict(a, b, (one, two), again=again)


@pytest.mark.parametrize("qual, rec, one, two, reach, passes", [
    ("load", "import demolib\ndemolib.load(INPUT)", '"hello"', '"world"', "", True),
    ("aload", "import asyncio, demolib\nasyncio.run(demolib.aload(INPUT))", '"hi there"', '"bye now"', "", True),
    ("Proto.call_tool", "import asyncio, demolib\np = demolib.Proto('x')\n"
     "asyncio.run(p.call_tool(None, 't', {'cmd': INPUT}, None))", '"okay"', '"fine"', "load", True),
    # the call re-implemented instead of going through the library
    ("load", "import pickle\npickle.loads(INPUT) if isinstance(INPUT, bytes) else INPUT",
     '"hello"', '"world"', "", False),
    ("strict", "import demolib\ndemolib.strict(INPUT.upper())", '{"key": 1}', '{"other": 2}', "", False),
    # #56 review, 5: an error after entering fails too
    ("strict", "import demolib\ndemolib.strict(INPUT)", '{"key": 1}', '{"other": 2}', "", False),
    ("Proto.call_tool", "import demolib\np = demolib.Proto('x')", '"okay"', '"fine"', "load", False),
])
def test_the_check_passes_only_when_the_library_function_runs(fakelib, qual, rec, one, two, reach, passes):
    assert (_both(fakelib, qual, rec, one, two, reach)[2] is None) is passes


@pytest.mark.parametrize("template, passes", [
    ("echo UTCP_ARG_message_UTCP_END", True),     # the library's own placeholder: the input gets through
    ("echo {message}", False),                    # #57 review (utcp-cli): entered, but the input is dropped
])
def test_the_check_follows_the_input_not_only_the_call(fakelib, template, passes):
    rec = f"import demolib\ndemolib.run_cmd({template!r}, {{'message': INPUT}})"
    a, b, why = _both(fakelib, "run_cmd", rec, '"hello world"', '"good night"', "substitute")
    assert a["sink_reached"] and a["reach_reached"] and a["input_reached"]
    assert (a["result"] != b["result"]) is passes
    assert (why is None) is passes
    if not passes:
        assert "same result for two different INPUTs" in why


def test_a_recipe_that_crashes_after_entering_fails_with_its_traceback(fakelib):
    """#56 review, 5: the 20 Oct monai input was a truncated pickle; it raised and still passed."""
    a, _, why = _both(fakelib, "load", "import demolib\ndemolib.load(INPUT)",
                      "b'\\x80\\x04\\x95hello'", "b'\\x80\\x04\\x95world'")
    assert a["sink_reached"] and a["error"]
    assert "raised an error" in why and "Traceback" in why


@pytest.mark.parametrize("qual, rec, one, two", [
    # #56 review, 6: a decoder returns the decoded value, not its bytes
    ("ops", "import demolib\ndemolib.ops({'t': INPUT}, decode=True)",
     repr(__import__("pickle").dumps("hello")), repr(__import__("pickle").dumps("world"))),
    # a shell returns the output, not the command
    ("shell", "import demolib\ndemolib.shell(INPUT)", '"echo hello"', '"echo world"'),
])
def test_sinks_that_transform_their_input_pass(fakelib, qual, rec, one, two):
    assert _both(fakelib, qual, rec, one, two)[2] is None


def test_a_reach_outside_the_library_tells_which_path_ran(fakelib):
    """#56 review, 1: monai's reach is the sink itself; `pickle.loads` (C) shows the decode path ran."""
    dec = "import demolib\ndemolib.ops({'t': INPUT}, decode=True)"
    enc = "import demolib\ndemolib.ops({'t': INPUT})"
    one, two = repr(__import__("pickle").dumps("hello")), repr(__import__("pickle").dumps("world"))
    assert _both(fakelib, "ops", dec, one, two, "pickle.loads")[2] is None
    a, _, why = _both(fakelib, "ops", enc, '"hello"', '"world"', "pickle.loads")
    assert not a["reach_reached"] and "pickle.loads never ran" in why
    assert "The run must reach pickle.loads" in RC._user("demolib", "ops", {}, None, [], "pickle.loads")
    assert _both(fakelib, "ops", enc, '"hello"', '"world"', "ops")[2] is None    # the old reach could not tell


def test_the_sink_must_get_input_itself_not_a_value_made_from_it(fakelib):
    """monai v5, attempt 2: the recipe pickled INPUT itself, so the app it leads to never unpickles
    what a client sends."""
    dumps = "import demolib, pickle\ndemolib.ops({'t': pickle.dumps(INPUT)}, decode=True)"
    a, _, why = _both(fakelib, "ops", dumps, '"hello"', '"world"')
    assert a["sink_reached"] and a["input_as_is"] is False and "not given INPUT itself" in why
    fstring = "import demolib\ndemolib.shell(f'echo {INPUT}')"          # #56 review: INPUT made an argument
    assert "not given INPUT itself" in _both(fakelib, "shell", fstring, '"hello"', '"world"')[2]


@pytest.mark.parametrize("rec", [
    # the recipe calls pickle.loads itself, then the sink on the encode path
    "import demolib, pickle\npickle.loads(pickle.dumps(0))\ndemolib.by_suffix({'x_t': INPUT})",
    # a decoy: the library unpickles only a constant, INPUT sits under another key
    "import demolib, pickle\ndemolib.by_suffix({'raw': INPUT, 'x_t': pickle.dumps(1)}, decode=True)",
])
def test_a_reach_outside_the_library_counts_only_inside_the_sink_on_input(fakelib, rec):
    """#56 review of 15a0161, comment 1: a C reach used to count on any call, in any frame."""
    one, two = repr(__import__("pickle").dumps("hello")), repr(__import__("pickle").dumps("world"))
    a, _, why = _both(fakelib, "by_suffix", rec, one, two, "pickle.loads")
    assert not a["reach_reached"] and "pickle.loads never ran" in why
    good = "import demolib\ndemolib.by_suffix({'x_t': INPUT}, decode=True)"
    assert _both(fakelib, "by_suffix", good, one, two, "pickle.loads")[2] is None
    import pickle
    assert pickle.loads is not None and pickle.loads.__module__ in ("_pickle", "pickle")   # restored


def test_a_result_that_changes_by_itself_is_not_compared(fakelib):
    """#56 review of 15a0161, comment 2: terminal-controller returns a duration."""
    a, b, why = _both(fakelib, "timed", "import demolib\ndemolib.timed(INPUT)", '"echo hello"', '"echo world"')
    assert why is None and a["input_reached"] and b["input_reached"]        # followed into the arguments
    assert not RC.stable(a, {**a, "result": "other"})
    unfollowed = {"sink_reached": True, "reach_reached": True, "result": "r1", "input_reached": None,
                  "input_as_is": True}
    why = RC.verdict(unfollowed, {**unfollowed, "result": "r2"}, again={**unfollowed, "result": "r3"})
    assert "changes by itself" in why


def test_bytes_input_is_followed_too(fakelib):
    chk = _check(fakelib, "load", "import demolib\ndemolib.load(INPUT)", repr(__import__("pickle").dumps("hello bytes")))
    assert chk["input_reached"] is True and RC.verdict(chk) is None


def test_an_input_that_never_reaches_the_function_fails(fakelib):
    chk = _check(fakelib, "load", "import demolib\ndemolib.load('fixed text')\n_ = INPUT", '"hello world"')
    assert chk["sink_reached"] and chk["input_reached"] is False and chk["input_as_is"] is False
    assert "not given INPUT itself" in RC.verdict(chk)


def test_the_source_probe_goes_one_level_deeper(fakelib):
    """utcp-cli: the placeholder form lives in the function the sink calls, not in the sink."""
    d = _run(fakelib, RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", "substitute")
    assert d["reach_name"] == "substitute" and "UTCP_ARG_" in d["reach_source"]
    d = _run(fakelib, RC._SOURCE, "demolib", "Proto.call_tool", "6000", "2500", "6000", "")
    assert "def load" in d["callees"]["load"]                     # a direct callee, no reach named
    prompt = RC._user("demolib", "run_cmd", {**d, "reach_name": "substitute",
                      "reach_source": "def substitute(t, a): ...UTCP_ARG_..."}, None, [])
    assert "Source of substitute, a library function it calls" in prompt and "UTCP_ARG_" in prompt


def test_the_source_probe_finds_a_reach_in_a_module_the_library_has_not_imported(fakelib):
    """fsspec: url_to_fs is the sink; ReferenceFileSystem._process_gen sits in
    fsspec.implementations.reference, imported only when a URL names that protocol."""
    impl = fakelib / "demolib" / "impl"
    impl.mkdir()
    (impl / "__init__.py").write_text("")
    (impl / "reference.py").write_text(
        "class RefFS:\n    def _process_gen(self, gens):\n        return jinja_render(gens)  # GEN_MARK\n")
    (impl / "broken.py").write_text("raise ImportError('optional extra')\ndef _process_gen(): pass\n")
    (impl / "other.py").write_text("SIDE = open('imported-other', 'w')\n")
    d = _run(fakelib, RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", "_process_gen")
    assert d["reach_name"] == "_process_gen" and "GEN_MARK" in d["reach_source"]
    assert not (fakelib / "imported-other").exists()            # only a file defining it is imported
    d = _run(fakelib, RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", "no_such_fn")
    assert "reach_name" not in d and "substitute" in d["callees"]


def test_the_source_probe_finds_a_reach_loaded_by_a_module_that_then_failed(fakelib):
    """#100 review: a shim that defines the name, imports the real module and then fails
    leaves the real module loaded; the walk skips loaded modules, so look again at all."""
    impl = fakelib / "demolib" / "impl"
    impl.mkdir()
    (impl / "__init__.py").write_text("")
    (impl / "a_shim.py").write_text(
        "from demolib.impl.z_real import RefFS\nraise ImportError('extra')\ndef _process_gen(): pass\n")
    (impl / "z_real.py").write_text(
        "class RefFS:\n    def _process_gen(self, gens):\n        return gens  # REAL_MARK\n")
    d = _run(fakelib, RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", "_process_gen")
    assert d.get("reach_name") == "_process_gen" and "REAL_MARK" in d["reach_source"]


def test_the_source_probe_finds_a_reach_defined_inside_another_function(fakelib):
    """torch: legacy_load (the tar-format loader of CVE-2025-32434) is defined inside
    serialization._legacy_load, so no attribute lookup finds it; read it with ast."""
    (fakelib / "demolib" / "serial.py").write_text(
        "def _legacy_load(f):\n    x = 1\n    def legacy_load(f):\n"
        "        return tar_open(f)  # NESTED_MARK\n" + "        pass\n" * 700 + "    return legacy_load(f)\n")
    (fakelib / "demolib" / "__init__.py").write_text(
        (fakelib / "demolib" / "__init__.py").read_text() + "\nfrom demolib import serial\n")
    d = _run(fakelib, RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", "legacy_load")
    assert d["reach_name"] == "legacy_load" and "NESTED_MARK" in d["reach_source"]
    assert d["reach_source"].startswith("# defined inside demolib.serial._legacy_load\n    def legacy_load(f):")
    assert "x = 1" not in d["reach_source"]                     # the inner function only
    assert 3000 < len(d["reach_source"]) <= 5100                 # past the old 3000 cut, capped


def _lazy(fakelib, files, reach="_process_gen", script=None):
    for rel, text in files.items():
        p = fakelib / "demolib" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        for d in p.relative_to(fakelib / "demolib").parents:
            if str(d) != "." and not (fakelib / "demolib" / d / "__init__.py").exists():
                (fakelib / "demolib" / d / "__init__.py").write_text("")
        p.write_text(text)
    return _run(fakelib, script or RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", reach)


def test_the_first_file_in_path_order_that_defines_the_reach_wins_and_the_prompt_says_so(fakelib):
    """#100 review, 1: two files define the name. The package's own files come before its
    subfolders, so aaa_util wins; the prompt names its module and the other one."""
    d = _lazy(fakelib, {"aaa_util.py": "def _process_gen(x):\n    return x  # UTIL_MARK\n",
                        "impl/reference.py": "class RefFS:\n    def _process_gen(self, g):\n"
                                             "        return g  # GEN_MARK\n"})
    assert "UTIL_MARK" in d["reach_source"] and d["reach_module"] == "demolib.aaa_util"
    assert d["reach_lazy"] is True and d["reach_also_in"] == ["demolib.impl.reference"]
    prompt = RC._user("demolib", "run_cmd", d, None, [])
    assert ("Source of _process_gen (from module demolib.aaa_util, which the sink's own import does not "
            "load; _process_gen is also defined in demolib.impl.reference), a library function") in prompt


def test_a_reach_found_on_the_first_pass_keeps_the_old_prompt(fakelib):
    """The freeze: a reach on the sink's module is shown as before, with no module named."""
    d = _run(fakelib, RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", "substitute")
    assert d["reach_module"] == "demolib" and "reach_lazy" not in d and "reach_also_in" not in d
    prompt = RC._user("demolib", "run_cmd", d, None, [])
    assert "Source of substitute, a library function it calls" in prompt and "from module" not in prompt


def test_only_modules_where_the_name_is_found_count_toward_the_limit(fakelib):
    """#100 review, 2: a nested def or a def in a string does not make a file a candidate, so
    five such files do not use up the limit of five; the limit counts hits, and files after
    the fifth hit are not imported."""
    files = {f"a{i}.py": f"OUT = open('imported-a{i}', 'w')\ndef outer():\n    def _process_gen(x):\n"
                         f"        return x\nDOC = 'def _process_gen(y): pass'\n" for i in range(5)}
    files["b_real.py"] = "def _process_gen(x):\n    return x  # REAL_MARK\n"
    d = _lazy(fakelib, files)
    assert "REAL_MARK" in d["reach_source"] and d["reach_also_in"] == []
    assert not any((fakelib / f"imported-a{i}").exists() for i in range(5))
    for i in range(7):
        (fakelib / "demolib" / f"c{i}.py").write_text(
            f"OUT = open('imported-c{i}', 'w')\ndef _process_gen(x):\n    return x  # C{i}\n")
    d = _run(fakelib, RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", "_process_gen")
    assert "REAL_MARK" in d["reach_source"] and d["reach_also_in"] == [f"demolib.c{i}" for i in range(4)]
    assert [(fakelib / f"imported-c{i}").exists() for i in range(7)] == [True] * 4 + [False] * 3


def test_a_blocking_candidate_gives_no_reach_source_not_a_failed_probe(fakelib):
    """#100 review, 3: a candidate that blocks at import is stopped by the time limit; the
    probe still answers, and a later candidate can still give the reach."""
    quick = RC._SOURCE.replace("per_import=10.0, total=30.0", "per_import=1.0, total=4.0")
    assert quick != RC._SOURCE
    block = "import time\ntime.sleep(60)\ndef _process_gen(x):\n    return x\n"
    d = _lazy(fakelib, {"aaa_block.py": block}, script=quick)
    assert d["ok"] and "reach_name" not in d and "substitute" in d["callees"]
    d = _lazy(fakelib, {"zzz_real.py": "def _process_gen(x):\n    return x  # REAL_MARK\n"}, script=quick)
    assert "REAL_MARK" in d["reach_source"] and d["reach_module"] == "demolib.zzz_real"


def test_examples_tests_and_main_are_not_imported(fakelib):
    """#100 review, 3: an example script that defines the name is not run."""
    run = "OUT = open('ran-{}', 'w')\ndef _process_gen(x):\n    return x\n"
    d = _lazy(fakelib, {"examples/demo.py": run.format("example"), "tests/test_it.py": run.format("test"),
                        "__main__.py": run.format("main"), "test_top.py": run.format("top")})
    assert "reach_name" not in d
    assert not [p.name for p in fakelib.iterdir() if p.name.startswith("ran-")]


def test_a_candidate_named_like_a_package_function_does_not_hide_it(fakelib):
    """#100 review, 3: importing demolib/substitute.py rebinds demolib.substitute to the module;
    the function is put back, so the sink's callee `substitute` is still shown."""
    d = _lazy(fakelib, {"substitute.py": "def _process_gen(x):\n    return x  # SUB_MARK\n"})
    assert "SUB_MARK" in d["reach_source"] and d["reach_module"] == "demolib.substitute"
    assert "UTCP_ARG_" in d["callees"]["substitute"]


def test_the_source_probe_reads_the_signature_and_the_class(fakelib):
    d = _run(fakelib, RC._SOURCE, "demolib", "Proto.call_tool", "6000", "2500")
    assert d["ok"] and d["is_coroutine"] and d["signature"] == "(self, caller, tool, args, template)"
    assert d["owner_class"] == "Proto" and "self.name = name" in d["owner_init_source"]
    assert d["imports"] == ["import pickle", "import time", "from json import (dumps,", "                  loads)"]   # where types come from
    assert _run(fakelib, RC._SOURCE, "demolib", "nope", "6000", "2500") == {"ok": False, "why": "name not found"}


TWO = {"harmless_input": '"hello"', "harmless_input_2": '"world"'}


@pytest.mark.parametrize("out, why", [
    ({}, "no recipe"),
    ({"recipe": "x = 1", **TWO}, "does not use INPUT"),
    # #56 review, 2: INPUT only in a comment or a string is not a use
    ({"recipe": "f(1)  # INPUT goes here", **TWO}, "does not use INPUT"),
    ({"recipe": "f('INPUT')", **TWO}, "does not use INPUT"),
    ({"recipe": "INPUT = 1\nf(INPUT)", **TWO}, "assigns INPUT"),
    ({"recipe": "f(INPUT", **TWO}, "not valid Python"),
    ({"recipe": "f(INPUT)", "harmless_input": "open('/etc/passwd')", "harmless_input_2": '"x"'},
     "not a Python literal"),
    ({"recipe": "f(INPUT)", "harmless_input": '"hello"'}, "two different harmless values"),
    # nothing the check could follow
    ({"recipe": "f(INPUT)", "harmless_input": "42", "harmless_input_2": "43"}, "no text of at least 3"),
    ({"recipe": "f(INPUT)", "harmless_input": "'ab'", "harmless_input_2": "'cd'"}, "no text of at least 3"),
    ({"recipe": "f(INPUT)", "harmless_input": '"hello"', "harmless_input_2": "'hello'"}, "are the same"),
])
def test_an_answer_that_cannot_run_is_refused_before_the_container(out, why):
    assert why in RC.problem(out)


class _Model:
    """Returns the queued answers in order and records the prompts."""
    def __init__(self, *answers):
        self.answers, self.prompts = list(answers), []
        self.messages = self

    def create(self, **kw):
        self.prompts.append(kw["messages"][0]["content"])
        a = self.answers.pop(0)
        return NS(content=[NS(type="text", text=json.dumps(a))], usage=None)


@pytest.fixture
def sandbox_here(fakelib, monkeypatch, tmp_path):
    """resolve and the probes answered from the fake package, as the container would."""
    monkeypatch.setattr(RC, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(R, "resolve", lambda purl, version, name: {
        "found": True, "module": "demolib", "defining_module": "demolib", "qualname": "Proto.call_tool",
        "roots": ["demolib"]})
    monkeypatch.setattr(R, "_probe", lambda purl, version, probe, script, *args, **kw: _run(fakelib, script, *args))


GOOD = {"recipe": "import asyncio, demolib\np = demolib.Proto('x')\n"
                  "asyncio.run(p.call_tool(None, 't', {'cmd': INPUT}, None))", "harmless_inputs": ["okay", "fine"]}
WRONG = {"recipe": "import asyncio, demolib\nasyncio.run(demolib.Proto('x').call_tool(INPUT))",
         "harmless_inputs": ["okay", "fine"]}


def test_a_recipe_that_reaches_the_sink_is_verified(sandbox_here, monkeypatch):
    model = _Model(GOOD)
    monkeypatch.setattr(judge, "_client", lambda: (model, "m-recipe"))
    rc = RC.make_recipe(purl="pkg:pypi/demolib", version="1.0", fq_call="Proto.call_tool", reach_function="load")
    assert rc["verified"] and rc["recipe"] == GOOD["recipe"] and len(rc["attempts"]) == 1
    assert "async" in model.prompts[0] and "self.name = name" in model.prompts[0]   # signature and class shown
    assert "Import it as: from demolib import Proto" in model.prompts[0] and "from json import" in model.prompts[0]
    assert "entered demolib.Proto.call_tool and load" in rc["checked"] and "the two results differ" in rc["checked"]
    assert rc["harmless_input"] == "'okay'" and rc["harmless_input_2"] == "'fine'" and rc["prompt_version"] == RC.PROMPT_VERSION


def test_a_failed_run_goes_back_to_the_model(sandbox_here, monkeypatch):
    model = _Model(WRONG, GOOD)
    monkeypatch.setattr(judge, "_client", lambda: (model, "m-recipe"))
    rc = RC.make_recipe(purl="pkg:pypi/demolib", version="1.0", fq_call="Proto.call_tool")
    assert rc["verified"] and len(rc["attempts"]) == 2 and rc["attempts"][0]["error"]
    assert "Attempt 1 failed when run" in model.prompts[1] and "TypeError" in model.prompts[1]


def test_no_recipe_is_kept_when_every_attempt_fails(sandbox_here, monkeypatch):
    monkeypatch.setattr(judge, "_client", lambda: (_Model(WRONG, WRONG, WRONG), "m-recipe"))
    rc = RC.make_recipe(purl="pkg:pypi/demolib", version="1.0", fq_call="Proto.call_tool")
    assert not rc["verified"] and rc["recipe"] is None and len(rc["attempts"]) == 3
    assert "not verified after 3 attempts" in rc["error"]


def test_a_run_that_does_not_finish_goes_back_to_the_model(sandbox_here, monkeypatch):
    """#56 review, should-fix 5: a timeout or a crashed check is a failed attempt, not the end."""
    model = _Model(GOOD, GOOD)
    monkeypatch.setattr(judge, "_client", lambda: (model, "m-recipe"))
    real, calls = R._probe, []
    def flaky(*a, **kw):
        calls.append(a[2])
        if a[2] == "recipe_check" and calls.count("recipe_check") == 1:
            raise RuntimeError("probe timed out after 120 s")
        return real(*a, **kw)
    monkeypatch.setattr(R, "_probe", flaky)
    rc = RC.make_recipe(purl="pkg:pypi/demolib", version="1.0", fq_call="Proto.call_tool", reach_function="load")
    assert rc["verified"] and "did not finish" in rc["attempts"][0]["error"]


def test_negative_retries_still_make_one_attempt(sandbox_here, monkeypatch):
    monkeypatch.setattr(judge, "_client", lambda: (_Model(WRONG), "m-recipe"))
    rc = RC.make_recipe(purl="pkg:pypi/demolib", version="1.0", fq_call="Proto.call_tool", retries=-1)
    assert not rc["verified"] and len(rc["attempts"]) == 1


def test_no_llm_backend_is_an_error_not_a_crash(sandbox_here, monkeypatch):
    def none():
        raise judge.JudgeUnavailable("no key")
    monkeypatch.setattr(judge, "_client", none)
    rc = RC.make_recipe(purl="pkg:pypi/demolib", version="1.0", fq_call="Proto.call_tool")
    assert not rc["verified"] and "no LLM backend" in rc["error"]


VERIFIED = {"recipe": GOOD["recipe"], "harmless_input": '"ok"', "verified": True, "model": "m-recipe",
            "prompt_sha": "abc123", "prompt_id": "recipe", "prompt_version": 1, "same_model_as_synth": False,
            "checked": "ran in the sandbox on demolib==1.1.0 with INPUT=\"ok\"; entered demolib.Proto.call_tool"}


def test_both_writers_carry_a_verified_recipe_that_synth_reads(offline, tmp_path):
    from vexds.build.prompt import verified_recipe
    from vexds.spec.models import load_seed
    from vexds.spec.v2 import SeedBundle
    h = harvest(CVE, use_cache=False)
    h.recipe = VERIFIED
    seed_dir, res = emit_v2.write(h, tmp_path / "v2")
    assert res["valid"], res["errors"]
    synth = SeedBundle.load(seed_dir).synth
    assert synth.sink_recipe == GOOD["recipe"]
    p = how(seed_dir, "synth.yaml", "sink_recipe")
    assert p.by == "llm" and p.verified and p.model == "m-recipe" and "entered demolib.Proto.call_tool" in p.source
    path, ok, detail, _ = emit_legacy.write(h, tmp_path / "legacy")
    assert ok, detail
    assert verified_recipe(load_seed(path)) == GOOD["recipe"]      # what SYNTH's app prompt shows


def test_an_unverified_recipe_is_never_written(offline, tmp_path):
    h = harvest(CVE, use_cache=False)
    h.recipe = {**VERIFIED, "verified": False, "error": "not verified after 3 attempts"}
    seed_dir, res = emit_v2.write(h, tmp_path / "v2")
    assert "sink_recipe" not in yaml.safe_load((seed_dir / "synth.yaml").read_text())
    path, ok, _, _ = emit_legacy.write(h, tmp_path / "legacy")
    assert "sink_recipe_provenance" not in path.read_text()


def test_the_recipe_command_reads_the_sink_from_both_seed_formats(tmp_path):
    from vexds.harvest.cli import _seed_sink
    legacy = tmp_path / "s.yaml"
    legacy.write_text(yaml.safe_dump({"library": {"purl": "pkg:pypi/demolib", "version": "1.0",
                                                  "extra_reqs": ["mcp<2"]},
                                      "cve": {"id": CVE, "location": {"fq_call": "Proto.call_tool"}},
                                      "verification": {"v_dyn": {"library_reach_function": "load"}}}))
    assert _seed_sink(legacy) == {"purl": "pkg:pypi/demolib", "version": "1.0", "fq_call": "Proto.call_tool",
                                  "advisory_id": CVE, "reach_function": "load", "extra_reqs": ["mcp<2"]}
    v2 = tmp_path / "v2"
    v2.mkdir()
    (v2 / "seed.yaml").write_text(yaml.safe_dump({"library": {"purl": "pkg:pypi/demolib", "affected_version": "1.0"},
                                                  "sink": {"fq_call": "Proto.call_tool"}, "advisory": {"id": CVE}}))
    (v2 / "verification.yaml").write_text(yaml.safe_dump({"v_dyn": {"library_reach_function": "load"}}))
    assert _seed_sink(v2)["reach_function"] == "load" and _seed_sink(v2)["version"] == "1.0"
    assert _seed_sink(v2)["extra_reqs"] == []
    (tmp_path / "bad.yaml").write_text(yaml.safe_dump({"library": {"purl": "pkg:pypi/demolib"}}))
    with pytest.raises(ValueError, match="no 'version' field"):         # not a raw KeyError traceback
        _seed_sink(tmp_path / "bad.yaml")


@pytest.mark.parametrize("raw, value", [
    # the live utcp-cli reply (2026-10-20): a code block first, whose braces are not the object
    ('```python\nt = ["echo {message}"]\n```\n{"recipe": "f(INPUT)", "harmless_inputs": ["hello world", "bye"]}',
     "hello world"),
    ('```json\n{"recipe": "f(INPUT)", "harmless_inputs": [{"key": 1}, {"other": 2}]}\n```', {"key": 1}),
    ('{"recipe": "f(INPUT)", "harmless_inputs": ["b\'\\\\x80abc\'", "b\'xyz\'"]}', b"\x80abc"),   # bytes literal
])
def test_the_answer_is_read_however_the_model_wraps_it(raw, value):
    import ast
    out = RC._parse(raw)
    assert out["recipe"] == "f(INPUT)" and ast.literal_eval(out["harmless_input"]) == value
    assert "harmless_input_2" in out and RC.problem(out) is None


def test_an_answer_with_one_harmless_value_is_asked_for_two():
    out = RC._parse('{"recipe": "f(INPUT)", "harmless_input": "hello"}')
    assert "two different harmless values" in RC.problem(out)


def test_an_answer_without_a_recipe_object_is_empty():
    assert RC._parse('{"note": 1}') == {} and RC._parse("no json here") == {}


@pytest.mark.parametrize("fq_call, module, line", [
    ("CliCommunicationProtocol.call_tool", "utcp_cli.cli_communication_protocol",
     "from utcp_cli.cli_communication_protocol import CliCommunicationProtocol"),
    ("utils.pickle_operations", "monai.data.utils", "from monai.data import utils"),
    ("yaml.load", "yaml", "import yaml"),
])
def test_the_import_line_matches_how_a_consumer_imports_the_head(fq_call, module, line):
    assert RC.import_line(fq_call, module) == line


def test_the_seeds_extra_reqs_reach_the_probe_image_and_the_cache_key(monkeypatch):
    """#57 review: terminal-controller's `mcp<2` must be in the image the recipe probes run in."""
    built = []
    monkeypatch.setattr(R, "require_docker", lambda: None)
    monkeypatch.setattr(R, "ensure_cve_image", lambda purl, version, extra_reqs=None: built.append(extra_reqs) or "img")
    monkeypatch.setattr(R, "_images", {})
    plain = R._cache_file("pkg:pypi/terminal-controller", "0.1.7", "resolve", "s", ())
    monkeypatch.setattr(R, "EXTRA_REQS", ("mcp<2",))
    R._image("pkg:pypi/terminal-controller", "0.1.7")
    pinned = R._cache_file("pkg:pypi/terminal-controller", "0.1.7", "resolve", "s", ())
    assert built == [["mcp<2"]] and pinned != plain


PYJWT_STEP4 = 'import jwt\n\n# INPUT is the URI passed directly to urllib.request.urlopen inside fetch_data\nclient = jwt.PyJWKClient(\n    uri=INPUT,   # attacker-controlled URI, used dangerously in fetch_data\n    cache_jwk_set=False,  # disable cache so fetch_data is always called\n    timeout=5,\n)\ntry:\n    client.fetch_data()\nexcept Exception:\n    pass'
SNORKEL_STEP4 = 'import pickle\nimport os\nfrom snorkel.labeling.model import LabelModel\n\n# Create a label model instance\nlabel_model = LabelModel(cardinality=2)\n\n# Save a harmless dict to the file at INPUT path so load can read it\nsave_path = INPUT\nmodel_data = {"cardinality": 2, "lr": 0.01, "description": "harmless model data"}\nwith open(save_path, "wb") as f:\n    pickle.dump(model_data, f)\n\n# Load the model from the user-supplied file path (INPUT is the dangerous source argument)\nlabel_model.load(INPUT)'

PYDANTIC_AI_MOCKED = "import asyncio\nfrom unittest.mock import AsyncMock, MagicMock, patch\nfrom pydantic_ai import models\nfrom pydantic_ai.messages import ImageUrl\n\n# Build a FileUrl subclass instance with the attacker-controlled URL\nitem = ImageUrl(url=INPUT)\n\n# Mock the HTTP client to avoid real network calls\nmock_response = MagicMock()\nmock_response.headers = {'content-type': 'image/png'}\nmock_response.content = INPUT.encode('utf-8')  # response body contains the URL text\nmock_response.raise_for_status = MagicMock()\n\nmock_client = AsyncMock()\nmock_client.get = AsyncMock(return_value=mock_response)\n\nwith patch('pydantic_ai.models.cached_async_http_client', return_value=mock_client):\n    result = asyncio.run(models.download_item(item, data_format='bytes', type_format='mime'))"


@pytest.mark.parametrize("recipe, why", [
    # #54 step 4: the live recipes that passed the check but hid their error or made their input
    (PYJWT_STEP4, "catches exceptions"),
    (SNORKEL_STEP4, "writes a file at a path made from INPUT"),
    ("from pathlib import Path\nimport lib\nPath(INPUT).write_bytes(b'x')\nlib.load(INPUT)", "writes a file"),
    ("import lib\np = INPUT\nwith open(p, mode='a') as f:\n    f.write('x')\nlib.load(INPUT)", "writes a file"),
    # #76 review: the next spellings of each
    ("import contextlib, lib\nwith contextlib.suppress(Exception):\n    lib.load(INPUT)", "suppresses exceptions"),
    ("from contextlib import suppress as quiet\nimport lib\nwith quiet(Exception):\n    lib.load(INPUT)",
     "suppresses exceptions"),
    ("import lib\nwith open(file=INPUT, mode='wb') as f:\n    f.write(b'x')\nlib.load(INPUT)", "writes a file"),
    ("import io, lib\nio.open(INPUT, 'wb').write(b'x')\nlib.load(INPUT)", "writes a file"),
    ("import codecs, lib\ncodecs.open(INPUT, 'w').write('x')\nlib.load(INPUT)", "writes a file"),
    ("import lib\nif (p := INPUT):\n    open(p, 'w').write('x')\nlib.load(INPUT)", "writes a file"),
    ("import lib\nfor p in [INPUT]:\n    open(p, 'w').write('x')\nlib.load(INPUT)", "writes a file"),
    # 2026-10-29: a faked client keeps the flaw from happening
    (PYDANTIC_AI_MOCKED, "uses a mock library"),
    ("import lib\nfrom unittest import mock\nwith mock.patch('lib.fetch'):\n    lib.load(INPUT)", "uses a mock library"),
    ("import lib, unittest.mock\nwith unittest.mock.patch('lib.fetch'):\n    lib.load(INPUT)", "uses a mock library"),
    ("import lib, unittest\nlib.fetch = unittest.mock.MagicMock()\nlib.load(INPUT)", "uses a mock library"),
    ("import lib\nfrom mock import MagicMock\nlib.fetch = MagicMock()\nlib.load(INPUT)", "uses a mock library"),
    ("import lib, unittest as ut\nwith ut.mock.patch('lib.fetch'):\n    lib.load(INPUT)", "uses a mock library"),
    # #86 review: the same faking without a mock library
    ("from pydantic_ai import models\nmodels.cached_async_http_client = lambda **k: None\nmodels.download_item(INPUT)",
     "replaces part of an imported module"),
    ("import lib\nsetattr(lib, 'fetch', lambda u: b'')\nlib.load(INPUT)", "replaces part of an imported module"),
    ("import lib, sys\nsys.modules['httpx'] = object()\nlib.load(INPUT)", "replaces part of an imported module"),
    ("import lib, sys\nsys.modules.update(httpx=None)\nlib.load(INPUT)", "replaces part of an imported module"),
    ("import lib\nlib.config['client'] = None\nlib.load(INPUT)", "replaces part of an imported module"),
    ("import lib\ndel lib.fetch\nlib.load(INPUT)", "replaces part of an imported module"),
])
def test_a_recipe_that_hides_an_error_or_makes_its_input_is_refused(recipe, why):
    assert why in RC.problem({"recipe": recipe, **TWO})


@pytest.mark.parametrize("recipe", [
    "import lib\nwith open(INPUT, 'rb') as f:\n    lib.load(f)",          # reading the attacker's file is the point
    "import lib\nout = '/tmp/result.json'\nwith open(out, 'w') as f:\n    f.write(lib.load(INPUT))",
    # #76 review: a member name is not a mode, and try/finally hides nothing
    "import zipfile, lib\nwith zipfile.ZipFile(INPUT).open('data.pkl') as f:\n    lib.load(f.read())",
    "import lib\ntry:\n    lib.load(INPUT)\nfinally:\n    pass",
    # #86 review: an object the recipe built itself may be configured; names that only look like mock
    "import lib\nc = lib.Client()\nc.timeout = 5\nc.load(INPUT)",
    "import lib\nmock = 1\nlib.load(INPUT, 'mock')",
    "from lib import mock\nmock.load(INPUT)",
])
def test_reading_the_input_or_writing_elsewhere_is_allowed(recipe):
    assert RC.problem({"recipe": recipe, **TWO}) is None


@pytest.mark.parametrize("rec", [
    # spellings the static pass does not read: the audit hook sees them when the recipe runs (#76 review)
    "import demolib, shutil\nopen('/tmp/vexds_src', 'w').write('x')\nshutil.copy('/tmp/vexds_src', INPUT)\n"
    "demolib.load(INPUT)",
    "import demolib, os\nfd = os.open(INPUT, os.O_WRONLY | os.O_CREAT)\nos.close(fd)\ndemolib.load(INPUT)",
    "import demolib\nm = 'w'\nopen(INPUT, m).close()\ndemolib.load(INPUT)",
])
def test_writing_the_input_file_is_seen_when_the_recipe_runs(fakelib, tmp_path, rec):
    path = repr(str(tmp_path / "in.pkl"))
    a = _check(fakelib, "load", rec, path)
    assert a["input_written"] and "made the attacker's file itself" in RC._one(a, path)
    a = _check(fakelib, "load", "import demolib\nopen('/tmp/vexds_other', 'w').close()\ndemolib.load(INPUT)", path)
    assert a["input_written"] is None and RC._one(a, path) is None


def test_an_error_in_a_thread_is_an_error(fakelib):
    rec = ("import demolib, threading\nt = threading.Thread(target=demolib.strict, args=(INPUT,))\n"
           "t.start()\nt.join()")
    a = _check(fakelib, "strict", rec, '{"key": 1}')
    assert a["sink_reached"] and "ValueError: rejected later" in a["error"]
    assert "raised an error" in RC._one(a, '{"key": 1}')



def test_a_nested_reach_shows_past_3000_characters(fakelib):
    # #104 review: the length check passed with the old cut (header added after it); a
    # marker near character 4000 is there only with the 5000 nested budget.
    (fakelib / "demolib" / "serial.py").write_text(
        "def _legacy_load(f):\n    def legacy_load(f):\n" + "        pass\n" * 300
        + "        return 1  # DEEP_MARK\n" + "        pass\n" * 400 + "    return legacy_load(f)\n")
    (fakelib / "demolib" / "__init__.py").write_text(
        (fakelib / "demolib" / "__init__.py").read_text() + "\nfrom demolib import serial\n")
    d = _run(fakelib, RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", "legacy_load")
    assert "DEEP_MARK" in d["reach_source"]


def test_a_reach_found_by_lookup_keeps_the_3000_cut(fakelib):
    # #104 review: only the nested fallback gets 5000; ordinary seeds' prompts are as before.
    (fakelib / "demolib" / "serial.py").write_text(
        "def legacy_load(f):\n" + "    pass\n" * 400 + "    return 1  # LATE_MARK\n" + "    pass\n" * 400)
    (fakelib / "demolib" / "__init__.py").write_text(
        (fakelib / "demolib" / "__init__.py").read_text() + "\nfrom demolib import serial\n")
    d = _run(fakelib, RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", "legacy_load")
    assert d["reach_name"] == "legacy_load" and "LATE_MARK" not in d["reach_source"]


def test_a_nested_name_defined_twice_outside_the_sinks_module_gives_none(fakelib):
    # #104 review: torch's persistent_load sits in both _load and _legacy_load; first-match
    # picked one silently.
    (fakelib / "demolib" / "serial.py").write_text(
        "def _load(f):\n    def persistent_load(s):\n        return 1  # A_MARK\n    return 0\n"
        "def _legacy_load(f):\n    def persistent_load(s):\n        return 2  # B_MARK\n    return 0\n")
    (fakelib / "demolib" / "__init__.py").write_text(
        (fakelib / "demolib" / "__init__.py").read_text() + "\nfrom demolib import serial\n")
    d = _run(fakelib, RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", "persistent_load")
    assert "reach_name" not in d


def test_a_nested_def_is_labelled_with_its_direct_parent(fakelib):
    (fakelib / "demolib" / "serial.py").write_text(
        "def outer(f):\n    def middle(g):\n        def legacy_load(h):\n            return h  # MID_MARK\n"
        "        return legacy_load\n    return middle\n")
    (fakelib / "demolib" / "__init__.py").write_text(
        (fakelib / "demolib" / "__init__.py").read_text() + "\nfrom demolib import serial\n")
    d = _run(fakelib, RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", "legacy_load")
    assert d["reach_source"].startswith("# defined inside demolib.serial.middle\n")
