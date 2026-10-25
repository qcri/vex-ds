"""The verified sink_recipe (#54): the check, the source probe, the retry loop
and both writers. The probe scripts run here on a fake package instead of in
the per-CVE container; the model is a stub."""

import base64
import json
import subprocess
import sys
from types import SimpleNamespace as NS

import pytest
import yaml

from tests.unit.test_harvest import CVE, offline  # noqa: F401 -- the fixture
from vexds.harvest import emit_legacy, emit_v2, judge, recipe as RC, resolve as R
from vexds.harvest.facts import harvest

FAKE = '''import pickle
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


@pytest.mark.parametrize("qual, rec, harmless, reach, passes", [
    ("load", "import demolib\ndemolib.load(INPUT)", '"hello"', "", True),
    ("aload", "import asyncio, demolib\nasyncio.run(demolib.aload(INPUT))", '"hi"', "", True),
    ("Proto.call_tool", "import asyncio, demolib\np = demolib.Proto('x')\n"
     "asyncio.run(p.call_tool(None, 't', {'cmd': INPUT}, None))", '"ok"', "load", True),
    # the call re-implemented instead of going through the library
    ("load", "import pickle\npickle.loads(INPUT) if isinstance(INPUT, bytes) else INPUT", '"hello"', "", False),
    ("strict", "import demolib\ndemolib.strict(INPUT.upper())", '{"k": 1}', "", False),   # error before
    ("strict", "import demolib\ndemolib.strict(INPUT)", '{"k": 1}', "", True),             # error after
    ("Proto.call_tool", "import demolib\np = demolib.Proto('x')", '"ok"', "load", False),   # never called
])
def test_the_check_passes_only_when_the_library_function_runs(fakelib, qual, rec, harmless, reach, passes):
    assert (RC.verdict(_check(fakelib, qual, rec, harmless, reach)) is None) is passes


@pytest.mark.parametrize("template, passes", [
    ("echo UTCP_ARG_message_UTCP_END", True),     # the library's own placeholder: the input gets through
    ("echo {message}", False),                    # #57 review (utcp-cli): entered, but the input is dropped
])
def test_the_check_follows_the_input_not_only_the_call(fakelib, template, passes):
    rec = f"import demolib\ndemolib.run_cmd({template!r}, {{'message': INPUT}})"
    chk = _check(fakelib, "run_cmd", rec, '"hello world"', "substitute")
    assert chk["sink_reached"] and chk["reach_reached"] and chk["input_reached"]
    assert chk["input_returned"] is passes
    assert (RC.verdict(chk) is None) is passes
    if not passes:
        assert "dropped on the way" in RC.verdict(chk)


def test_bytes_input_is_followed_too(fakelib):
    chk = _check(fakelib, "load", "import demolib\ndemolib.load(INPUT)", "b'hello bytes'")
    assert chk["input_reached"] is True and RC.verdict(chk) is None


def test_an_input_that_never_reaches_the_function_fails(fakelib):
    chk = _check(fakelib, "load", "import demolib\ndemolib.load('fixed text')\n_ = INPUT", '"hello world"')
    assert chk["sink_reached"] and chk["input_reached"] is False
    assert "never reached its arguments" in RC.verdict(chk)


def test_the_source_probe_goes_one_level_deeper(fakelib):
    """utcp-cli: the placeholder form lives in the function the sink calls, not in the sink."""
    d = _run(fakelib, RC._SOURCE, "demolib", "run_cmd", "6000", "2500", "6000", "substitute")
    assert d["reach_name"] == "substitute" and "UTCP_ARG_" in d["reach_source"]
    d = _run(fakelib, RC._SOURCE, "demolib", "Proto.call_tool", "6000", "2500", "6000", "")
    assert "def load" in d["callees"]["load"]                     # a direct callee, no reach named
    prompt = RC._user("demolib", "run_cmd", {**d, "reach_name": "substitute",
                      "reach_source": "def substitute(t, a): ...UTCP_ARG_..."}, None, [])
    assert "Source of substitute, a library function it calls" in prompt and "UTCP_ARG_" in prompt


def test_the_source_probe_reads_the_signature_and_the_class(fakelib):
    d = _run(fakelib, RC._SOURCE, "demolib", "Proto.call_tool", "6000", "2500")
    assert d["ok"] and d["is_coroutine"] and d["signature"] == "(self, caller, tool, args, template)"
    assert d["owner_class"] == "Proto" and "self.name = name" in d["owner_init_source"]
    assert d["imports"] == ["import pickle", "from json import (dumps,", "                  loads)"]   # where types come from
    assert _run(fakelib, RC._SOURCE, "demolib", "nope", "6000", "2500") == {"ok": False, "why": "name not found"}


@pytest.mark.parametrize("out, why", [
    ({}, "no recipe"),
    ({"recipe": "x = 1", "harmless_input": '"a"'}, "does not use INPUT"),
    ({"recipe": "f(INPUT", "harmless_input": '"a"'}, "not valid Python"),
    ({"recipe": "f(INPUT)", "harmless_input": "open('/etc/passwd')"}, "not a Python literal"),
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
                  "asyncio.run(p.call_tool(None, 't', {'cmd': INPUT}, None))", "harmless_input": '"ok"'}
WRONG = {"recipe": "import asyncio, demolib\nasyncio.run(demolib.Proto('x').call_tool(INPUT))",
         "harmless_input": '"ok"'}


def test_a_recipe_that_reaches_the_sink_is_verified(sandbox_here, monkeypatch):
    model = _Model(GOOD)
    monkeypatch.setattr(judge, "_client", lambda: (model, "m-recipe"))
    rc = RC.make_recipe(purl="pkg:pypi/demolib", version="1.0", fq_call="Proto.call_tool", reach_function="load")
    assert rc["verified"] and rc["recipe"] == GOOD["recipe"] and len(rc["attempts"]) == 1
    assert "async" in model.prompts[0] and "self.name = name" in model.prompts[0]   # signature and class shown
    assert "Import it as: from demolib import Proto" in model.prompts[0] and "from json import" in model.prompts[0]
    assert "entered demolib.Proto.call_tool and load" in rc["checked"]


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


def test_no_llm_backend_is_an_error_not_a_crash(sandbox_here, monkeypatch):
    def none():
        raise judge.JudgeUnavailable("no key")
    monkeypatch.setattr(judge, "_client", none)
    rc = RC.make_recipe(purl="pkg:pypi/demolib", version="1.0", fq_call="Proto.call_tool")
    assert not rc["verified"] and "no LLM backend" in rc["error"]


VERIFIED = {"recipe": GOOD["recipe"], "harmless_input": '"ok"', "verified": True, "model": "m-recipe",
            "prompt_sha": "abc123", "prompt_id": "recipe", "version": 1, "same_model_as_synth": False,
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
    p = synth.provenance["sink_recipe"]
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
    legacy.write_text(yaml.safe_dump({"library": {"purl": "pkg:pypi/demolib", "version": "1.0"},
                                      "cve": {"id": CVE, "location": {"fq_call": "Proto.call_tool"}},
                                      "verification": {"v_dyn": {"library_reach_function": "load"}}}))
    assert _seed_sink(legacy) == {"purl": "pkg:pypi/demolib", "version": "1.0", "fq_call": "Proto.call_tool",
                                  "advisory_id": CVE, "reach_function": "load"}
    v2 = tmp_path / "v2"
    v2.mkdir()
    (v2 / "seed.yaml").write_text(yaml.safe_dump({"library": {"purl": "pkg:pypi/demolib", "affected_version": "1.0"},
                                                  "sink": {"fq_call": "Proto.call_tool"}, "advisory": {"id": CVE}}))
    (v2 / "verification.yaml").write_text(yaml.safe_dump({"v_dyn": {"library_reach_function": "load"}}))
    assert _seed_sink(v2)["reach_function"] == "load" and _seed_sink(v2)["version"] == "1.0"


@pytest.mark.parametrize("raw, value", [
    # the live utcp-cli reply (2026-10-20): a code block first, whose braces are not the object
    ('```python\nt = ["echo {message}"]\n```\n{"recipe": "f(INPUT)", "harmless_input": "hello world"}', "hello world"),
    ('```json\n{"recipe": "f(INPUT)", "harmless_input": {"k": 1}}\n```', {"k": 1}),
    ('{"recipe": "f(INPUT)", "harmless_input": "b\'\\\\x80abc\'"}', b"\x80abc"),   # bytes as a Python literal
    ('{"recipe": "f(INPUT)", "harmless_input": 42}', 42),
])
def test_the_answer_is_read_however_the_model_wraps_it(raw, value):
    import ast
    out = RC._parse(raw)
    assert out["recipe"] == "f(INPUT)" and ast.literal_eval(out["harmless_input"]) == value
    assert RC.problem(out) is None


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
