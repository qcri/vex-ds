"""VCCA takes its constant from the parent's benign run (D5, wiki/concepts/mutation-vcca.md).

The value the harmless request delivered to the sink (`benign_sink_args`) replaces
the attacker's input, as a literal. No value, a value that is not a plain literal,
or a file path makes the mutation refuse, with the reason.
"""

from __future__ import annotations

from vdyn_fakes import run_obs, v_dyn as fake_v_dyn

from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.build.mutate import MutationContext, _apply_constant_arg, apply_mutation
from vexds.build.run import parent_sink_calls
from vexds.spec.models import MutationSpec, VexJustification, VulnLocation, load_seed

REPO = Path(__file__).resolve().parents[2]
PAPER = REPO / "datasets" / "paper10-direct"
VCCA = VexJustification.vulnerable_code_cannot_be_controlled_by_adversary

YAML = VulnLocation(module="yaml", symbol="load", fq_call="yaml.load")
BANKS = VulnLocation(module="banks", symbol="text", fq_call="Prompt.text")


def _arg(name, repr_, literal=True):
    return {"name": name, "repr": repr_, "literal": literal}


def _mutate(src, loc, calls):
    ctx = MutationContext(sink_calls=calls)
    out, n = _apply_constant_arg(src, loc, ctx)
    return out, n, ctx.benign_values


def test_the_constant_is_the_parents_benign_value():
    src = "import yaml\ndef h(body):\n    return yaml.load(body, Loader=yaml.Loader)\n"
    calls = [{"qualname": "load", "args": [_arg("stream", "'a: 1'"),
                                           _arg("Loader", "<class 'yaml.loader.Loader'>", False)]}]
    out, n, used = _mutate(src, YAML, calls)
    assert n == 1 and "yaml.load('a: 1', Loader=yaml.Loader)" in out
    assert used == [{"argument": 0, "value": "'a: 1'", "call": "load", "source": "parent benign run"}]


def test_a_fluent_constructor_takes_the_constructors_recorded_value():
    src = "from banks import Prompt\ndef h(body):\n    return Prompt(body).text()\n"
    calls = [{"qualname": "Prompt.__init__", "args": [_arg("text", "'Hello {{ name }}'")]},
             {"qualname": "Prompt.text", "args": [_arg("data", "None")]}]
    out, _, used = _mutate(src, BANKS, calls)
    assert "Prompt('Hello {{ name }}').text()" in out
    assert used[0]["call"] == "Prompt.__init__"


def test_a_keyword_takes_the_value_recorded_under_its_name():
    src = "from banks import Prompt\ndef h(user_input):\n    return Prompt(text=user_input).text()\n"
    calls = [{"qualname": "Prompt.__init__", "args": [_arg("text", "'Hi'")]}]
    out, _, _ = _mutate(src, BANKS, calls)
    assert "Prompt(text='Hi').text()" in out


UTCP = VulnLocation(module="utcp_cli.cli_communication_protocol", symbol="call_tool",
                    fq_call="CliCommunicationProtocol.call_tool")
UTCP_APP = """import asyncio
from utcp_cli.cli_communication_protocol import CliCommunicationProtocol

def h(body):
    template = make_template("echo UTCP_ARG_message_UTCP_END")
    proto = CliCommunicationProtocol()
    return asyncio.run(proto.call_tool(caller=None, tool_name="echo",
                                       tool_args={"message": body}, tool_call_template=template))
"""


def _vcca_spec(src, fq_call):
    from vexds.spec.models import VSpecSpec
    from vexds.verify.spec import v_spec
    return v_spec(src, VSpecSpec(affected_must_contain_call_to=fq_call),
                  expect_present=False, justification=VCCA)


def test_taint_inside_a_keyword_container_takes_the_recorded_value():
    """`tool_args={"message": body}` carries the request inside a dict: it takes the
    value the harmless run recorded under `tool_args`, and V_spec reads the same
    keyword (utcp-cli with the #56 recipe, 2026-10-22)."""
    calls = [{"qualname": "CliCommunicationProtocol.call_tool",
              "args": [_arg("tool_args", "{'message': 'hello'}")]}]
    out, n, _ = _mutate(UTCP_APP, UTCP, calls)
    assert n == 1 and "tool_args={'message': 'hello'}" in out
    assert "tool_call_template=template" in out and 'tool_name="echo"' in out   # config kept
    assert _vcca_spec(out, UTCP.fq_call).ok
    assert not _vcca_spec(UTCP_APP, UTCP.fq_call).ok           # the parent still passes taint


@pytest.mark.parametrize("value", ["req.data", "req.get_data()", "body.decode('utf-8')"])
def test_taint_read_through_an_attribute_or_call_is_replaced(value):
    src = f"import yaml\ndef h(req, body):\n    return yaml.load(stream={value}, Loader=yaml.Loader)\n"
    calls = [{"qualname": "load", "args": [_arg("stream", "'a: 1'")]}]
    out, n, _ = _mutate(src, YAML, calls)
    assert n == 1 and "yaml.load(stream='a: 1', Loader=yaml.Loader)" in out
    assert _vcca_spec(out, "yaml.load").ok and not _vcca_spec(src, "yaml.load").ok


def test_self_is_not_request_data():
    src = ("import yaml\nclass A:\n    def h(self, body):\n"
           "        return yaml.load(body, Loader=self.loader)\n")
    calls = [{"qualname": "load", "args": [_arg("stream", "'a: 1'")]}]
    out, _, _ = _mutate(src, YAML, calls)
    assert "yaml.load('a: 1', Loader=self.loader)" in out
    assert _vcca_spec(out, "yaml.load").ok


def test_a_container_constant_passes_v_spec():
    """monai's harmless value is a dict of bytes: a constant, so V_spec accepts it;
    a dict that still holds a variable does not pass."""
    loc = VulnLocation(module="monai.data.utils", symbol="pickle_operations",
                       fq_call="utils.pickle_operations")
    src = ("from monai.data import utils\ndef h(data):\n    return utils.pickle_operations("
           "{'sample_transforms': data}, key='_transforms', is_encode=False)\n")
    calls = [{"qualname": "pickle_operations",
              "args": [_arg("data", "{'sample_transforms': b'\\x80\\x04N.'}")]}]
    out, n, _ = _mutate(src, loc, calls)
    assert n == 1 and "{'sample_transforms': b'\\x80\\x04N.'}" in out
    assert _vcca_spec(out, loc.fq_call).ok and not _vcca_spec(src, loc.fq_call).ok
    for const in ("[1, -2.5, 'a' 'b']", "(None, True)", "{b'k': (1,)}"):
        assert _vcca_spec(f"from monai.data import utils\nutils.pickle_operations({const})\n",
                          loc.fq_call).ok, const
    for not_const in ("[x]", "{**x}", "(*x,)", "f'{x}'"):
        assert not _vcca_spec(f"from monai.data import utils\nutils.pickle_operations({not_const})\n",
                              loc.fq_call).ok, not_const


def test_a_mutant_identical_to_its_parent_is_refused():
    """The sink already takes the very value the harmless run recorded: nothing
    changes, so it is refused, not counted (#57 review, point 4)."""
    src = "import yaml\ndef h(body):\n    return yaml.load('a: 1')\n"
    calls = [{"qualname": "load", "args": [_arg("stream", "'a: 1'")]}]
    with pytest.raises(ValueError, match="identical to its parent"):
        _mutate(src, YAML, calls)


@pytest.mark.parametrize("app,loc,qual,arg,expected", [
    ("from banks import Prompt\ndef h(body):\n    p = Prompt(body)\n    return p.text()\n",
     BANKS, "Prompt.__init__", _arg("text", "'Hello {{ name }}'"), "p = Prompt('Hello {{ name }}')"),
    ("from ai_prompter import Prompter\ndef h(body):\n    p = Prompter(template_text=body)\n"
     "    return p.render()\n",
     VulnLocation(module="ai_prompter", symbol="render", fq_call="Prompter.render"),
     "Prompter.__init__", _arg("template_text", "'Hi'"), "p = Prompter(template_text='Hi')"),
])
def test_a_sink_called_on_a_variable_takes_its_constructors_value(app, loc, qual, arg, expected):
    """`p = Prompter(template_text=body)` then `p.render()` (banks, ai-prompter):
    the request enters at the constructor, on another line; its arguments take the
    recorded values, and V_spec checks them (it passed the parent before)."""
    out, n, used = _mutate(app, loc, [{"qualname": qual, "args": [arg]}])
    assert n == 1 and expected in out and used[0]["call"] == qual
    assert _vcca_spec(out, loc.fq_call).ok
    assert not _vcca_spec(app, loc.fq_call).ok


@pytest.mark.parametrize("calls,why", [
    ([], "recorded no value"),
    ([{"qualname": "load", "args": [_arg("stream", "<_io.BytesIO object>", False)]}], "not a plain literal"),
    ([{"qualname": "load", "args": [_arg("stream", "'/tmp/tmpab12/tables.pkl'")]}], "file path"),
])
def test_without_a_usable_benign_value_the_mutation_refuses(calls, why):
    src = "import yaml\ndef h(body):\n    return yaml.load(body)\n"
    with pytest.raises(NotImplementedError, match=why):
        _mutate(src, YAML, calls)


def test_without_a_record_the_old_constant_stays_for_direct_callers():
    src = "import yaml\ndef h(body):\n    return yaml.load(body)\n"
    out, n = _apply_constant_arg(src, YAML)
    assert n == 1 and 'yaml.load(b"")' in out


@pytest.mark.skipif(not PAPER.exists(), reason="paper10-direct is not in this checkout")
def test_the_terminal_controller_paper_app_gets_its_benign_command():
    seed = load_seed(PAPER / "spec/seeds/terminal-controller-cve-2025-61492")
    app = (PAPER / "terminal-controller-cve-2025-61492/synth/code/app.py").read_text()
    spec = MutationSpec(id="vcca_benign", description="the benign command", target_justification=VCCA)
    calls = [{"qualname": "execute_command", "args": [_arg("command", "'pwd'"), _arg("timeout", "30")]}]
    mut = apply_mutation(app, spec, seed, sink_calls=calls)
    assert "execute_command('pwd')" in mut.new_source and "execute_command(body)" not in mut.new_source
    assert mut.benign_values == [{"argument": 0, "value": "'pwd'", "call": "execute_command",
                                  "source": "parent benign run"}]


# ---- a sink that takes a file path: the chain trace keeps the path, not the file ----




def test_a_path_sink_without_a_saved_file_refuses():
    src = "import yaml\ndef h(path):\n    return yaml.load(path)\n"
    calls = [{"qualname": "load", "args": [_arg("stream", "'/tmp/tmpx1.pkl'")]}]
    with pytest.raises(NotImplementedError, match="no file to ship"):
        _mutate(src, YAML, calls)


@pytest.mark.parametrize("call", ["yaml.load(*parts)", "yaml.load(**opts)"])
def test_a_starred_tainted_argument_is_refused(call):
    src = f"import yaml\ndef h(parts, opts):\n    return {call}\n"
    calls = [{"qualname": "load", "args": [_arg("stream", "'a: 1'")]}]
    with pytest.raises(NotImplementedError, match="maps to no single recorded parameter"):
        _mutate(src, YAML, calls)


@pytest.mark.parametrize("value,refused", [
    ("'/status'", False), ("'/api/v1/run'", False), ("'/tmp/tmpab12/tables.pkl'", True),
    ("b'/var/data/model.pkl'", True)])
def test_only_a_filesystem_path_counts_as_a_file(value, refused):
    src = "import yaml\ndef h(body):\n    return yaml.load(body)\n"
    calls = [{"qualname": "load", "args": [_arg("stream", value)]}]
    if refused:
        with pytest.raises(NotImplementedError, match="file path"):
            _mutate(src, YAML, calls)
    else:
        out, n, _ = _mutate(src, YAML, calls)
        assert n == 1 and f"yaml.load({value})" in out


# ---- P8 (#126 item 7): a loopback URL the PoC serves is no constant ----

FSSPEC = VulnLocation(module="fsspec", symbol="filesystem", fq_call="fsspec.filesystem")
#: titiler-multidim's shape: the request's URL rides a `**` dict entry.
TITILER_APP = '''import fsspec

def get_filesystem(src_path: str, protocol: str, anon: bool = True):
    if protocol == "reference":
        reference_args = {"fo": src_path, "remote_options": {"anon": anon}}
        return fsspec.filesystem("reference", **reference_args).get_mapper("")
    return None
'''
URL = "http://127.0.0.1:9876/reference.json"


def _titiler_calls():
    storage = _arg("storage_options", repr({"fo": URL, "remote_options": {"anon": True}}))
    return [{"qualname": "filesystem", "args": [_arg("protocol", "'reference'"), storage]}]


def test_a_loopback_url_is_refused():
    """titiler-multidim: the harmless run passed `fo=<the PoC's own URL>`, whose content the
    PoC serves: no constant."""
    with pytest.raises(NotImplementedError, match=r"URL on the run's own machine .*the PoC serves"):
        _apply_constant_arg(TITILER_APP, FSSPEC, MutationContext(sink_calls=_titiler_calls()))


def test_parent_sink_calls_are_api_cs_calls_in_the_harmless_run():
    """Args(P, x_h, api_c) as the VCCA mutator reads it: under the seed's fq_call, each
    argument with its repr and whether the repr reads back as a literal."""
    harmless = run_obs("x_h", args={
        "yaml.load": {"role": "entry", "capped": False, "calls": [
            {"t": 1, "args": {"stream": "'a: 1'", "Loader": "<class 'yaml.loader.Loader'>"}}]},
        "load_inner": {"role": "root_cause", "capped": False, "calls": [{"t": 2, "args": {"x": "1"}}]}})
    v = SimpleNamespace(v_dyn=fake_v_dyn(x_h=harmless))
    assert parent_sink_calls(v, "yaml.load") == [{"qualname": "yaml.load", "args": [
        {"name": "stream", "repr": "'a: 1'", "literal": True},
        {"name": "Loader", "repr": "<class 'yaml.loader.Loader'>", "literal": False}]}]
    assert parent_sink_calls(SimpleNamespace(v_dyn=fake_v_dyn()), "yaml.load") == []


@pytest.mark.parametrize("url", ["http://localhost:8000/a.json", "https://[::1]/a", "http://127.8.0.1/a"])
def test_every_loopback_host_counts(url):
    src = "import yaml\ndef h(url):\n    return yaml.load(url)\n"
    with pytest.raises(NotImplementedError, match="own machine"):
        _mutate(src, YAML, [{"qualname": "load", "args": [_arg("stream", repr(url))]}])


@pytest.mark.parametrize("url", ["https://example.com/.well-known/jwks.json", "http://10.0.0.5/x",
                                 "ftp://127.0.0.1/x", "127.0.0.1/reference.json"])
def test_a_url_on_another_host_stays_the_constant(url):
    """pyjwt's SSRF sink: the URL itself is the input, and a URL on another host is
    no file the PoC serves. It is kept as today."""
    src = "import yaml\ndef h(url):\n    return yaml.load(url)\n"
    out, n, used = _mutate(src, YAML, [{"qualname": "load", "args": [_arg("stream", repr(url))]}])
    assert n == 1 and f"yaml.load({url!r})" in out and "source_url" not in used[0]





def test_a_shortened_repr_is_never_a_literal():
    """`'aaa...'` and a list ending in `...` read back as literals of another value: the
    tracer marks the argument shortened, and VCCA takes no constant from it (#188's rule)."""
    harmless = run_obs("x_h", args={"yaml.load": {"role": "entry", "capped": False, "calls": [
        {"t": 1, "args": {"stream": "'aaaa...zzzz'", "n": "[1, 2, ...]"}, "short": ["stream", "n"]}]}})
    (call,) = parent_sink_calls(SimpleNamespace(v_dyn=fake_v_dyn(x_h=harmless)), "yaml.load")
    assert [a["literal"] for a in call["args"]] == [False, False]
    with pytest.raises(NotImplementedError, match="not a plain literal"):
        _mutate("import yaml\ndef h(body):\n    return yaml.load(body)\n", YAML, [call])
