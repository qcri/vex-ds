"""VCCA takes its constant from the parent's harmless run (D5, wiki/concepts/mutation-vcca.md).

The value the harmless request delivered to the consumer call c_P (api_c, or the wrapper
M.f when transitive; decision page 12-22) replaces the attacker's input, as a literal. A
file path or a loopback URL is shipped as the copy the tracer saved (D6/P8). No value, a
value that is not a plain literal, or a path or loopback URL with no copy makes the
mutation refuse, with the reason.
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


# ---- D6: c_P takes a file path: the mutant ships the parent's harmless-run file ----

PKL = b"\x80\x04benign"
SAVED = "_vexds_arg_" + "0123456789abcdef" + "0" * 48 + ".pkl"
FILE_REC = {"saved_as": SAVED, "size": len(PKL), "sha256": "0123456789abcdef" + "0" * 48, "ext": ".pkl"}


@pytest.mark.skipif(not PAPER.exists(), reason="paper10-direct is not in this checkout")
def test_the_monai_paper_app_ships_the_parents_benign_file():
    # The committed monai app was built for the file-path sink algo_from_pickle; the
    # seed spec moved to pickle_operations on 2026-10-19 (#34). D6 is checked on that
    # real app with the sink it was built for, until the seed is rebuilt.
    data = load_seed(PAPER / "spec/seeds/monai-cve-2025-58757").model_dump()
    data["cve"]["location"].update(module="monai.auto3dseg.utils", symbol="utils.algo_from_pickle",
                                   fq_call="utils.algo_from_pickle")
    seed = type(load_seed(PAPER / "spec/seeds/monai-cve-2025-58757")).model_validate(data)
    app = (PAPER / "monai-cve-2025-58757/synth/code/app.py").read_text()
    spec = MutationSpec(id="vcca_file", description="a shipped benign file", target_justification=VCCA)
    calls = [{"qualname": "algo_from_pickle",
              "args": [_arg("pkl_filename", "'/tmp/tmpx1.pkl'") | {"file": FILE_REC}]}]
    mut = apply_mutation(app, spec, seed, sink_calls=calls, sink_files={SAVED: PKL})
    name = "data_0123456789ab.pkl"
    assert f"algo_from_pickle({name!r})" in mut.new_source
    assert mut.file_overrides == {name: PKL}
    assert mut.benign_values[0]["file_sha256"] == FILE_REC["sha256"]


#: Words that name a form or the label (NAT's leak scan, nat3/images.py FORM_TOKENS, plus
#: "benign"). None may appear in a shipped file's name or in the constant (rule 9).
LABEL_WORDS = ("mut-", "obf-", "cnp_", "vcnp", "vcniep", "vccnbca", "vcca", "benign",
               "component_not_present", "vulnerable_code_", "not_affected", "dead_guard")


def test_a_shipped_files_name_does_not_give_the_label_away():
    src = "import yaml\ndef h(path):\n    return yaml.load(path)\n"
    calls = [{"qualname": "load", "args": [_arg("stream", "'/tmp/tmpx1.pkl'") | {"file": FILE_REC}]}]
    ctx = MutationContext(sink_calls=calls, sink_files={SAVED: PKL})
    out, n = _apply_constant_arg(src, YAML, ctx)
    assert n == 1 and list(ctx.shipped) == ["data_0123456789ab.pkl"]
    assert "yaml.load('data_0123456789ab.pkl')" in out
    for word in LABEL_WORDS:
        assert word not in out.lower() and not any(word in f.lower() for f in ctx.shipped)


@pytest.mark.parametrize("rec", [None, FILE_REC, {"size": 2 << 20, "too_big": True}])
def test_a_path_sink_without_a_saved_file_refuses(rec):
    """No copy recorded, a copy recorded but gone, or a file too big to copy: refused."""
    src = "import yaml\ndef h(path):\n    return yaml.load(path)\n"
    arg = _arg("stream", "'/tmp/tmpx1.pkl'") | ({"file": rec} if rec else {})
    with pytest.raises(NotImplementedError, match="no file to ship"):
        _mutate(src, YAML, [{"qualname": "load", "args": [arg]}])


def test_parent_sink_files_reads_the_saved_files(tmp_path):
    from vexds.build.run import parent_sink_files
    (tmp_path / SAVED).write_bytes(PKL)
    calls = [{"qualname": "load", "args": [{"name": "p", "file": FILE_REC},
                                           {"name": "q", "file": {"saved_as": "../escape.pkl"}},
                                           {"name": "r", "file": {"saved_as": "_vexds_arg_gone.pkl"}}]}]
    assert parent_sink_files(calls, tmp_path) == {SAVED: PKL}


def test_progstore_archives_a_shipped_binary_file(tmp_path):
    from vexds.store import progstore
    seed = load_seed(REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml")
    pdir = progstore.materialize(tmp_path / "mut-vcca", source="print(1)\n", seed=seed,
                                 extra_file_overrides={"data_ab.pkl": PKL})
    assert (progstore.code_dir(pdir) / "data_ab.pkl").read_bytes() == PKL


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


# ---- P8 (#126 item 7): a loopback URL the PoC serves is shipped as a file ----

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
REF = b'{"version": 1, "refs": {".zgroup": "{\\"zarr_format\\": 2}"}}'
REF_SHA = "3fa1c2d9e8b7" + "0" * 52
REF_SAVED = f"_vexds_arg_{REF_SHA}.json"
URL_REC = {"url": True, "source_url": URL, "saved_as": REF_SAVED, "size": len(REF),
           "sha256": REF_SHA, "ext": ".json"}


def _titiler_calls(entry_files=None):
    storage = _arg("storage_options", repr({"fo": URL, "remote_options": {"anon": True}}))
    if entry_files is not None:
        storage["entry_files"] = entry_files
    return [{"qualname": "filesystem", "args": [_arg("protocol", "'reference'"), storage]}]


def test_a_loopback_url_in_a_star_entry_ships_the_file_the_harmless_run_downloaded():
    """titiler-multidim: the harmless run passed `fo=<the PoC's own URL>`; the mutant
    ships the bytes the tracer downloaded there and `fo` names that file."""
    ctx = MutationContext(sink_calls=_titiler_calls({"fo": URL_REC}), sink_files={REF_SAVED: REF})
    out, n = _apply_constant_arg(TITILER_APP, FSSPEC, ctx)
    name = "data_3fa1c2d9e8b7.json"
    assert n >= 1 and f'"fo": {name!r}' in out and URL not in out
    assert ctx.shipped == {name: REF}
    used = next(v for v in ctx.benign_values if v["argument"] == "fo")
    assert used["value"] == repr(name) and used["source_url"] == URL
    assert used["file_sha256"] == REF_SHA
    for word in LABEL_WORDS:
        assert word not in out.lower() and not any(word in f.lower() for f in ctx.shipped)
        assert word.encode() not in REF.lower()


def test_a_loopback_url_argument_ships_the_downloaded_file():
    src = "import yaml\ndef h(url):\n    return yaml.load(url)\n"
    calls = [{"qualname": "load", "args": [_arg("stream", repr(URL)) | {"file": URL_REC}]}]
    ctx = MutationContext(sink_calls=calls, sink_files={REF_SAVED: REF})
    out, n = _apply_constant_arg(src, YAML, ctx)
    assert n == 1 and "yaml.load('data_3fa1c2d9e8b7.json')" in out
    assert ctx.benign_values[0]["source_url"] == URL


@pytest.mark.parametrize("entry_files,why", [
    (None, r"URL on the run's own machine .*no copy of it to ship"),
    ({"fo": {"url": True, "source_url": URL, "fetch_failed": "URLError"}}, r"\(URLError\)"),
    ({"fo": {"url": True, "source_url": URL, "fetch_failed": "redirect_off_loopback"}},
     r"\(redirect_off_loopback\)"),
    ({"fo": {"url": True, "source_url": URL, "size": 2 << 20, "too_big": True}}, r"\(too big\)"),
    ({"fo": URL_REC}, "no copy of it to ship"),         # recorded, but the file is gone
])
def test_a_loopback_url_without_a_copy_is_refused(entry_files, why):
    with pytest.raises(NotImplementedError, match=why):
        _apply_constant_arg(TITILER_APP, FSSPEC, MutationContext(sink_calls=_titiler_calls(entry_files)))


def test_parent_sink_files_reads_url_copies_and_entry_files(tmp_path):
    from vexds.build.run import parent_sink_files
    (tmp_path / REF_SAVED).write_bytes(REF)
    (tmp_path / SAVED).write_bytes(PKL)
    calls = _titiler_calls({"fo": URL_REC, "x": {"saved_as": "../escape.json"}})
    calls.append({"qualname": "load", "args": [{"name": "stream", "file": FILE_REC},
                                               {"name": "u", "file": {"url": True, "fetch_failed": "URLError"}}]})
    assert parent_sink_files(calls, tmp_path) == {REF_SAVED: REF, SAVED: PKL}


DIRECT = load_seed(REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml")
TRANSITIVE = load_seed(REPO / "tests/fixtures/seeds/pyyaml_cve_2020_14343_transitive.yaml")


def test_parent_sink_calls_are_c_ps_calls_in_the_harmless_run():
    """Args(P, x_h, c_P) as the VCCA mutator reads it, for a direct seed c_P = api_c: under
    the seed's fq_call, each argument with its repr and whether the repr reads back as a
    literal, and the copy the tracer saved of a file argument (D6)."""
    harmless = run_obs("x_h", args={
        "yaml.load": {"role": "entry", "capped": False, "calls": [
            {"t": 1, "args": {"stream": "'a: 1'", "Loader": "<class 'yaml.loader.Loader'>"}},
            {"t": 2, "args": {"stream": "'/tmp/t.yml'"}, "files": {"stream": FILE_REC}}]},
        "load_inner": {"role": "root_cause", "capped": False, "calls": [{"t": 3, "args": {"x": "1"}}]}})
    v = SimpleNamespace(v_dyn=fake_v_dyn(x_h=harmless))
    assert parent_sink_calls(v, DIRECT) == [
        {"qualname": "yaml.load", "args": [
            {"name": "stream", "repr": "'a: 1'", "literal": True},
            {"name": "Loader", "repr": "<class 'yaml.loader.Loader'>", "literal": False}]},
        {"qualname": "yaml.load", "args": [
            {"name": "stream", "repr": "'/tmp/t.yml'", "literal": True, "file": FILE_REC}]}]
    assert parent_sink_calls(SimpleNamespace(v_dyn=fake_v_dyn()), DIRECT) == []


def test_a_transitive_seeds_constant_is_read_at_the_wrapper():
    """Decision page 12-22: for P -> M.f -> api_c, VCCA's constant is what P passed M.f (role
    `consumer_call`), under the wrapper's dotted name; api_c's own calls (M's) are not c_P."""
    harmless = run_obs("x_h", args={
        "config_ingest.parse_config": {"role": "consumer_call", "capped": False, "calls": [
            {"t": 1, "args": {"text": "'name: demo'"}}]},
        "yaml.load": {"role": "entry", "capped": False, "calls": [
            {"t": 2, "args": {"stream": "'name: demo\\n'", "Loader": "<class 'Loader'>"}}]}})
    (call,) = parent_sink_calls(SimpleNamespace(v_dyn=fake_v_dyn(x_h=harmless)), TRANSITIVE)
    assert call == {"qualname": "config_ingest.parse_config",
                    "args": [{"name": "text", "repr": "'name: demo'", "literal": True}]}
    # the app's call of the wrapper takes it
    app = "import config_ingest\ndef h(body):\n    return config_ingest.parse_config(body)\n"
    out, n, used = _mutate(app, TRANSITIVE.cve.location, [call])
    assert n == 1 and "config_ingest.parse_config('name: demo')" in out
    assert used == [{"argument": 0, "value": "'name: demo'", "call": "config_ingest.parse_config",
                     "source": "parent benign run"}]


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
    (call,) = parent_sink_calls(SimpleNamespace(v_dyn=fake_v_dyn(x_h=harmless)), DIRECT)
    assert [a["literal"] for a in call["args"]] == [False, False]
    with pytest.raises(NotImplementedError, match="not a plain literal"):
        _mutate("import yaml\ndef h(body):\n    return yaml.load(body)\n", YAML, [call])
