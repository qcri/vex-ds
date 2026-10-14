"""VCCA takes its constant from the parent's benign run (D5, wiki/concepts/mutation-vcca.md).

The value the harmless request delivered to the sink (`benign_sink_args`) replaces
the attacker's input, as a literal. No value, a value that is not a plain literal,
or a file path (D6, not built) makes the mutation refuse, with the reason.
"""

from __future__ import annotations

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
    seed = load_seed(PAPER / "spec/seeds/terminal_controller_cve_2025_61492.yaml")
    app = (PAPER / "terminal-controller-cve-2025-61492/synth/code/app.py").read_text()
    spec = MutationSpec(id="vcca_benign", description="the benign command", target_justification=VCCA)
    calls = [{"qualname": "execute_command", "args": [_arg("command", "'pwd'"), _arg("timeout", "30")]}]
    mut = apply_mutation(app, spec, seed, sink_calls=calls)
    assert "execute_command('pwd')" in mut.new_source and "execute_command(body)" not in mut.new_source
    assert mut.benign_values == [{"argument": 0, "value": "'pwd'", "call": "execute_command",
                                  "source": "parent benign run"}]


def _verdict(reading):
    return SimpleNamespace(v_dyn=SimpleNamespace(probe=lambda n: reading if n == "benign_sink_args" else None))


def test_parent_sink_calls_reads_the_measured_reading_only():
    calls = [{"qualname": "load", "args": []}]
    assert parent_sink_calls(_verdict(SimpleNamespace(measured=True, evidence={"calls": calls}))) == calls
    assert parent_sink_calls(_verdict(SimpleNamespace(measured=False, evidence={}))) == []
    assert parent_sink_calls(_verdict(None)) == []
