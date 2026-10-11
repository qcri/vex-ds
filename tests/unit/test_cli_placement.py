"""_place_cli_payload (verify/dyn.py): where a CLI payload goes, per transport.

This is the logic v_dyn() runs between "the payload exists" and "the app is
launched". It was inline in v_dyn(), which no offline test can drive (it launches
an app), so it was checked by reading only; as a pure function it is tested here.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vexds.spec.models import PocSpec, Seed
from vexds.verify import dyn

REPO = Path(__file__).resolve().parents[2]
import yaml

BASE = yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cli_stdin_cve_2020_14343.yaml").read_text())


def _seed(**poc) -> Seed:
    raw = json.loads(json.dumps(BASE))
    raw["synth"]["poc"] = poc
    return Seed.model_validate(raw)


def _argv(p: dyn.CliPlacement) -> list[str]:
    return json.loads(p.env["VEXDS_APP_ARGV"])


def test_stdin_returns_the_bytes_unchanged_and_sets_no_argv(tmp_path):
    p = dyn._place_cli_payload(_seed(transport="stdin"), b"\x00\xff binary", tmp_path)
    assert p.stdin == b"\x00\xff binary" and _argv(p) == []
    assert not (tmp_path / "poc.input").exists()


def test_argv_substitutes_the_payload_text(tmp_path):
    seed = _seed(transport="argv", argv_template=["--data", "{payload}"])
    p = dyn._place_cli_payload(seed, b"hello", tmp_path)
    assert _argv(p) == ["--data", "hello"] and p.stdin is None


def test_file_writes_the_bytes_and_passes_the_path(tmp_path):
    seed = _seed(transport="file", argv_template=["--config", "{payload_path}"])
    p = dyn._place_cli_payload(seed, b"\x00\x01\x02", tmp_path)
    assert (tmp_path / "poc.input").read_bytes() == b"\x00\x01\x02"     # binary-safe
    assert _argv(p) == ["--config", str(tmp_path / "poc.input")] and p.stdin is None


def test_env_transport_puts_the_text_in_the_variable(tmp_path):
    p = dyn._place_cli_payload(_seed(transport="env", env_var="INPUT"), b"abc", tmp_path)
    assert p.env["INPUT"] == "abc" and p.stdin is None


def test_a_file_env_var_gets_the_path_not_the_text(tmp_path):
    p = dyn._place_cli_payload(_seed(transport="file", env_var="INPUT_PATH"), b"abc", tmp_path)
    assert p.env["INPUT_PATH"] == str(tmp_path / "poc.input")
    assert (tmp_path / "poc.input").read_bytes() == b"abc"


@pytest.mark.parametrize("payload", [b"a\x00b", b"\xff\xfe"])
def test_text_channels_get_empty_for_a_payload_they_cannot_carry(tmp_path, payload):
    """NUL or invalid UTF-8 cannot travel in argv or the environment: it becomes
    EMPTY there, never mangled -- but the file and stdin keep the exact bytes."""
    argv = dyn._place_cli_payload(
        _seed(transport="argv", argv_template=["{payload}"]), payload, tmp_path)
    assert _argv(argv) == [""]
    env = dyn._place_cli_payload(_seed(transport="env", env_var="X"), payload, tmp_path)
    assert env.env["X"] == ""
    assert dyn._place_cli_payload(_seed(transport="stdin"), payload, tmp_path).stdin == payload
    f = dyn._place_cli_payload(
        _seed(transport="file", argv_template=["{payload_path}"]), payload, tmp_path)
    assert (tmp_path / "poc.input").read_bytes() == payload


def test_a_template_may_use_both_placeholders(tmp_path):
    seed = _seed(transport="argv", argv_template=["{payload}", "{payload_path}"])
    p = dyn._place_cli_payload(seed, b"x", tmp_path)
    assert _argv(p) == ["x", str(tmp_path / "poc.input")]
    assert (tmp_path / "poc.input").read_bytes() == b"x"


def test_the_committed_cli_seeds_place_a_payload(tmp_path):
    for name in ("pyyaml_cli_stdin_cve_2020_14343", "pyyaml_cli_file_cve_2020_14343"):
        seed = Seed.model_validate(yaml.safe_load(
            (REPO / f"tests/fixtures/seeds/{name}.yaml").read_text()))
        p = dyn._place_cli_payload(seed, b"payload", tmp_path)
        assert (p.stdin == b"payload") == (seed.synth.poc.transport == "stdin")
