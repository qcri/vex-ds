"""_run_poc_payload (verify/dyn.py): the PoC run as a payload BUILDER, for the
stdin/argv/file/env transports (decision 15). Real subprocesses, no Docker: the
app itself is never launched here, only the builder."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

from vexds.sandbox import Sandbox
from vexds.spec.models import Seed
from vexds.verify import dyn

REPO = Path(__file__).resolve().parents[2]
STDIN_SEED = Seed.model_validate(yaml.safe_load(
    (REPO / "tests/fixtures/seeds/pyyaml_cli_stdin_cve_2020_14343.yaml").read_text()))


def _sandbox(tmp_path: Path) -> Sandbox:
    return Sandbox(library_purl="pkg:pypi/x", library_version="1",
                   venv_dir=Path(sys.prefix), workdir=tmp_path)


def _build(tmp_path, source: str, *, benign=False):
    sb = _sandbox(tmp_path)
    (tmp_path / "poc.py").write_text(source)
    return dyn._run_poc_payload(sb, STDIN_SEED, nonce="abc123", benign=benign), sb


def test_a_clean_builder_prints_the_payload(tmp_path):
    (payload, status), sb = _build(tmp_path, "import sys; sys.stdout.buffer.write(b'hello')")
    assert payload == b"hello" and status == "ok"
    assert (tmp_path / dyn.POC_PAYLOAD).read_bytes() == b"hello"


def test_the_payload_may_be_binary(tmp_path):
    (payload, status), _ = _build(tmp_path, "import sys; sys.stdout.buffer.write(bytes(range(256)))")
    assert status == "ok" and payload == bytes(range(256))


def test_the_nonce_reaches_the_builder(tmp_path):
    (payload, status), _ = _build(
        tmp_path, "import os,sys; sys.stdout.buffer.write(os.environ['VEXDS_NONCE'].encode())")
    assert status == "ok" and payload == b"abc123"


def test_benign_is_passed_as_an_argument(tmp_path):
    (payload, status), _ = _build(
        tmp_path, "import sys; sys.stdout.buffer.write(b'benign' if '--benign' in sys.argv else b'attack')",
        benign=True)
    assert payload == b"benign"


def test_no_script_is_no_script(tmp_path):
    sb = _sandbox(tmp_path)
    (payload, status) = dyn._run_poc_payload(sb, STDIN_SEED, nonce="n")
    assert payload == b"" and status == "no-script"


def test_a_crashing_builder_yields_empty_with_a_status(tmp_path):
    (payload, status), _ = _build(tmp_path, "raise RuntimeError('boom')")
    assert payload == b"" and status.startswith("exit")


def test_an_empty_builder_is_reported_as_empty(tmp_path):
    (payload, status), _ = _build(tmp_path, "pass")
    assert payload == b"" and status == "empty"


def test_a_slow_builder_times_out(tmp_path):
    (payload, status), _ = _build(tmp_path, "import time; time.sleep(30)")
    assert payload == b"" and status == "timeout"


def test_the_builder_is_stopped_at_poc_time_limit(tmp_path, monkeypatch):
    """V_dyn stops the builder at `poc_time_limit`, the limit the prompt states."""
    import time
    monkeypatch.setattr(dyn, "poc_time_limit", lambda seed: 1)
    t0 = time.monotonic()
    (payload, status), _ = _build(tmp_path, "import time; time.sleep(5)")
    assert status == "timeout" and time.monotonic() - t0 < 4


def test_a_too_large_payload_is_rejected(tmp_path):
    (payload, status), _ = _build(
        tmp_path, "import sys; sys.stdout.buffer.write(b'x' * (1024*1024 + 1))")
    assert payload == b"" and status == "too-large"


def test_the_builder_is_judged_by_the_poc_client_probe_too(tmp_path):
    """The builder goes through the same audit runner as the client, so a
    builder that writes a file is caught the same way."""
    from types import SimpleNamespace
    from vexds.verify.probes import ROLE_DECIDES_AFFECTED, PocClientProbe

    (payload, status), sb = _build(
        tmp_path, f"open({str(tmp_path / 'x')!r}, 'w').write('1')\n"
                  "import sys; sys.stdout.buffer.write(b'payload-anyway')")
    assert payload == b"payload-anyway" and status == "ok"   # the builder still "worked"
    ctx = SimpleNamespace(workdir=tmp_path, workdir_text=lambda n: (
        (tmp_path / n).read_text() if (tmp_path / n).exists() else ""))
    r = PocClientProbe("poc_client", "attribution", role=ROLE_DECIDES_AFFECTED).check(ctx)
    assert r.measured and not r.triggered   # flagged, so blame() sends it back to the PoC


def test_stderr_is_captured(tmp_path):
    _build(tmp_path, "import sys; print('oops', file=sys.stderr); sys.stdout.buffer.write(b'x')")
    assert "oops" in (tmp_path / "poc.stderr").read_text()
