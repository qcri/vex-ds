"""An app on an older Python (a past commit) keeps its own interpreter in the harness
image; the pipeline runs on a separate CPython 3.11 there (docker/harness.Dockerfile)."""

import pytest

from vexds.paths import REPO_ROOT
from vexds.sandbox import docker as D


@pytest.mark.parametrize("ver", ["3.8", "3.9", "3.10", "3.11", "3.14"])
def test_app_pythons_from_3_8_are_taken(ver):
    D.check_app_pyver(ver)


@pytest.mark.parametrize("ver", ["3.7", "2.7"])
def test_an_app_python_older_than_3_8_is_refused(ver):
    with pytest.raises(ValueError, match="older than the harness supports"):
        D.check_app_pyver(ver)


def test_a_malformed_version_is_refused():
    with pytest.raises(ValueError, match="not MAJOR.MINOR"):
        D.check_app_pyver("three")


def test_the_refusal_comes_before_any_docker_call(monkeypatch):
    monkeypatch.setattr(D, "docker_available", lambda: pytest.fail("docker was called"))
    with pytest.raises(ValueError):
        D.ensure_harness_base("3.7")


def test_the_pipeline_venv_is_built_from_its_own_interpreter():
    text = (REPO_ROOT / "docker" / "harness.Dockerfile").read_text()
    assert "/opt/vexds-python-bin -m venv /opt/vexds-venv" in text
    assert "python -m venv /opt/vexds-venv" not in text.replace("/opt/vexds-python-bin -m venv", "")
    assert "sys.version_info >= (3, 11)" in text
