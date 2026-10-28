"""Docker is the only sandbox backend.

The host-venv provisioning path was removed: `open_sandbox` always builds a
Docker image (raising if the daemon is absent, with no host fallback), and the
venv machinery it used is gone. The `Sandbox` dataclass + `backend`/`venv_dir`
fields stay because the in-container driver (progstore.RUN_HARNESS) constructs a
Sandbox directly and re-enters verify()'s in-process branch inside the container.
"""

from __future__ import annotations

import pytest

from vexds.sandbox import docker as dockersandbox
from vexds import sandbox


def test_open_sandbox_requires_docker(monkeypatch):
    """No silent host fallback: a clear error when the daemon is unavailable."""
    monkeypatch.setattr(dockersandbox, "docker_available", lambda: False)
    with pytest.raises(RuntimeError, match="Docker-only"):
        sandbox.open_sandbox("pkg:pypi/pyyaml", "5.3.1")


def test_host_venv_surface_removed():
    """The host-venv provisioning helpers are gone (only reachable via the
    deleted host branch of open_sandbox)."""
    removed = [
        "ensure_venv", "ensure_app_venv", "_create_base_venv", "_venv_dir_for",
        "_purl_to_pypi_name", "_wants_alt_interpreter", "assert_system_deps",
        "build_resolved_json", "_locked_names", "canonical_pkg_name",
        "effective_minor", "_host_pyver", "VENV_ROOT",
    ]
    still_present = [n for n in removed if hasattr(sandbox, n)]
    assert not still_present, f"host-venv surface not removed: {still_present}"
    assert not hasattr(sandbox.Sandbox, "pip")


def test_shared_and_docker_surface_kept():
    """Helpers shared with dockersandbox and the in-container driver stay."""
    for name in [
        "app_closure_key", "parse_library_pin", "resolve_repo_path",
        "lockfile_hash", "open_sandbox", "_stage_app_source", "Sandbox",
    ]:
        assert hasattr(sandbox, name), f"{name} should be kept"
    # Default backend is still "host" so the in-container RUN_HARNESS Sandbox
    # takes verify()'s in-process branch.
    assert "backend" in sandbox.Sandbox.__dataclass_fields__
    assert sandbox.Sandbox.__dataclass_fields__["backend"].default == "host"


def test_a_system_dep_may_be_a_library_package():
    """#63 point 4: `command -v libexpat1` always failed; an installed apt package counts too."""
    from vexds.sandbox.docker import system_dep_check
    line = system_dep_check("libexpat1")
    assert line.startswith("RUN command -v libexpat1 ") and "dpkg -s libexpat1" in line
    assert "missing system_dep: libexpat1" in line
    assert "dpkg -s 'a;b'" in system_dep_check("a;b")              # quoted, never run as shell
