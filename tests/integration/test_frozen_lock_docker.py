"""The frozen lock of a synthetic transitive seed (#111), for real, in Docker.

`freeze_cve_image` freezes the per-CVE image (the library at the seed's version with
today's dependencies); the app image then installs that lock with `--no-deps` and
asserts the library pin won (`_emit_resolved.py`).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from vexds.sandbox import docker as dockersandbox
from vexds.spec.models import AppSpec, load_seed

SEED = Path(__file__).resolve().parents[1] / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"


@pytest.mark.slow
def test_the_frozen_lock_pins_the_library_and_builds_the_app_image(tmp_path):
    lib = load_seed(SEED).library
    lock = dockersandbox.freeze_cve_image(lib.purl, lib.version, extra_reqs=lib.extra_reqs,
                                          python_version=lib.python_version)
    pins = lock.splitlines()[1:]
    assert f"PyYAML=={lib.version}" in pins
    assert not any(p.lower().startswith("coverage==") for p in pins)

    app = tmp_path / "frozen-app"                 # a fixed name: the image key uses it
    app.mkdir()
    (app / "app.py").write_text("import yaml\n")
    (app / "requirements.lock").write_text(lock)
    spec = AppSpec(source=str(app), lockfile=str(app / "requirements.lock"),
                   library_pin=f"PyYAML=={lib.version}")
    assert dockersandbox.ensure_app_image(spec, python_version=lib.python_version)
