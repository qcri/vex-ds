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


@pytest.mark.slow
@pytest.mark.parametrize("justification", [None, "component_not_present"])
def test_a_direct_replay_image_installs_the_frozen_lock(tmp_path, justification):
    """A direct sample's replay (2026-11-10): the image installs shared/requirements.lock
    with --no-deps and holds exactly its pins; /app keeps requirements.txt alone. CNP
    uninstalls the library after it, and `pip check` passes."""
    import subprocess
    import uuid

    from vexds.store import progstore
    from vexds.store.replay import ensure_base_image

    seed = load_seed(SEED)
    lib = seed.library
    lock = dockersandbox.freeze_cve_image(lib.purl, lib.version, extra_reqs=lib.extra_reqs,
                                          python_version=lib.python_version)
    seed_dir = tmp_path / seed.seed_id
    progstore.write_shared(seed_dir, seed, poc_py="print('poc')\n")
    (seed_dir / progstore.SHARED_DIR / progstore.LOCK_FILE).write_text(lock)
    pdir = progstore.materialize(seed_dir / "synth", source="import yaml\n", seed=seed)
    ctx = progstore.assemble_context(pdir, tmp_path / "ctx", expect_affected=justification is None,
                                     justification=justification)
    ensure_base_image(dockersandbox.effective_pyver(lib.python_version))   # as seed.json pins it
    image = f"vexds-replay:direct-lock-{uuid.uuid4().hex[:8]}"
    build = dockersandbox.docker_build(["-t", image, str(ctx)], capture_output=True, text=True,
                                       timeout=900)
    assert build.returncode == 0, build.stderr[-2000:]
    try:
        def run(*cmd):
            out = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint",
                                  cmd[0], image, *cmd[1:]], capture_output=True, text=True,
                                 timeout=120)
            assert out.returncode == 0, out.stderr[-400:]
            return out.stdout
        frozen = set(run("python", "-m", "pip", "freeze", "--disable-pip-version-check",
                         "--exclude", "coverage").split())
        pins = set(lock.splitlines()[1:])
        if justification is None:
            assert frozen == pins
        else:
            assert frozen == {p for p in pins if not p.lower().startswith("pyyaml==")}
        assert sorted(run("ls", "/app").split()) == sorted(
            p.name for p in ctx.iterdir() if p.name != progstore.REPLAY_LOCK_CONTEXT_DIR)
        assert run("cat", "/app/requirements.txt") == progstore.program_requirements(pdir, seed)[1]
    finally:
        subprocess.run(["docker", "rmi", "-f", image], capture_output=True)
