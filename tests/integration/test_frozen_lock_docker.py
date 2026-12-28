"""The frozen lock of a synthetic transitive seed (#111), for real, in Docker.

`freeze_cve_image` freezes the per-CVE image (the library at the seed's version with
today's dependencies); the app image then installs that lock with `--no-deps` and
asserts the library pin won (`_emit_resolved.py`).
"""

from __future__ import annotations

import subprocess
import uuid
from contextlib import contextmanager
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
def test_a_seed_lock_builds_its_own_closure_and_the_fix_goes_over_it(tmp_path):
    """A seed's own lock (wiki/decisions/2026-12-23-seed-lock.md): the per-CVE image built
    from it freezes back to the same pins, and the fixed run's image has the fixed release
    over the same closure (the version the fixed run test uses, 6.0.1)."""
    lib = load_seed(SEED).library
    lock = dockersandbox.freeze_cve_image(lib.purl, lib.version, extra_reqs=lib.extra_reqs,
                                          python_version=lib.python_version)
    path = tmp_path / "requirements.lock"
    path.write_text(lock)
    pins = lock.splitlines()[1:]
    again = dockersandbox.freeze_cve_image(lib.purl, lib.version, extra_reqs=lib.extra_reqs,
                                           python_version=lib.python_version, lockfile=str(path))
    assert again.splitlines()[1:] == pins

    fixed = dockersandbox.ensure_cve_image(lib.purl, "6.0.1", extra_reqs=lib.extra_reqs,
                                           python_version=lib.python_version, lockfile=str(path))
    out = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "python",
                          fixed, "-m", "pip", "freeze", "--all", "--disable-pip-version-check",
                          "--exclude", "coverage"], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-400:]
    installed = set(out.stdout.split())
    assert "PyYAML==6.0.1" in installed
    assert {p for p in pins if not p.startswith("PyYAML==")} <= installed

@contextmanager
def _direct_replay_image(tmp_path, seed, justification=None):
    """Freeze `seed`'s per-CVE image into its shared/requirements.lock, assemble the
    synth program's replay context and build it. Yields (lock, run, context, program
    dir), `run(*cmd)` giving a command's stdout in the image; the image is removed after."""
    from vexds.store import progstore
    from vexds.store.replay import ensure_base_image

    lib = seed.library
    lock = dockersandbox.freeze_cve_image(lib.purl, lib.version, extra_reqs=lib.extra_reqs,
                                          python_version=lib.python_version)
    seed_dir = tmp_path / seed.seed_id
    progstore.write_shared(seed_dir, seed, poc_py="print('poc')\n")
    (seed_dir / progstore.SHARED_DIR / progstore.LOCK_FILE).write_text(lock)
    pdir = progstore.materialize(progstore.store_path(seed_dir, progstore.STORE_D, "synth"),
                                 source="import yaml\n", seed=seed)
    ctx = progstore.assemble_context(pdir, tmp_path / "ctx", expect_affected=justification is None,
                                     justification=justification)
    ensure_base_image(dockersandbox.effective_pyver(lib.python_version))   # as seed.json pins it
    image = f"vexds-replay:direct-lock-{uuid.uuid4().hex[:8]}"
    build = dockersandbox.docker_build(["-t", image, str(ctx)], capture_output=True, text=True,
                                       timeout=900)
    assert build.returncode == 0, build.stderr[-2000:]

    def run(*cmd):
        out = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint",
                              cmd[0], image, *cmd[1:]], capture_output=True, text=True,
                             timeout=120)
        assert out.returncode == 0, out.stderr[-400:]
        return out.stdout
    try:
        yield lock, run, ctx, pdir
    finally:
        subprocess.run(["docker", "rmi", "-f", image], capture_output=True)


def _installed(run) -> set[str]:
    return set(run("python", "-m", "pip", "freeze", "--all", "--disable-pip-version-check",
                   "--exclude", "coverage").split())


@pytest.mark.slow
@pytest.mark.parametrize("justification", [None, "component_not_present"])
def test_a_direct_replay_image_installs_the_frozen_lock(tmp_path, justification):
    """A direct sample's replay (2026-11-10): the image installs shared/requirements.lock
    with --no-deps and holds exactly its pins; /app keeps requirements.txt alone. CNP
    uninstalls the library after it, and `pip check` passes."""
    from vexds.store import progstore

    seed = load_seed(SEED)
    with _direct_replay_image(tmp_path, seed, justification) as (lock, run, ctx, pdir):
        pins = set(lock.splitlines()[1:])
        if justification is None:
            assert _installed(run) == pins
        else:
            assert _installed(run) == {p for p in pins if not p.lower().startswith("pyyaml==")}
        assert sorted(run("ls", "/app").split()) == sorted(
            p.name for p in ctx.iterdir() if p.name != progstore.REPLAY_LOCK_CONTEXT_DIR)
        assert run("cat", "/app/requirements.txt") == progstore.program_requirements(pdir, seed)[1]


@pytest.mark.slow
def test_an_extra_pinning_setuptools_survives_the_lock(tmp_path):
    """#118 review: a plain `pip freeze` leaves setuptools out on Python <= 3.11, so an
    extra that pins it was lost on replay. The lock keeps it and the replay image has it."""
    seed = load_seed(SEED)
    seed.library.extra_reqs = ["setuptools==69.5.1"]       # not the base image's
    with _direct_replay_image(tmp_path, seed) as (lock, run, _ctx, _pdir):
        assert "setuptools==69.5.1" in lock.splitlines()
        assert "setuptools==69.5.1" in _installed(run)
