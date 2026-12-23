"""A seed keeps its lock: rebuilds install the versions of its first admitted build (2026-12-23).

A synthesized v2 seed may hold `requirements.lock` beside seed.yaml (the admitted
parent's frozen closure). The per-CVE image then installs it with `--no-deps`
instead of resolving the library against PyPI on the day of the build, and its tag
carries the lock's hash. A seed without one builds as before, and the build writes
the frozen lock into its folder (never over an existing one).
wiki/decisions/2026-12-23-seed-lock.md. Pure Python: Docker is stubbed.
"""

from __future__ import annotations

import hashlib
import shutil
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds import IMAGE_VERSION
from vexds.build import run as run_rq1
from vexds.build.synth import SynthResult
from vexds.sandbox import docker as dockersandbox
from vexds.spec.adapt import AdaptError
from vexds.spec.models import load_seed
from vexds.verify import audit, gate

REPO = Path(__file__).resolve().parents[2]
PLY = REPO / "tests/fixtures/seeds_v2/ply-cve-2025-56005"
LOCK = "# pip freeze of ply==3.11\nply==3.11\npip==24.0\nsetuptools==69.5.1\n"
OTHER = "# pip freeze of ply==3.11\nply==3.11\npip==24.3.1\nsetuptools==75.0.0\n"


@pytest.fixture
def docker(monkeypatch):
    """`docker build` stubbed: records each build's Dockerfile and context lock."""
    builds = []
    monkeypatch.setattr(dockersandbox, "ensure_harness_base", lambda pyver, **k: f"base-py{pyver}")
    monkeypatch.setattr(dockersandbox, "_image_exists", lambda tag: False)

    def build(args, **k):
        ctx = Path(args[-1])
        lock = ctx / "requirements.lock"
        builds.append({"tag": args[1], "dockerfile": (ctx / "Dockerfile").read_text(),
                       "lock": lock.read_text() if lock.is_file() else None})
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(dockersandbox, "docker_build", build)
    return builds


def _lockfile(tmp_path, text=LOCK, name="requirements.lock") -> str:
    p = tmp_path / name
    p.write_text(text)
    return str(p)


# ---- the per-CVE image ------------------------------------------------------------

def test_a_seed_lock_is_installed_with_no_deps_instead_of_resolving(tmp_path, docker):
    tag = dockersandbox.ensure_cve_image("pkg:pypi/ply", "3.11", python_version="3.11",
                                         extra_reqs=["setuptools<81"], lockfile=_lockfile(tmp_path))
    (b,) = docker
    assert b["tag"] == tag and b["lock"] == LOCK
    pip = [ln for ln in b["dockerfile"].splitlines() if "pip install" in ln]
    assert pip == [f"RUN {dockersandbox.pip_cache(LOCK)} pip install --disable-pip-version-check "
                   "--no-deps -r /tmp/requirements.lock 'coverage>=7.4' && rm /tmp/requirements.lock"]
    # nothing resolved today: neither the library nor the extras are named
    assert "ply==3.11" not in b["dockerfile"] and "setuptools<81" not in b["dockerfile"]
    assert "_l" + hashlib.sha256(LOCK.encode()).hexdigest()[:8] in tag


def test_the_tag_changes_with_the_lock_text(tmp_path, docker):
    def tag(**k):
        return dockersandbox.ensure_cve_image("pkg:pypi/ply", "3.11", python_version="3.11", **k)
    plain, a, b = tag(), tag(lockfile=_lockfile(tmp_path)), tag(lockfile=_lockfile(tmp_path, OTHER, "b.lock"))
    assert len({plain, a, b}) == 3


def test_without_a_lock_the_image_and_its_tag_are_unchanged(docker):
    tag = dockersandbox.ensure_cve_image("pkg:pypi/ply", "3.11", python_version="3.11")
    assert tag == f"vexds-cve:ply_3_11_py3_11_{IMAGE_VERSION}"
    (b,) = docker
    assert b["lock"] is None
    assert b["dockerfile"] == (
        "FROM base-py3.11\nWORKDIR /app\n"
        f"RUN {dockersandbox.pip_cache(tag)} pip install --disable-pip-version-check "
        "ply==3.11 'coverage>=7.4'\n")


def test_the_fixed_version_is_installed_over_the_lock(tmp_path, docker):
    dockersandbox.ensure_cve_image("pkg:pypi/ply", "3.12", python_version="3.11",
                                   lockfile=_lockfile(tmp_path))
    lines = docker[0]["dockerfile"].splitlines()
    assert lines[-2].endswith("-r /tmp/requirements.lock 'coverage>=7.4' && rm /tmp/requirements.lock")
    assert lines[-1] == dockersandbox.library_pin_install("ply==3.12", dockersandbox.pip_cache(LOCK))


@pytest.mark.parametrize("text,why", [("pip==24.0\n", "does not pin ply"),
                                      ("ply==3.11\n-e ./ply\n", "not name==version")])
def test_a_lock_that_cannot_stand_for_the_library_is_refused_by_the_image(tmp_path, docker, text, why):
    with pytest.raises(RuntimeError, match=why):
        dockersandbox.ensure_cve_image("pkg:pypi/ply", "3.11", python_version="3.11",
                                       lockfile=_lockfile(tmp_path, text))
    assert docker == []


# ---- the seed model -----------------------------------------------------------------

@pytest.fixture
def ply(tmp_path) -> Path:
    d = tmp_path / "seeds" / PLY.name
    shutil.copytree(PLY, d)
    return d


def test_the_loader_points_the_library_at_the_seed_lock(ply):
    assert load_seed(ply).library.lockfile is None
    (ply / "requirements.lock").write_text(LOCK)
    assert load_seed(ply).library.lockfile == str(ply / "requirements.lock")


@pytest.mark.parametrize("text,why", [
    ("ply==3.10\n", r"pins ply==3.10, not affected_version 3.11"),
    ("pip==24.0\n", "does not pin ply"),
    ("ply>=3.11\n", "not name==version"),
])
def test_a_lock_that_does_not_pin_the_seeds_version_is_refused(ply, text, why):
    (ply / "requirements.lock").write_text(text)
    with pytest.raises(AdaptError, match=why):
        load_seed(ply)


# ---- the callers pass it ------------------------------------------------------------

def test_the_fixed_run_and_the_audit_use_the_lock_with_the_library_swapped(ply, tmp_path, monkeypatch):
    (ply / "requirements.lock").write_text(LOCK)
    seed = load_seed(ply)
    seed = seed.model_copy(update={"library": seed.library.model_copy(update={"fixed_version": "3.12"})})
    seen = []

    def cve_image(purl, version, **k):
        seen.append((version, k.get("lockfile")))
        raise RuntimeError("stop")
    monkeypatch.setattr(dockersandbox, "ensure_cve_image", cve_image)
    wd = tmp_path / "wd"
    wd.mkdir()
    gate.fixed_run(SimpleNamespace(workdir=wd, backend="docker"), seed)
    for s in (seed, gate._fixed_seed(seed, "3.12")):
        with pytest.raises(RuntimeError, match="stop"):
            audit.image_for(s)
    lock = str(ply / "requirements.lock")
    assert seen == [("3.12", lock), ("3.11", lock), ("3.12", lock)]


# ---- the build writes the lock once -------------------------------------------------

class _Stop(Exception):
    """Ends the stubbed build at the parent's archive, after the lock steps."""


def _build(monkeypatch, tmp_path, seed_dir: Path) -> dict:
    """run_seed on `seed_dir` up to its admitted parent's archive, Docker and SYNTH
    stubbed; the freeze gives LOCK. Returns what the sandbox and the freeze were given."""
    seen = {}

    @contextmanager
    def fake_open_sandbox(purl, version, **kwargs):
        seen["sandbox"] = kwargs
        wd = tmp_path / "workdir"
        wd.mkdir(exist_ok=True)
        yield SimpleNamespace(workdir=wd)

    def fake_freeze(purl, version, **kw):
        seen["freeze"] = kw
        return LOCK

    def stop(*a, **kw):
        raise _Stop
    synth = SynthResult(app_files={"app.py": "import ply\n"}, poc_py="print('poc')\n")
    monkeypatch.setattr(run_rq1, "open_sandbox", fake_open_sandbox)
    monkeypatch.setattr(run_rq1, "synth_with_retry", lambda *a, **kw: {
        "synth": synth, "aff_verdict": SimpleNamespace(), "attempts": []})
    monkeypatch.setattr(dockersandbox, "freeze_cve_image", fake_freeze)
    monkeypatch.setattr(run_rq1, "_archive_program", stop)
    with pytest.raises(_Stop):
        run_rq1.run_seed(str(seed_dir), tmp_path / "out", retry_app=1, retry_poc=1,
                         cost_in=0, cost_out=0)
    return seen


def test_a_build_without_a_seed_lock_resolves_and_writes_it(ply, tmp_path, monkeypatch):
    seen = _build(monkeypatch, tmp_path, ply)
    assert seen["sandbox"]["lockfile"] is None and seen["freeze"]["lockfile"] is None
    shared = tmp_path / "out" / "ply-cve-2025-56005" / "shared" / "requirements.lock"
    assert (ply / "requirements.lock").read_text() == shared.read_text() == LOCK


def test_a_build_with_a_seed_lock_installs_it_and_never_overwrites_it(ply, tmp_path, monkeypatch):
    mine = LOCK + "# kept by hand\n"
    (ply / "requirements.lock").write_text(mine)
    seen = _build(monkeypatch, tmp_path, ply)
    lock = str(ply / "requirements.lock")
    assert seen["sandbox"]["lockfile"] == lock and seen["freeze"]["lockfile"] == lock
    assert (ply / "requirements.lock").read_text() == mine


def test_the_seed_lock_is_never_written_over_one_that_appeared(tmp_path):
    (tmp_path / "requirements.lock").write_text("mine\n")
    frozen = tmp_path / "frozen.lock"
    frozen.write_text(LOCK)
    assert run_rq1._keep_seed_lock(tmp_path, frozen) is None
    assert (tmp_path / "requirements.lock").read_text() == "mine\n"
    assert run_rq1._keep_seed_lock(None, frozen) is None


# ---- #192 review ----------------------------------------------------------------------

def _dataset(tmp_path, ply: Path, stored_lock: str | None) -> Path:
    """A built direct seed: seed.json (its `library.lockfile` = `stored_lock`), the frozen
    shared/requirements.lock and the parent at D/synth. Returns the parent's folder."""
    seed = load_seed(ply)
    seed = seed.model_copy(update={"library": seed.library.model_copy(update={"lockfile": stored_lock})})
    d = tmp_path / "built" / seed.seed_id
    (d / "shared").mkdir(parents=True)
    (d / "shared" / "requirements.lock").write_text(LOCK)
    (d / "seed.json").write_text(seed.model_dump_json())
    (d / "D" / "synth" / "code").mkdir(parents=True)
    return d / "D" / "synth"


@pytest.mark.parametrize("stored", [None, "seed-folder"])
def test_the_audit_installs_the_datasets_own_lock(ply, tmp_path, stored):
    """Copilot / Catherine: the stored seed names no lock on a seed's first build, and the
    seed folder's lock (which may change) on later builds; the audit takes the dataset's."""
    stored_lock = None if stored is None else str(ply / "requirements.lock")
    pdir = _dataset(tmp_path, ply, stored_lock)
    seed = audit.seed_for(pdir)
    assert seed.library.lockfile == str(pdir.parent.parent / "shared" / "requirements.lock")


def test_a_wildcard_or_a_second_specifier_in_the_lock_is_refused(tmp_path, docker):
    for text in ("ply==3.11\nsix==1.*\n", "ply==3.11\nsix==1.16,<2\n"):
        with pytest.raises(RuntimeError, match="not name==version"):
            dockersandbox.ensure_cve_image("pkg:pypi/ply", "3.11", python_version="3.11",
                                           lockfile=_lockfile(tmp_path, text))
    assert docker == []


def test_an_equivalent_spelling_of_the_version_installs_nothing_over_the_lock(tmp_path, docker):
    dockersandbox.ensure_cve_image("pkg:pypi/ply", "3.11.0", python_version="3.11",
                                   lockfile=_lockfile(tmp_path))
    pip = [ln for ln in docker[0]["dockerfile"].splitlines() if "pip install" in ln]
    assert len(pip) == 1 and "--no-deps -r /tmp/requirements.lock" in pip[0]
