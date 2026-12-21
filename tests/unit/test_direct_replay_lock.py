"""A direct sample's replay installs the versions it was admitted with (2026-11-10).

The build freezes the per-CVE image the parent was verified in into the seed's
shared/requirements.lock (`_freeze_dependencies`, as for a synthetic transitive
seed); replay installs that lock with `--no-deps`. requirements.txt, the manifest a
VEX tool reads, keeps its text. A sample built before the lock replays as before.
Pure Python: Docker is stubbed.
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.build import run as run_rq1
from vexds.build.synth import SynthResult
from vexds.sandbox import docker as dockersandbox
from vexds.spec.models import VexJustification, load_seed
from vexds.store import progstore

REPO = Path(__file__).resolve().parents[2]
DIRECT_SEED = REPO / "tests" / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"
LOCK = "# pip freeze of PyYAML==5.3.1\nPyYAML==5.3.1\n"


@pytest.fixture
def seed():
    return load_seed(DIRECT_SEED)


def _build(tmp_path, seed, monkeypatch, *, lock: bool = True) -> Path:
    """A direct seed's dataset folder as the build leaves it: shared files, the
    frozen lock (unless `lock` is False: a sample built before it), the parent."""
    seed_dir = tmp_path / "ds" / seed.seed_id
    progstore.write_shared(seed_dir, seed, poc_py="print('poc')\n")
    if lock:
        seen = {}
        monkeypatch.setattr(dockersandbox, "freeze_cve_image",
                            lambda purl, version, **kw: seen.update(kw, purl=purl,
                                                                    version=version) or LOCK)
        run_rq1._freeze_dependencies(seed, seed_dir / progstore.SHARED_DIR)
        # The image the parent was verified in: same library, extras and interpreter.
        assert (seen["purl"], seen["version"]) == (seed.library.purl, seed.library.version)
        assert seen["extra_reqs"] == seed.library.extra_reqs
        assert seen["python_version"] == seed.library.python_version
    return progstore.materialize(seed_dir / "synth", source="import yaml\n", seed=seed)


def _context(tmp_path, pdir, justification=None) -> Path:
    return progstore.assemble_context(
        pdir, tmp_path / f"ctx-{justification or 'affected'}",
        expect_affected=justification is None,
        justification=justification.value if justification else None)


def test_the_build_freezes_a_direct_seed_into_shared(tmp_path, seed, monkeypatch):
    pdir = _build(tmp_path, seed, monkeypatch)
    assert (pdir.parent / "shared" / "requirements.lock").read_text() == LOCK


def test_requirements_txt_keeps_its_text(tmp_path, seed, monkeypatch):
    before = progstore.program_requirements(
        _build(tmp_path / "old", seed, monkeypatch, lock=False), seed)
    pdir = _build(tmp_path / "new", seed, monkeypatch)
    assert progstore.program_requirements(pdir, seed) == before
    assert progstore.build_manifest(seed, pdir / "code") == before[1]
    ctx = _context(tmp_path, pdir)
    assert (ctx / "requirements.txt").read_text() == before[1]
    # The lock is not where the verifier or the realism metric read a manifest.
    assert not (ctx / "requirements.lock").exists()
    assert (ctx / progstore.REPLAY_LOCK_CONTEXT_DIR / "requirements.lock").read_text() == LOCK


def test_replay_installs_the_lock_without_resolving(tmp_path, seed, monkeypatch):
    dockerfile = (_context(tmp_path, _build(tmp_path, seed, monkeypatch)) / "Dockerfile").read_text()
    lines = dockerfile.splitlines()
    pip = [ln for ln in lines if "pip install" in ln]
    assert pip == [f"RUN {dockersandbox.pip_cache(LOCK)} pip install --disable-pip-version-check "
                   "--no-deps -r /tmp/requirements.lock && rm /tmp/requirements.lock"]
    assert "requirements.txt" not in dockerfile
    # The lock leaves /app before the app's user gets it.
    assert lines.index("COPY . .") < lines.index(
        f"RUN rm -rf /app/{progstore.REPLAY_LOCK_CONTEXT_DIR} && chown -R {dockersandbox.REPLAY_USER} /app")


def test_a_sample_built_before_the_lock_replays_as_before(tmp_path, seed, monkeypatch):
    pdir = _build(tmp_path, seed, monkeypatch, lock=False)
    deps = progstore.program_requirements(pdir, seed)[1]
    ctx = _context(tmp_path, pdir)
    assert (ctx / "Dockerfile").read_text() == progstore._direct_dockerfile(
        progstore.harness_base_tag(progstore.effective_pyver(seed.library.python_version)), deps=deps)
    assert not (ctx / progstore.REPLAY_LOCK_CONTEXT_DIR).exists()


def test_cnp_uninstalls_the_library_after_the_lock(tmp_path, seed, monkeypatch):
    pdir = _build(tmp_path, seed, monkeypatch)
    lines = (_context(tmp_path, pdir, VexJustification.component_not_present)
             / "Dockerfile").read_text().splitlines()
    install = next(i for i, ln in enumerate(lines) if "-r /tmp/requirements.lock" in ln)
    uninstall = next(i for i, ln in enumerate(lines) if "pip uninstall -y pyyaml" in ln)
    assert install < uninstall < lines.index("COPY . .")


def test_vcnp_copies_its_library_files_over_the_locked_install(tmp_path, seed, monkeypatch):
    pdir = _build(tmp_path, seed, monkeypatch)
    mut = pdir.parent / "mut-vcnp"
    progstore.materialize(mut, source="import yaml\n", seed=seed)
    progstore.write_library(mut, {"yaml/constructor.py": "def f(): pass\n"},
                            {"originals": {}}, "/usr/local/lib/python3.11/site-packages")
    lines = (_context(tmp_path, mut, VexJustification.vulnerable_code_not_present)
             / "Dockerfile").read_text().splitlines()
    install = next(i for i, ln in enumerate(lines) if "-r /tmp/requirements.lock" in ln)
    vcnp = next(i for i, ln in enumerate(lines) if "install.py" in ln)
    assert install < vcnp < lines.index("COPY . .")


# ---- the build's wiring (#118 review): run_seed itself writes the lock ----

class _Stop(Exception):
    """Ends the stubbed build at the first step after the freeze."""


def _stub_build(monkeypatch, tmp_path, freeze):
    """A direct seed's build up to its admitted parent, stubbed: SYNTH admits, the
    fixed run (when asked for) is clean, `freeze` stands in for `freeze_cve_image`. Returns the order
    of the steps; the build stops at the parent's archive, the first record."""
    order = []

    @contextmanager
    def fake_open_sandbox(purl, version, **kwargs):
        wd = tmp_path / "workdir"
        wd.mkdir(exist_ok=True)
        yield SimpleNamespace(workdir=wd)

    synth = SynthResult(app_files={"app.py": "import yaml\n"}, poc_py="print('poc')\n")
    monkeypatch.setattr(run_rq1, "SEEDS_DIR", DIRECT_SEED.parent)
    monkeypatch.setattr(run_rq1, "open_sandbox", fake_open_sandbox)
    monkeypatch.setattr(run_rq1, "synth_with_retry", lambda *a, **kw: {
        "synth": synth, "aff_verdict": SimpleNamespace(), "attempts": []})
    monkeypatch.setattr(run_rq1, "fixed_run", lambda sb, seed: order.append("fixed_run") or {"state": "clean"})
    monkeypatch.setattr(run_rq1, "fixed_state", lambda reading: "clean")
    monkeypatch.setattr(run_rq1, "record_fixed_reading", lambda aff, reading: None)

    def fake_freeze(purl, version, **kw):
        order.append("freeze")
        return freeze()
    monkeypatch.setattr(dockersandbox, "freeze_cve_image", fake_freeze)

    def fake_archive(*a, **kw):
        order.append("archive")
        raise _Stop
    monkeypatch.setattr(run_rq1, "_archive_program", fake_archive)
    monkeypatch.setattr(run_rq1, "write_sample", lambda *a, **kw: order.append("sample"))
    return order


def test_run_seed_freezes_an_admitted_direct_parent_after_the_fixed_run(tmp_path, seed, monkeypatch):
    order = _stub_build(monkeypatch, tmp_path, lambda: LOCK)
    with pytest.raises(_Stop):
        run_rq1.run_seed(seed.seed_id, tmp_path / "out", retry_app=1, retry_poc=1,
                         cost_in=0, cost_out=0, fixed_run_on=True)
    assert order == ["fixed_run", "freeze", "archive"]
    assert (tmp_path / "out" / seed.seed_id / "shared" / "requirements.lock").read_text() == LOCK


def test_a_freeze_failure_stops_the_build_before_any_record(tmp_path, seed, monkeypatch):
    def broken():
        raise RuntimeError("pip freeze gave lines that are not name==version")
    order = _stub_build(monkeypatch, tmp_path, broken)
    with pytest.raises(RuntimeError, match="not name==version"):
        run_rq1.run_seed(seed.seed_id, tmp_path / "out", retry_app=1, retry_poc=1,
                         cost_in=0, cost_out=0)
    assert order == ["freeze"]          # no fixed run by default (#186); no program archived, no sample
    shared = tmp_path / "out" / seed.seed_id / "shared"
    assert not (shared / "requirements.lock").exists()
