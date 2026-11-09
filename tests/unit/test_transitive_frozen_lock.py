"""A synthetic transitive seed has no `app:` block and no hand-made lock (#111).

The build resolves the library with today's dependencies, as a direct seed's image
does, freezes the result into a lock (`freeze_cve_image`) and makes the `app:` block
around it (`_synthetic_app`), so #108's closure path (image, CNP, replay,
manifests) runs unchanged. Pure Python: Docker is stubbed.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from vexds.build import run as run_rq1
from vexds.sandbox import docker as dockersandbox
from vexds.spec.models import Seed

REPO = Path(__file__).resolve().parents[2]
TRANSITIVE = REPO / "datasets/paper10/spec/seeds/banks_cve_2026_44209_transitive.yaml"


def _no_app_seed() -> Seed:
    doc = yaml.safe_load(TRANSITIVE.read_text())
    del doc["app"]
    return Seed.model_validate(doc)


def test_the_lock_keeps_only_exact_pins_under_a_header():
    lock = dockersandbox.pinned_lock("banks==2.4.1\nJinja2==3.1.6\n\n", "pip freeze of banks==2.4.1")
    assert lock == "# pip freeze of banks==2.4.1\nbanks==2.4.1\nJinja2==3.1.6\n"


@pytest.mark.parametrize("line", ["foo @ file:///tmp/foo-1.0.tar.gz", "-e git+https://x/y#egg=y"])
def test_a_freeze_line_pip_cannot_reinstall_is_refused(line):
    with pytest.raises(RuntimeError, match="not name==version"):
        dockersandbox.pinned_lock(f"banks==2.4.1\n{line}\n", "h")


def test_the_freeze_reads_the_apps_python_without_coverage(monkeypatch):
    seen = {}
    monkeypatch.setattr(dockersandbox, "ensure_cve_image",
                        lambda purl, version, **kw: seen.update(kw, purl=purl) or "img:tag")

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return SimpleNamespace(returncode=0, stdout="banks==2.4.1\nJinja2==3.1.6\n", stderr="")
    monkeypatch.setattr(dockersandbox.subprocess, "run", fake_run)

    lock = dockersandbox.freeze_cve_image("pkg:pypi/banks", "2.4.1", extra_reqs=["griffe<1"],
                                          python_version="3.11")
    assert seen["extra_reqs"] == ["griffe<1"] and seen["python_version"] == "3.11"
    cmd = seen["cmd"]
    assert cmd[:6] == ["docker", "run", "--rm", "--network", "none", "--entrypoint"]
    assert cmd[6:9] == ["python", "img:tag", "-m"]          # the system Python, not the harness venv
    assert cmd[cmd.index("--exclude") + 1] == "coverage"
    assert lock.splitlines() == ["# pip freeze of banks==2.4.1 griffe<1", "banks==2.4.1", "Jinja2==3.1.6"]


def test_the_build_makes_the_app_block_around_the_lock(tmp_path):
    seed = _no_app_seed()
    lock = tmp_path / "requirements.lock"
    app = run_rq1._synthetic_app(seed, lock).app
    assert app.lockfile == str(lock)
    assert app.source == str(tmp_path) + "/"
    assert app.library_pin == f"banks=={seed.library.version}"   # what the fixed run swaps
    assert app.deps is None and app.consumer is None            # SYNTH's closure adds M
    assert seed.app is None                                      # the loaded seed is untouched


def test_a_synthetic_transitive_seed_is_frozen_then_staged(tmp_path, monkeypatch):
    seed = _no_app_seed()
    monkeypatch.setattr(dockersandbox, "freeze_cve_image",
                        lambda *a, **kw: "# h\nbanks==2.4.1\n")
    lock = run_rq1._freeze_dependencies(seed, tmp_path / "freeze")
    assert lock.read_text() == "# h\nbanks==2.4.1\n"
    tseed = run_rq1._synthetic_app(seed, lock)
    code, staged_lock, _ = run_rq1._stage_closure(tseed, tmp_path / "stage", {"app.py": "x = 1\n"},
                                                  Path(tseed.app.lockfile))
    assert staged_lock.read_text() == lock.read_text()


def test_run_seed_refuses_a_synthetic_transitive_seed_it_cannot_stage(tmp_path):
    doc = yaml.safe_load(TRANSITIVE.read_text())
    del doc["app"]
    path = tmp_path / "banks_transitive.yaml"
    path.write_text(yaml.safe_dump(doc))
    with pytest.raises(ValueError, match="--synthesize or --reuse-app"):
        run_rq1.run_seed(str(path), tmp_path / "out", retry_app=1, retry_poc=1,
                         cost_in=0, cost_out=0)
    assert not (tmp_path / "out").exists()                      # refused before any folder
