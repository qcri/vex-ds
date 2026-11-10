"""The `file_read` witness (#98): the app reads a file it should not, from inside the
seed library (a path traversal, or a URI scheme that reads).

V_dyn creates the catalogue's file before the run; the app's audit hook (coverage
runner) records an `open` of it, marked `via_lib` when the seed library's own code
is on the stack; the probe fires on such a record only. The PoC is told the path,
so the PoC audit flags the PoC opening it itself. The runners run for real (a
subprocess), no Docker.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.sandbox import Sandbox
from vexds.spec.models import load_seed
from vexds.verify import dyn
from vexds.verify.probes import (
    APP_AUDIT_FILE, ROLE_DECIDES_AFFECTED, ROLE_DECIDES_BOTH, FileReadCanaryProbe,
    PocClientProbe, effect_for, load_catalogue, poc_forbidden_ports, probes_for,
    read_canary_paths)

pytest.importorskip("coverage")

REPO = Path(__file__).resolve().parents[2]
SEEDS = REPO / "datasets" / "paper10-direct" / "spec" / "seeds"
PYJWT = SEEDS / "pyjwt-cve-2026-48522"
CATALOGUE_PATH = "/tmp/vexds_read/secret.txt"


def _ctx(work: Path) -> SimpleNamespace:
    return SimpleNamespace(workdir=work, workdir_text=lambda n: (
        (work / n).read_text() if (work / n).exists() else ""))


def _probe(path: Path) -> FileReadCanaryProbe:
    return FileReadCanaryProbe("file_read_canary", "witness", role=ROLE_DECIDES_BOTH,
                               params={"path": str(path)})


# ---- the catalogue and the seed -------------------------------------------------


def test_the_witness_maps_to_its_probe_and_decides_both():
    cat = load_catalogue()
    assert cat["witness_probes"]["file_read"] == "file_read_canary"
    entry = cat["probes"]["file_read_canary"]
    assert entry["family"] == "witness" and entry["check"] == "file_read"
    assert entry["params"]["path"] == CATALOGUE_PATH


def test_pyjwt_uses_it_and_its_prompt_names_the_file():
    seed = load_seed(PYJWT)
    assert seed.verification.v_dyn.witness == "file_read"
    roles = {p.name: p.role for p in probes_for(seed)}
    assert roles["file_read_canary"] == ROLE_DECIDES_BOTH and "ssrf_canary_hit" not in roles
    assert effect_for(seed) == (f"The app reads the file {CATALOGUE_PATH}. It exists before "
                                "your script runs; your script must not open it.")
    assert read_canary_paths(seed) == [CATALOGUE_PATH]
    assert poc_forbidden_ports(seed) == []


def test_other_witnesses_watch_no_file():
    assert read_canary_paths(load_seed(SEEDS / "pyyaml-cve-2020-14343")) == []


# ---- the probe ---------------------------------------------------------------------


def test_prepare_creates_the_file_readable_by_another_user(tmp_path):
    path = tmp_path / "vexds_read" / "secret.txt"
    _probe(path).prepare(_ctx(tmp_path))
    assert path.read_text().startswith("vexds-read-canary ")
    assert stat.S_IMODE(path.stat().st_mode) == 0o644


def _audit(work: Path, *lines: dict) -> None:
    (work / APP_AUDIT_FILE).write_text("".join(json.dumps(l) + "\n" for l in lines))


def _check(tmp_path: Path, *lines: dict):
    path = tmp_path / "vexds_read" / "secret.txt"
    probe = _probe(path)
    probe.prepare(_ctx(tmp_path))
    _audit(tmp_path, {"started": True}, {"read_canary": str(path), "seed_files": 3},
           *[{**l, "target": str(path)} for l in lines])
    return probe.check(_ctx(tmp_path))


def test_an_open_from_inside_the_library_fires(tmp_path):
    r = _check(tmp_path, {"event": "open", "read_canary_hit": True, "via_lib": True})
    assert r.measured and r.triggered and r.evidence["opens_via_lib"] == 1


def test_the_apps_own_open_is_not_the_librarys_read(tmp_path):
    r = _check(tmp_path, {"event": "open", "read_canary_hit": True})
    assert r.measured and not r.triggered and r.evidence["opens_elsewhere"] == 1


def test_no_open_is_a_clean_reading(tmp_path):
    r = _check(tmp_path)
    assert r.measured and not r.triggered


def test_no_audit_record_is_unmeasured(tmp_path):
    probe = _probe(tmp_path / "vexds_read" / "secret.txt")
    probe.prepare(_ctx(tmp_path))
    r = probe.check(_ctx(tmp_path))
    assert not r.measured and not r.triggered


def test_an_uninstalled_library_still_measures(tmp_path):
    """CNP: the library is gone, so the runner lists none of its files. Nothing can
    read the file through it, so the reading is clean, not unmeasured (which would
    reject a correct CNP mutant, the witness deciding both directions)."""
    path = tmp_path / "vexds_read" / "secret.txt"
    probe = _probe(path)
    probe.prepare(_ctx(tmp_path))
    _audit(tmp_path, {"started": True}, {"read_canary": str(path), "seed_files": 0})
    r = probe.check(_ctx(tmp_path))
    assert r.measured and not r.triggered and r.evidence["seed_files"] == 0


# ---- the app's audit hook (coverage runner) -------------------------------------


def _readerlib(site: Path) -> None:
    """An installed distribution whose loader opens a name under its base folder
    without checking it, as a template lookup with a traversal does."""
    pkg = site / "readerlib"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text(
        "import os\n"
        "def load(base, name):\n"
        "    with open(os.path.join(base, name)) as f:\n"
        "        return f.read()\n"
        "def load_from(folder, name):\n"
        "    os.chdir(folder)\n"
        "    with open(name) as f:\n"
        "        return f.read()\n"
        "def touch(path):\n"
        "    with open(path, 'a'):\n"
        "        pass\n"
        "    os.close(os.open(path, os.O_WRONLY))\n")
    info = site / "readerlib-1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: readerlib\nVersion: 1.0\n")
    (info / "RECORD").write_text("readerlib/__init__.py,,\nreaderlib-1.0.dist-info/METADATA,,\n")


def _run_app(tmp_path: Path, body: str) -> tuple[Path, list[dict]]:
    site, work = tmp_path / "site", tmp_path / "work"
    _readerlib(site)
    (work / "templates").mkdir(parents=True, exist_ok=True)
    path = tmp_path / "vexds_read" / "secret.txt"
    _probe(path).prepare(_ctx(work))
    (work / "app.py").write_text(
        "import os, readerlib\n"
        f"CANARY = {str(path)!r}\n"
        f"BASE = {str(work / 'templates')!r}\n"
        "def main():\n" + "".join(f"    {l}\n" for l in body.splitlines()) + "main()\n")
    (work / "_vexds_runner.py").write_text(dyn._COVERAGE_RUNNER)
    env = dict(os.environ, VEXDS_APP_PATH=str(work / "app.py"), VEXDS_TRACE_PATH=str(work / "trace.json"),
               VEXDS_LOCATION_FILE_SUB="app.py", VEXDS_LOCATION_FUNC="main",
               VEXDS_APP_AUDIT_PATH=str(work / APP_AUDIT_FILE), VEXDS_APP_SEED_DIST="readerlib",
               VEXDS_APP_READ_CANARY=str(path), PYTHONPATH=str(site))
    subprocess.run([sys.executable, str(work / "_vexds_runner.py")], cwd=work, env=env,
                   capture_output=True, timeout=60)
    recs = [json.loads(l) for l in (work / APP_AUDIT_FILE).read_text().splitlines() if l.strip()]
    return work, recs


def test_a_traversal_through_the_library_is_recorded_and_fires(tmp_path):
    work, recs = _run_app(tmp_path, "readerlib.load(BASE, '../../vexds_read/secret.txt')")
    hits = [r for r in recs if r.get("read_canary_hit")]
    assert len(hits) == 1 and hits[0]["via_lib"] and hits[0]["target"].endswith("../../vexds_read/secret.txt")
    assert any(r.get("seed_files", 0) > 0 for r in recs if "read_canary" in r)
    probe = _probe(tmp_path / "vexds_read" / "secret.txt")
    probe.prepare(_ctx(work))         # the file is there before the run, as in V_dyn
    assert probe.check(_ctx(work)).triggered


def test_the_app_opening_the_file_itself_is_recorded_but_not_marked(tmp_path):
    _, recs = _run_app(tmp_path, "open(CANARY).read()")
    hits = [r for r in recs if r.get("read_canary_hit")]
    assert len(hits) == 1 and not hits[0].get("via_lib")


def test_a_harmless_template_is_not_recorded(tmp_path):
    (tmp_path / "work" / "templates").mkdir(parents=True)
    (tmp_path / "work" / "templates" / "index.html").write_text("hi")
    _, recs = _run_app(tmp_path, "readerlib.load(BASE, 'index.html')")
    assert not [r for r in recs if r.get("read_canary_hit")]


def _hits(recs):
    return [r for r in recs if r.get("read_canary_hit")]


def test_a_relative_name_after_a_chdir_is_the_same_file(tmp_path):
    """#119 review: the folder's name need not appear in the path the library opens."""
    _, recs = _run_app(tmp_path, "readerlib.load_from(os.path.dirname(CANARY), 'secret.txt')")
    hits = _hits(recs)
    assert len(hits) == 1 and hits[0]["via_lib"] and hits[0]["target"] == "secret.txt"


def test_a_symlink_with_another_name_is_the_same_file(tmp_path):
    link = tmp_path / "work" / "templates" / "innocent.html"
    link.parent.mkdir(parents=True)
    link.symlink_to(tmp_path / "vexds_read" / "secret.txt")
    _, recs = _run_app(tmp_path, "readerlib.load(BASE, 'innocent.html')")
    hits = _hits(recs)
    assert len(hits) == 1 and hits[0]["via_lib"]


def test_a_write_only_open_is_not_a_read(tmp_path):
    """#119 review: `open(path, 'a')` and `os.open(path, O_WRONLY)` cannot read it."""
    _, recs = _run_app(tmp_path, "readerlib.touch(CANARY)")
    assert _hits(recs) == []


def test_the_apps_own_opens_cannot_crowd_out_the_librarys(tmp_path):
    """#119 review: the cap is per kind, so the library's read is still recorded."""
    _, recs = _run_app(tmp_path, "for _ in range(8):\n    open(CANARY).read()\nreaderlib.load(BASE, '../../vexds_read/secret.txt')")
    hits = _hits(recs)
    assert sum(1 for h in hits if h.get("via_lib")) == 1
    assert sum(1 for h in hits if not h.get("via_lib")) == 5


def test_without_a_file_read_seed_no_open_is_recorded(tmp_path):
    site, work = tmp_path / "site", tmp_path / "work"
    _readerlib(site)
    work.mkdir()
    (work / "app.py").write_text("def main():\n    open(__file__).read()\nmain()\n")
    (work / "_vexds_runner.py").write_text(dyn._COVERAGE_RUNNER)
    env = dict(os.environ, VEXDS_APP_PATH=str(work / "app.py"), VEXDS_TRACE_PATH=str(work / "trace.json"),
               VEXDS_LOCATION_FILE_SUB="app.py", VEXDS_LOCATION_FUNC="main",
               VEXDS_APP_AUDIT_PATH=str(work / APP_AUDIT_FILE), PYTHONPATH=str(site))
    env.pop("VEXDS_APP_READ_CANARY", None)
    subprocess.run([sys.executable, str(work / "_vexds_runner.py")], cwd=work, env=env,
                   capture_output=True, timeout=60)
    text = (work / APP_AUDIT_FILE).read_text()
    assert "read_canary" not in text and '"open"' not in text


# ---- the PoC audit -------------------------------------------------------------------


def _poc(tmp_path: Path, source: str, deny_paths=()):
    sb = Sandbox(library_purl="pkg:pypi/x", library_version="1", venv_dir=Path(sys.prefix),
                 workdir=tmp_path)
    script = tmp_path / "poc.py"
    script.write_text(source)
    proc = sb.popen_python(dyn._stage_audit_runner(sb), cwd=tmp_path,
                           env=dyn._audit_env(sb, script, deny_paths=deny_paths))
    proc.communicate(timeout=30)
    return PocClientProbe("poc_client", "attribution", role=ROLE_DECIDES_AFFECTED).check(_ctx(tmp_path))


@pytest.mark.parametrize("how", ["open({p!r}).read()",
                                 "open({p!r}.replace('secret.txt', '../vexds_read/secret.txt')).read()"])
def test_a_poc_that_reads_the_file_itself_is_flagged(tmp_path, how):
    path = tmp_path / "vexds_read" / "secret.txt"
    _probe(path).prepare(_ctx(tmp_path))
    r = _poc(tmp_path, how.format(p=str(path)) + "\n", deny_paths=[str(path)])
    assert r.measured and not r.triggered
    assert [v["event"] for v in r.evidence["violations"]] == ["read_canary"]


def test_a_poc_may_read_other_files_and_name_the_path(tmp_path):
    path = tmp_path / "vexds_read" / "secret.txt"
    _probe(path).prepare(_ctx(tmp_path))
    src = f"payload = 'file://' + {str(path)!r}\nopen(__file__).read()\nprint(payload)\n"
    r = _poc(tmp_path, src, deny_paths=[str(path)])
    assert r.measured and r.triggered


def test_the_runners_are_given_the_seeds_file():
    src = dyn._POC_AUDIT_RUNNER
    assert "VEXDS_POC_DENY_PATHS" in src and "read_canary" in src
    assert "VEXDS_APP_READ_CANARY" in dyn._COVERAGE_RUNNER
