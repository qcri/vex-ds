"""The `file_read` witness (#98): the app reads a file it should not, from inside the
seed library (a path traversal, or a URI scheme that reads).

V_dyn plants the file before the run (`effects.ReadCanary`); the chain tracer's audit hook
writes an `open` of it (`audit` event, `canary: true`), marked `via_lib` when Lib's own code
is on the stack; Eff counts such an event only. The PoC is told the path, so the PoC tracer
flags the PoC opening it itself. The bootstrap and the tracer run for real (a subprocess),
no Docker.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from vexds.sandbox import Sandbox
from vexds.spec.models import load_seed
from vexds.verify import dyn
from vexds.verify.chain import effects as E
from vexds.verify.chain import observe
from vexds.verify.chain.record import RunRecord, load_chain_events

REPO = Path(__file__).resolve().parents[2]
SEEDS = REPO / "datasets" / "paper10-direct" / "spec" / "seeds"
PYJWT = SEEDS / "pyjwt-cve-2026-48522"
CHAIN = Path(dyn.__file__).resolve().parent / "chain"


# ---- the seed and the prompt ----------------------------------------------------------


def test_pyjwt_uses_it_and_its_prompt_names_the_file():
    seed = load_seed(PYJWT)
    assert seed.verification.v_dyn.witness == "file_read"
    assert isinstance(E.channel_for(seed), E.ReadCanary)
    assert E.effect_text(seed) == (f"The app reads the file {E.READ_CANARY}. It exists before "
                                   "your script runs; your script must not open it.")
    assert E.read_canary_paths(seed) == [E.READ_CANARY]
    assert E.poc_forbidden_ports(seed) == []


def test_other_witnesses_watch_no_file():
    assert E.read_canary_paths(load_seed(SEEDS / "pyyaml-cve-2020-14343")) == []


def test_prepare_creates_the_file_readable_by_another_user(tmp_path):
    path = tmp_path / "vexds_read" / "secret.txt"
    E.ReadCanary(str(path)).prepare()
    assert path.read_text().startswith("vexds-read-canary ")
    assert stat.S_IMODE(path.stat().st_mode) == 0o644


# ---- the tracer's audit hook, in P ----------------------------------------------------


def _readerlib(site: Path) -> None:
    """An installed library whose loader opens a name under its base folder without
    checking it, as a template lookup with a traversal does."""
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


def _run_app(tmp_path: Path, body: str, *, canary: bool = True) -> tuple[RunRecord, E.ReadCanary]:
    """P (app.py, calling `body`) run through V_dyn's bootstrap and the tracer, with Lib =
    readerlib; returns the run record (chain and the canary's effects) and the channel."""
    site, work = tmp_path / "site", tmp_path / "work"
    _readerlib(site)
    (work / "templates").mkdir(parents=True, exist_ok=True)
    path = tmp_path / "vexds_read" / "secret.txt"
    channel = E.ReadCanary(str(path))
    channel.prepare()
    (work / "app.py").write_text(
        "import os, readerlib\n"
        f"CANARY = {str(path)!r}\n"
        f"BASE = {str(work / 'templates')!r}\n"
        "def main():\n" + "".join(f"    {l}\n" for l in body.splitlines()) + "main()\n")
    shutil.copyfile(CHAIN / "tracer.py", work / dyn.TRACER_FILE)
    shutil.copyfile(CHAIN / "bootstrap.py", work / dyn.BOOT_FILE)
    out = work / "_vexds_chain.jsonl"
    (work / dyn.CHAIN_CONFIG_FILE).write_text(json.dumps({
        "out": str(out), "lib_top": "readerlib", "entry": {}, "root_cause": [], "sink": [],
        "site_files": [], "read_canary": [str(path)] if canary else []}))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV"))}
    env.update(VEXDS_CHAIN_CONFIG=str(work / dyn.CHAIN_CONFIG_FILE), VEXDS_APP_PATH=str(work / "app.py"),
               PYTHONPATH=str(site))
    subprocess.run([sys.executable, dyn.BOOT_FILE], cwd=work, env=env, capture_output=True, timeout=60)
    chain = load_chain_events(out)
    return RunRecord("x_a", "vuln", None, chain, channel.events(chain), []), channel


def _canary_opens(rec: RunRecord) -> list[dict]:
    return [e for e in rec.chain if e["ev"] == "audit" and e.get("canary")]


def test_a_traversal_through_the_library_is_the_effect(tmp_path):
    rec, _ = _run_app(tmp_path, "readerlib.load(BASE, '../../vexds_read/secret.txt')")
    (hit,) = _canary_opens(rec)
    assert hit["via_lib"] and hit["args"].endswith("../../vexds_read/secret.txt")
    (ev,) = observe.eff(rec)
    assert ev.channel == E.FILE_READ_CANARY and ev.t == hit["t"]


def test_the_app_opening_the_file_itself_is_recorded_but_is_no_effect(tmp_path):
    rec, _ = _run_app(tmp_path, "open(CANARY).read()")
    (hit,) = _canary_opens(rec)
    assert not hit["via_lib"] and observe.eff(rec) == []


def test_a_harmless_template_is_not_recorded(tmp_path):
    (tmp_path / "work" / "templates").mkdir(parents=True)
    (tmp_path / "work" / "templates" / "index.html").write_text("hi")
    rec, _ = _run_app(tmp_path, "readerlib.load(BASE, 'index.html')")
    assert _canary_opens(rec) == [] and observe.eff(rec) == []


def test_a_relative_name_after_a_chdir_is_the_same_file(tmp_path):
    """#119 review: the folder's name need not appear in the path the library opens."""
    rec, _ = _run_app(tmp_path, "readerlib.load_from(os.path.dirname(CANARY), 'secret.txt')")
    (hit,) = _canary_opens(rec)
    assert hit["via_lib"] and hit["args"] == "secret.txt"


def test_a_symlink_with_another_name_is_the_same_file(tmp_path):
    link = tmp_path / "work" / "templates" / "innocent.html"
    link.parent.mkdir(parents=True)
    link.symlink_to(tmp_path / "vexds_read" / "secret.txt")
    rec, _ = _run_app(tmp_path, "readerlib.load(BASE, 'innocent.html')")
    (hit,) = _canary_opens(rec)
    assert hit["via_lib"]


def test_a_write_only_open_is_not_a_read(tmp_path):
    """#119 review: `open(path, 'a')` and `os.open(path, O_WRONLY)` cannot read it."""
    rec, _ = _run_app(tmp_path, "readerlib.touch(CANARY)")
    assert _canary_opens(rec) == []


def test_the_apps_own_opens_cannot_crowd_out_the_librarys(tmp_path):
    """#119 review: the cap is per kind, so the library's read is still recorded."""
    rec, _ = _run_app(tmp_path, "for _ in range(15):\n    open(CANARY).read()\n"
                                "readerlib.load(BASE, '../../vexds_read/secret.txt')")
    hits = _canary_opens(rec)
    assert sum(1 for h in hits if h["via_lib"]) == 1
    assert sum(1 for h in hits if not h["via_lib"]) == 10


def test_without_a_file_read_seed_no_open_is_marked_a_canary(tmp_path):
    rec, _ = _run_app(tmp_path, "open(CANARY).read()", canary=False)
    assert _canary_opens(rec) == []


# ---- the PoC tracer -------------------------------------------------------------------


def _poc(tmp_path: Path, source: str, deny_paths=()):
    sb = Sandbox(library_purl="pkg:pypi/x", library_version="1", venv_dir=Path(sys.prefix),
                 workdir=tmp_path)
    script = tmp_path / "poc.py"
    script.write_text(source)
    proc = sb.popen_python(dyn._stage_audit_runner(sb), cwd=tmp_path,
                           env=dyn._audit_env(sb, script, benign=False, deny_paths=deny_paths))
    proc.communicate(timeout=30)
    return dyn._poc_actions(tmp_path / dyn.POC_TRACE_FILE)


@pytest.mark.parametrize("how", ["open({p!r}).read()",
                                 "open({p!r}.replace('secret.txt', '../vexds_read/secret.txt')).read()"])
def test_a_poc_that_reads_the_file_itself_is_flagged(tmp_path, how):
    path = tmp_path / "vexds_read" / "secret.txt"
    E.ReadCanary(str(path)).prepare()
    actions = _poc(tmp_path, how.format(p=str(path)) + "\n", deny_paths=[str(path)])
    assert [a["event"] for a in actions] == ["read_canary"]


def test_a_poc_may_read_other_files_and_name_the_path(tmp_path):
    path = tmp_path / "vexds_read" / "secret.txt"
    E.ReadCanary(str(path)).prepare()
    src = f"payload = 'file://' + {str(path)!r}\nopen(__file__).read()\nprint(payload)\n"
    assert _poc(tmp_path, src, deny_paths=[str(path)]) == []


def test_both_tracers_are_given_the_seeds_file():
    assert "VEXDS_POC_DENY_PATHS" in dyn._POC_AUDIT_RUNNER and "read_canary" in dyn._POC_AUDIT_RUNNER
    assert "read_canary" in (CHAIN / "tracer.py").read_text()
