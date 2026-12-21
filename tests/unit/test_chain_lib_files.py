"""Which frames are Lib's (the tracer's `via_lib`): its distribution's own files, from the
RECORD (#105 review: a namespace folder such as google/ is shared with other distributions,
whose frames must not count as the seed library's). With no RECORD, the top package's
folders, and a `resolve` event says so. The real tracer in a subprocess, no Docker."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from vexds.verify.chain.record import load_chain_events
from vexds.verify.chain.seedchain import lib_dist

TRACER = Path(__file__).resolve().parents[2] / "src" / "vexds" / "verify" / "chain" / "tracer.py"
SPAWN = "import os\ndef run():\n    os.system('true')\n"


def _site(root: Path) -> Path:
    """Two distributions sharing the namespace `ns/`: nsseed (ns/seed) and nsother (ns/other)."""
    site = root / "site-packages"
    for name, sub in (("nsseed", "seed"), ("nsother", "other")):
        (site / "ns" / sub).mkdir(parents=True)
        (site / "ns" / sub / "__init__.py").write_text(SPAWN)
        info = site / f"{name}-1.0.dist-info"
        info.mkdir()
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
        (info / "RECORD").write_text(f"ns/{sub}/__init__.py,,\n{name}-1.0.dist-info/METADATA,,\n")
    return site


def _run(tmp_path: Path, dist: str) -> list[dict]:
    site = _site(tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    shutil.copy(TRACER, work / "tracer.py")
    (work / "app.py").write_text("import ns.seed, ns.other\nns.seed.run()\nns.other.run()\n")
    out = work / "chain.jsonl"
    (work / "cfg.json").write_text(json.dumps({"out": str(out), "lib_top": "ns", "lib_dist": dist,
                                               "entry": {}, "root_cause": [], "sink": "entry"}))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV"))}
    env.update(PYTHONPATH=str(site), VEXDS_CHAIN_CONFIG=str(work / "cfg.json"))
    proc = subprocess.run([sys.executable, "tracer.py", "app.py"], cwd=work, env=env,
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    return load_chain_events(out)


def _spawns(events):
    return [e["via_lib"] for e in events if e["ev"] == "audit" and e["event"] == "os.system"]


def test_only_the_seed_distributions_own_files_are_lib(tmp_path):
    events = _run(tmp_path, "nsseed")
    (res,) = [e for e in events if e["ev"] == "resolve" and e["role"] == "lib"]
    assert res["found"] is True and res["files"] == 1
    assert _spawns(events) == [True, False]          # ns.seed is Lib, ns.other is not


def test_without_a_record_the_top_packages_folders_are_lib_and_it_says_so(tmp_path):
    events = _run(tmp_path, "no-such-dist")
    (res,) = [e for e in events if e["ev"] == "resolve" and e["role"] == "lib"]
    assert res["found"] is False and "no RECORD" in res["reason"]
    assert _spawns(events) == [True, True]


def test_the_distribution_comes_from_the_seeds_purl():
    from types import SimpleNamespace as NS
    assert lib_dist(NS(library=NS(purl="pkg:pypi/google-auth"))) == "google-auth"
    assert lib_dist(NS(library=NS(purl="pkg:npm/x"))) == ""
