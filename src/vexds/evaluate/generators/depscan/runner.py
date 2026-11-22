#!/usr/bin/env python3
r"""OWASP dep-scan runner: rule-based reachability on the staged program.

dep-scan builds a CycloneDX SBOM with cdxgen, slices the Python code with atom, and
writes a VDR (`sbom-python.vdr.json`). Each vulnerability there carries a
`depscan:insights` property; a package that atom's FrameworkReachability reaches gets
the 'Reachable' (or 'Endpoint-Reachable') insight. So, for the sample's TARGET CVE:

  not in the VDR            -> 'not_found'
  in the VDR, insight       -> 'reached'    (affected)
  in the VDR, no insight    -> 'unreached'

and resources/other_tools_cisa_mapping.json (section depscan) maps the label.

The vulnerability DB is ~5 GB (`depscan-vdb download --scope app --time 10y`: the
default 2020+ window misses older CVEs such as owlmixin's CVE-2017-16618). It lives
in <tool cache>/depscan-vdb and is mounted as VDB_HOME; setup downloads it once.
The slices and reports of each sample stay in <dataset>/tool_workspace/<entry>/<sid>/.
"""

from __future__ import annotations

import json
import logging
import subprocess
import time
from pathlib import Path

from vexds.evaluate.generators.base import ScoreResult
from vexds.evaluate.generators.staging import (CACHE, LeakError, load_mapping, map_label,
                                               require_docker, tool_view)

log = logging.getLogger("depscan.runner")

DEFAULT_IMAGE = "ghcr.io/owasp-dep-scan/dep-scan:v6.3.2"
DEFAULT_ARGS = ["--profile", "research"]
REACHED_INSIGHTS = ("Reachable", "Endpoint-Reachable")


def vdr_label(vdr: dict, cve_id: str) -> tuple[str, list[str]]:
    """(label, insights) of `cve_id` in a dep-scan VDR."""
    for v in vdr.get("vulnerabilities") or []:
        ids = {v.get("id")} | {r.get("id") for r in v.get("references") or []
                               if isinstance(r, dict)}
        if cve_id not in ids:
            continue
        insights: list[str] = []
        for p in v.get("properties") or []:
            if p.get("name") == "depscan:insights" and p.get("value"):
                insights += [s.strip() for s in p["value"].replace("\\n", "\n").splitlines()
                             if s.strip()]
        reached = any(any(r in s for r in REACHED_INSIGHTS) for s in insights)
        return ("reached" if reached else "unreached"), insights
    return "not_found", []


class DepScanRunner:
    """Scores samples by dep-scan reachability (generators.base.GeneratorRunner)."""

    def __init__(self, spec, dataset: Path):
        self.spec = spec
        self.dataset = Path(dataset)
        self.image = spec.raw.get("image", DEFAULT_IMAGE)
        self.args = list(spec.raw.get("args") or DEFAULT_ARGS)
        self.vdb = CACHE / "depscan-vdb"
        self.work = self.dataset / "tool_workspace" / spec.name
        self.timeout = int(spec.raw.get("timeout", 1800))
        self.mapping = load_mapping("depscan")

    def preflight(self) -> None:
        require_docker("dep-scan")

    def setup(self) -> None:
        subprocess.run(["docker", "pull", "-q", self.image], capture_output=True, text=True)
        if not (self.vdb / "data.vdb6").is_file():
            log.info("dep-scan: downloading the app vdb (10y) into %s (~5 GB, once)", self.vdb)
            self.vdb.mkdir(parents=True, exist_ok=True)
            subprocess.run(["docker", "run", "--rm", "-e", "VDB_HOME=/vdb",
                            "-v", f"{self.vdb.resolve()}:/vdb", "--entrypoint", "depscan-vdb",
                            self.image, "download", "--scope", "app", "--time", "10y"],
                           check=True)

    def teardown(self) -> None:
        pass

    def score(self, sample: dict, prepared) -> ScoreResult:
        t0 = time.monotonic()
        sdir = self.work / sample["sample_id"]
        try:
            src = tool_view(sample, self.dataset, prepared.stage_dir, sdir / "src",
                            manifest_as_txt=True)
        except LeakError as e:
            return ScoreResult(None, None, None, None, rc=5, elapsed=time.monotonic() - t0,
                               raw_blob={"error": str(e)})
        reports = sdir / "reports"
        reports.mkdir(parents=True, exist_ok=True)
        argv = ["docker", "run", "--rm", "-e", "VDB_HOME=/vdb", "-e", "FETCH_LICENSE=false",
                "-v", f"{self.vdb.resolve()}:/vdb",
                "-v", f"{src.resolve()}:/app",
                "-v", f"{reports.resolve()}:/reports",
                self.image, "depscan", "--src", "/app", "-t", "python",
                "--reports-dir", "/reports", "--no-banner", *self.args]
        try:
            cp = subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return ScoreResult(None, None, None, None, rc=-1, elapsed=time.monotonic() - t0,
                               raw_blob={"error": "dep-scan timed out"})
        (sdir / "depscan.log").write_text(cp.stdout + cp.stderr)
        elapsed = time.monotonic() - t0
        vdr_path = reports / "sbom-python.vdr.json"
        if not vdr_path.is_file():
            return ScoreResult(None, None, None, None, rc=cp.returncode or 1, elapsed=elapsed,
                               raw_blob={"error": "no VDR written",
                                         "log_tail": (cp.stdout + cp.stderr)[-1000:]})
        label, insights = vdr_label(json.loads(vdr_path.read_text()), sample["cve_id"])
        status, just = map_label(self.mapping, label)
        reachables = reports / "python-reachables.slices.json"
        return ScoreResult(
            status_raw=label, label_raw=label,
            mapped_status=status, mapped_justification=just,
            rc=0, elapsed=elapsed,
            raw_blob={"target_cve": sample["cve_id"], "insights": insights,
                      "reachable_slices_bytes": (reachables.stat().st_size
                                                 if reachables.is_file() else None),
                      "image": self.image, "args": self.args,
                      "reports_dir": str(reports), "elapsed_s": round(elapsed, 1)},
        )
