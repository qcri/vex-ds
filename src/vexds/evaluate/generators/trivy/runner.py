#!/usr/bin/env python3
r"""Trivy runner: a package-presence VEX baseline.

For each sample it runs `trivy fs --scanners vuln` on the sample's repository view
(staging.tool_view: code + manifests) and asks one question: does Trivy report the sample's TARGET CVE?
-> 'found' (affected) else 'not_found' (not_affected, no justification). Like
OSV-Scanner it never reads the code, so a seed's affected and not_affected variants
get the same verdict.

Runs the pinned image from the registry entry (`image:`); the vulnerability DB is
cached in <tool cache>/trivy so only the first sample downloads it.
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

log = logging.getLogger("trivy.runner")

DEFAULT_IMAGE = "aquasec/trivy:0.75.0"


def found_ids(report: dict) -> set[str]:
    """Every vulnerability id (and alias) Trivy reports, over all its results."""
    ids: set[str] = set()
    for r in report.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            if v.get("VulnerabilityID"):
                ids.add(v["VulnerabilityID"])
            ids.update(v.get("VendorIDs") or [])
    return ids


class TrivyRunner:
    """Scores samples by Trivy package presence (generators.base.GeneratorRunner)."""

    def __init__(self, spec, dataset: Path):
        self.spec = spec
        self.dataset = Path(dataset)
        self.image = spec.raw.get("image", DEFAULT_IMAGE)
        self.cache = CACHE / "trivy"
        self.work = self.dataset / "tool_workspace" / spec.name
        self.mapping = load_mapping("scanner")

    def preflight(self) -> None:
        require_docker("Trivy")

    def setup(self) -> None:
        self.cache.mkdir(parents=True, exist_ok=True)
        subprocess.run(["docker", "pull", "-q", self.image], capture_output=True, text=True)

    def teardown(self) -> None:
        pass

    def _scan(self, src: Path) -> tuple[int, dict | None, str]:
        argv = ["docker", "run", "--rm",
                "-v", f"{src.resolve()}:/src:ro",
                "-v", f"{self.cache.resolve()}:/root/.cache/trivy",
                self.image, "fs", "--scanners", "vuln", "--format", "json", "--quiet", "/src"]
        try:
            cp = subprocess.run(argv, capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            return -1, None, "trivy timed out"
        if cp.returncode != 0:
            return cp.returncode, None, (cp.stdout + cp.stderr)[-1000:]
        try:
            return 0, json.loads(cp.stdout), ""
        except json.JSONDecodeError:
            return 1, None, (cp.stdout + cp.stderr)[-1000:]

    def score(self, sample: dict, prepared) -> ScoreResult:
        t0 = time.monotonic()
        try:
            src = tool_view(sample, self.dataset, prepared.stage_dir,
                            self.work / sample["sample_id"], manifest_as_txt=True)
        except LeakError as e:
            return ScoreResult(None, None, None, None, rc=5, elapsed=time.monotonic() - t0,
                               raw_blob={"error": str(e)})
        rc, report, err = self._scan(src)
        elapsed = time.monotonic() - t0
        if report is None:
            return ScoreResult(None, None, None, None, rc=rc or 1, elapsed=elapsed,
                               raw_blob={"error": err or "trivy failed"})
        found = found_ids(report)
        label = "found" if sample["cve_id"] in found else "not_found"
        status, just = map_label(self.mapping, label)
        return ScoreResult(
            status_raw=label, label_raw=label,
            mapped_status=status, mapped_justification=just,
            rc=0, elapsed=elapsed,
            raw_blob={"target_cve": sample["cve_id"], "found": label == "found",
                      "ids_found": sorted(found)[:60], "image": self.image,
                      "elapsed_s": round(elapsed, 1)},
        )
