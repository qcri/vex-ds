#!/usr/bin/env python3
r"""OSV-Scanner runner — a package-presence VEX baseline.

For each sample it scans the staged manifest (`requirements.lock` when staging wrote
one, else `requirements.txt`: see `_manifest`) with Google's OSV-Scanner and asks a
single question: is the sample's TARGET CVE known for this (package, version)?
-> 'affected'; otherwise -> 'not_affected'. It never inspects the consumer code, so a
seed's affected and not_affected variants get the SAME verdict (same manifest), and it
produces NO CISA justification. That is
the point: it shows what a database/SBOM scanner — the dominant VEX tool class —
can and cannot do, as a floor under the code-aware generators.

Runs OSV-Scanner via its official Docker image by default (honours "in a docker",
no local install); set VEXDS_OSV_BIN to a local `osv-scanner` binary to use that
instead (faster, no per-scan container start).

Note: OSV-Scanner's reachability/call-analysis is Go/Rust only, so on our Python
samples it operates in pure package-presence mode — it cannot reach the
`vulnerable_code_not_in_execute_path` / `cannot_be_controlled_by_adversary`
justifications by design.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import time
from pathlib import Path

from vexds.evaluate.generators.base import ScoreResult

log = logging.getLogger("osv.runner")

OSV_IMAGE = os.environ.get("VEXDS_OSV_IMAGE", "ghcr.io/google/osv-scanner:latest")
OSV_BIN = os.environ.get("VEXDS_OSV_BIN")     # if set, use this local binary instead of Docker


class OsvScannerRunner:
    """Scores samples by OSV-database package-presence (generators.base.GeneratorRunner)."""

    def __init__(self, spec, dataset: Path):
        self.spec = spec
        self.dataset = Path(dataset)
        self.use_docker = not OSV_BIN

    # ── lifecycle ─────────────────────────────────────────────────────────────

    def preflight(self) -> None:
        if OSV_BIN:
            if not Path(OSV_BIN).exists():
                raise SystemExit(f"VEXDS_OSV_BIN={OSV_BIN} does not exist")
            return
        # Docker path: docker must be available; the image is pulled at setup.
        cp = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                            capture_output=True, text=True)
        if cp.returncode != 0:
            raise SystemExit("docker not available for OSV-Scanner; install docker "
                             "or set VEXDS_OSV_BIN to a local osv-scanner binary")

    def setup(self) -> None:
        if self.use_docker:
            log.info("OSV-Scanner via docker image %s", OSV_IMAGE)
            subprocess.run(["docker", "pull", OSV_IMAGE], capture_output=True, text=True)
        else:
            log.info("OSV-Scanner via binary %s", OSV_BIN)

    def teardown(self) -> None:
        pass

    # ── scan ──────────────────────────────────────────────────────────────────

    def _scan(self, req_path: Path) -> tuple[int, dict | None, str]:
        """Run OSV-Scanner on one manifest (requirements.txt or requirements.lock, both read
        with the requirements.txt parser: `-L requirements.txt:<path>`); return
        (rc, parsed_json, log).

        OSV-Scanner exits 1 when vulns ARE found (normal), 0 when none, >1 on a
        real error — so we parse JSON on 0/1 and only treat >1 (or unparseable) as
        a failure."""
        if self.use_docker:
            argv = [
                "docker", "run", "--rm", "-v", f"{req_path.parent.resolve()}:/src:ro",
                OSV_IMAGE, "scan", "source",
                "-L", "requirements.txt:/src/" + req_path.name,
                "--format", "json",
            ]
        else:
            argv = [OSV_BIN, "scan", "source",
                    "-L", f"requirements.txt:{req_path}", "--format", "json"]
        try:
            cp = subprocess.run(argv, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            return -1, None, "osv-scanner timed out"
        out = cp.stdout or ""
        if cp.returncode not in (0, 1):
            return cp.returncode, None, (out + cp.stderr)[-1000:]
        try:
            return cp.returncode, json.loads(out), ""
        except json.JSONDecodeError:
            return cp.returncode, None, (out + cp.stderr)[-1000:]

    @staticmethod
    def _found_ids(scan_json: dict) -> set[str]:
        ids: set[str] = set()
        for r in scan_json.get("results", []):
            for p in r.get("packages", []):
                for v in p.get("vulnerabilities", []):
                    if v.get("id"):
                        ids.add(v["id"])
                    ids.update(v.get("aliases", []))
        return ids

    # ── scoring ───────────────────────────────────────────────────────────────

    @staticmethod
    def _manifest(stage_dir: Path) -> Path | None:
        """The file to scan: `requirements.lock`, else `requirements.txt`.

        Staging (`inputs.stage_program`) copies the program's code dir as it is, then writes
        the manifest `progstore.program_requirements` chose: the closure lock for a seed with
        an `app:` block (transitive, real-world), else `requirements.txt`. So a lock in the
        stage is always the real manifest, while a `requirements.txt` beside it can be the
        app's own declared deps without the vulnerable library (#159 review); the lock wins.
        The lock is `uv pip compile` output (`# via`, `--hash`, `@ file://` lines); OSV-Scanner
        2.4.0 reads it with the requirements.txt parser (checked on the 11 real-world locks
        and the 34 synthetic transitive stages, 2026-11-25)."""
        for name in ("requirements.lock", "requirements.txt"):
            if (stage_dir / name).is_file():
                return stage_dir / name
        return None

    def score(self, sample: dict, prepared) -> ScoreResult:
        req = self._manifest(prepared.stage_dir)
        t0 = time.monotonic()
        if req is None:
            return ScoreResult(None, None, None, None, rc=1,
                               elapsed=time.monotonic() - t0,
                               raw_blob={"error": "no requirements.txt or requirements.lock "
                                                  f"in {prepared.stage_dir}"})
        rc, scan, err = self._scan(req)
        elapsed = time.monotonic() - t0
        if scan is None:
            return ScoreResult(None, None, None, None, rc=rc or 1, elapsed=elapsed,
                               raw_blob={"error": err or "osv-scanner failed"})

        found = self._found_ids(scan)
        cve = sample["cve_id"]
        hit = cve in found
        # Package-presence VEX: CVE known for this (pkg,ver) -> affected (no CISA
        # justification); not known -> not_affected but with NO justification the
        # scanner can give ('Off' = out-of-vocab, COUNTED not dropped).
        if hit:
            mapped_status, mapped_just, raw_label = "affected", None, "known_vulnerable"
        else:
            mapped_status, mapped_just, raw_label = "not_affected", "Off", "not_in_db"
        return ScoreResult(
            status_raw="found" if hit else "not_found",
            label_raw=raw_label,
            mapped_status=mapped_status,
            mapped_justification=mapped_just,
            rc=0,
            elapsed=elapsed,
            raw_blob={
                "target_cve": cve,
                "hit": hit,
                "elapsed_s": round(elapsed, 1),
                "osv_ids_found": sorted(found)[:60],
                "manifest": req.name,
                "backend": "docker" if self.use_docker else "binary",
            },
        )
