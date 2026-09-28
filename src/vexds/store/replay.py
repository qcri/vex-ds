"""Relaunch a stored program in an isolated Docker harness.

A program recorded by `db.Recorder` is already a self-contained Docker build
context on disk (see `progstore.py`). Replaying it is therefore just:

    docker build -t vexds-replay:<program_id> <program_dir>
    docker run --rm vexds-replay:<program_id>

The container's `run_harness.py` reconstructs the seed/sandbox and runs the
*exact* verify.py oracle V = V_spec /\\ V_stat /\\ V_dyn, printing the full
verdict as JSON. We parse it and record the outcome (per-oracle ok + admitted)
in `harness_runs`, so every replay re-derives the same admit/reject decision
the pipeline made at generation time -- now in an isolated container.

Isolation is the whole point: unlike the in-process venv sandbox used during
generation (verify.py), the replay runs in a container namespace, so a
program that is actually adversarial against the host can't escape.

What replay validates (and what it does NOT): it re-derives the *same*
construction-aligned V -- the same Bandit rule, libcst spec check, and PoC
instantiation the pipeline used at generation time. So a replay confirms
**replayability / isolation** (the stored program is reproducible and its
verdict is stable in a clean container); it is NOT an *independent* re-labeler.
It does not re-derive the label from scratch, so it should not be cited as
independent confirmation of a sample's VEX status.

The per-program image is `FROM vexds-harness:base`, an image carrying the
pipeline package + analyzers (libcst/bandit/coverage). `ensure_base_image`
builds it from the repo on first use. After changing pipeline code, refresh it
with `docker rmi vexds-harness:base`.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import time
from pathlib import Path

from vexds.store import db as db


from vexds.store.progstore import REPLAY_BASE_IMAGE as BASE_IMAGE  # noqa: E402


class ReplayError(RuntimeError):
    pass


def docker_available() -> bool:
    return shutil.which("docker") is not None


def _repo_root() -> Path:
    from vexds.paths import REPO_ROOT
    return REPO_ROOT


def ensure_base_image(*, build_timeout_s: int = 1200) -> None:
    """Build vexds-harness:base from the repo if it is not present locally."""
    inspect = subprocess.run(
        ["docker", "image", "inspect", BASE_IMAGE],
        capture_output=True,
        text=True,
    )
    if inspect.returncode == 0:
        return
    repo = _repo_root()
    dockerfile = repo / "docker" / "harness.Dockerfile"
    if not dockerfile.exists():
        raise ReplayError(f"base Dockerfile missing at {dockerfile}")
    build = subprocess.run(
        ["docker", "build", "-f", str(dockerfile), "-t", BASE_IMAGE, str(repo)],
        capture_output=True,
        text=True,
        timeout=build_timeout_s,
    )
    if build.returncode != 0:
        raise ReplayError(f"base image build failed:\n{build.stderr[-2000:]}")


def replay_program(
    conn: sqlite3.Connection,
    program_id: str,
    *,
    base_dir: Path,
    build_timeout_s: int = 600,
    run_timeout_s: int = 120,
) -> dict:
    """Build and run the stored program's Docker context; log a harness_runs
    row. Returns the parsed verdict dict.

    Raises ReplayError if docker is missing, the program is unknown, its build
    context is gone, or the build itself fails. A program that *runs* but does
    not exploit is not an error -- that's a legitimate (negative) verdict.
    """
    if not docker_available():
        raise ReplayError("docker not found on PATH; cannot replay")

    row = db.get_program(conn, program_id)
    if row is None:
        raise ReplayError(f"unknown program_id: {program_id}")

    pdir = Path(base_dir) / row["repo_path"]
    if not (pdir / "Dockerfile").exists():
        raise ReplayError(f"build context missing at {pdir} (Dockerfile not found)")

    ensure_base_image()

    image = f"vexds-replay:{program_id}"
    recorder = db.Recorder(conn, base_dir)

    build = subprocess.run(
        ["docker", "build", "-t", image, str(pdir)],
        capture_output=True,
        text=True,
        timeout=build_timeout_s,
    )
    if build.returncode != 0:
        raise ReplayError(f"docker build failed:\n{build.stderr[-2000:]}")

    # Name the container so a timed-out run can be force-removed (--rm alone
    # does not clean up a container the daemon is still killing).
    container = f"vexds-replay-{program_id}"
    t0 = time.monotonic()
    try:
        run = subprocess.run(
            ["docker", "run", "--rm", "--name", container, image],
            capture_output=True,
            text=True,
            timeout=run_timeout_s,
        )
        stdout, stderr, exit_code = run.stdout, run.stderr, run.returncode
    except subprocess.TimeoutExpired as exc:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
        stdout = exc.stdout or ""
        stderr = (exc.stderr or "") + "\n[replay] run timed out"
        exit_code = None
    finally:
        # Per-program images are disposable: drop this one so a benchmark sweep
        # over many programs doesn't grow disk unboundedly. Best-effort; the
        # base image (vexds-harness:base) is kept.
        subprocess.run(["docker", "rmi", "-f", image], capture_output=True)
    duration = time.monotonic() - t0

    verdict = _parse_verdict(stdout)
    recorder.record_harness_run(
        program_id,
        docker_image=image,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        side_effect_observed=verdict.get("side_effect_observed"),
        coverage_reached=verdict.get("location_reached"),
        v_spec_ok=verdict.get("v_spec_ok"),
        v_stat_ok=verdict.get("v_stat_ok"),
        v_dyn_ok=verdict.get("v_dyn_ok"),
        admitted=verdict.get("admitted"),
        duration_s=duration,
    )
    return {
        "program_id": program_id,
        "image": image,
        "exit_code": exit_code,
        "duration_s": round(duration, 2),
        **verdict,
    }


def _parse_verdict(stdout: str) -> dict:
    """The harness prints one JSON object; pull the last JSON line out of
    stdout (tolerant of any leading logging noise)."""
    for line in reversed(stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return {"side_effect_observed": None, "parse_error": True}
