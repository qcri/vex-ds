"""Relaunch a stored program in an isolated Docker harness.

A program recorded by `db.Recorder` is its code plus the seed's shared files
(see `progstore.py`). Replaying it assembles its self-contained Docker build
context in a temporary directory (`progstore.assemble_context`) and runs it:

    docker build -t vexds-replay:<program_id> <assembled context>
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

The per-program image is `FROM vexds-harness:base-py<ver>-<IMAGE_VERSION>`, the
same per-interpreter image the construction sandbox verified the program in,
carrying the pipeline package + analyzers (libcst/bandit/coverage).
`ensure_base_image` builds it from the repo on first use. After changing
pipeline code, refresh it with `docker rmi vexds-harness:base-py<ver>-<IMAGE_VERSION>`.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path

from vexds.store import db as db
from vexds.store import progstore

from vexds.sandbox.docker import ensure_harness_base


class ReplayError(RuntimeError):
    pass


def docker_available() -> bool:
    return shutil.which("docker") is not None


def _repo_root() -> Path:
    from vexds.paths import REPO_ROOT
    return REPO_ROOT


def ensure_base_image(python_version: str, *, build_timeout_s: int = 1800) -> None:
    """Build the per-interpreter harness base from the repo if it is not
    present locally (the same image the construction sandbox uses)."""
    try:
        ensure_harness_base(python_version, build_timeout_s=build_timeout_s)
    except RuntimeError as exc:
        raise ReplayError(str(exc)) from exc


#: The last commit whose code replays programs built before the V_dyn rework (PR #33).
PRE_REWORK_COMMIT = "05e1120"


def refuse_pre_rework_program(pdir: Path) -> None:
    """A program built before PR #33 stored its exploit as `shared/poc.txt`; V_dyn
    now runs only a `shared/poc.py` script. Replaying it on this code gives
    misleading verdicts (affected samples are rejected, not_affected ones pass
    with no attack sent), so refuse and say where to replay it instead."""
    shared = Path(pdir).parent / progstore.SHARED_DIR
    if (shared / "poc.txt").is_file() and not (shared / "poc.py").is_file():
        raise ReplayError(
            f"{Path(pdir).parent.name} was built before the V_dyn rework (it stores its "
            f"exploit as shared/poc.txt, not a poc.py script), so this version cannot "
            f"replay it faithfully. Replay it with the code at commit {PRE_REWORK_COMMIT} "
            f"(`git worktree add ../pre-rework {PRE_REWORK_COMMIT}`); the step-10 rebuild "
            f"replaces these datasets.")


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
    if not progstore.code_dir(pdir).is_dir() or not progstore.seed_file_for(pdir).is_file():
        raise ReplayError(f"program files missing at {pdir} (expected code/ and ../seed.json)")
    refuse_pre_rework_program(pdir)

    image = f"vexds-replay:{program_id}"
    recorder = db.Recorder(conn, base_dir)

    with tempfile.TemporaryDirectory(prefix="vexds-replay-") as ctx:
        progstore.assemble_context(
            pdir, Path(ctx), expect_affected=bool(row["expect_affected"]),
            justification=row["justification"])
        seed = json.loads((Path(ctx) / progstore.SEED_FILE).read_text())
        ensure_base_image(seed["library"]["python_version"])
        build = subprocess.run(
            ["docker", "build", "-t", image, ctx],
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
        # harness base image is kept.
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
