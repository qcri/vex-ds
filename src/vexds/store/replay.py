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

from vexds.sandbox.docker import (REPLAY_USER, docker_build, ensure_harness_base, isolation_args,
                                  isolation_limits)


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


PRE_REWORK_COMMIT = progstore.PRE_REWORK_COMMIT


def refuse_pre_rework_program(pdir: Path) -> None:
    """`progstore.refuse_pre_rework_program`, as a ReplayError (the early check in
    `replay_program`, before any Docker or database work)."""
    try:
        progstore.refuse_pre_rework_program(pdir)
    except progstore.PreReworkProgramError as exc:
        raise ReplayError(str(exc)) from exc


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
        build = docker_build(
            ["-t", image, ctx],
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
        # The same isolation as the build-time verify (#48): no network, the limits,
        # a private /tmp; CodeQL seeds get its larger envelope there too.
        limits = isolation_limits(((seed.get("verification") or {}).get("v_stat") or {}).get("engine"))
        run = subprocess.run(
            ["docker", "run", "--rm", "--name", container,
             *isolation_args(**limits, user=REPLAY_USER), image],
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
        coverage_reached=_api_c_executed(verdict),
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


def _api_c_executed(verdict: dict) -> bool | None:
    """The `coverage_reached` column: whether api_c ran while P handled the attack (Exec of
    the attack run, from the harness's V_dyn record); None when not measured."""
    runs = (verdict.get("v_dyn") or {}).get("runs") or []
    attack = next((r for r in runs if r.get("run") == "x_a"), None)
    ex = (attack or {}).get("exec_request")
    return None if ex is None else ex.get("entry") is not None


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
