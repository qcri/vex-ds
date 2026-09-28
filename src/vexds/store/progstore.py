"""Program store: every program generated at any pipeline step is written to
disk as a *self-contained Docker build context*.

Rationale (see design discussion): the generated program is source code, and
git is purpose-built to version source code. So instead of stuffing the bytes
into a BLOB column, each program lives under

    <out_dir>/programs/<run_id>/<program_id>/
        app.py            -- the generated program P
        poc.txt           -- the PoC body pi (omitted if the program has no PoC)
        seed.json         -- the full seed (verification spec) so the container
                             can reconstruct it and run the *exact* oracle
        requirements.txt  -- pinned deps: the vulnerable library@version
        harness.json      -- the "replay contract": expect_affected +
                             justification, so the in-container verifier knows
                             which label to check
        run_harness.py    -- in-container driver: reconstructs the seed/sandbox
                             and runs the real verify.py V = V_spec /\\ V_stat
                             /\\ V_dyn, printing the verdict as JSON
        Dockerfile        -- `FROM vexds-harness:base-py<ver>-<IMAGE_VERSION>`;
                             `docker build`-able

    For a TRANSITIVE `app:` seed the context is instead self-contained over the
    whole closure: the wrapper package(s) M and the fixture's `poc.py` are staged
    alongside app.py, `requirements.lock` carries the full pinned closure, and the
    Dockerfile installs it (+ any library_pin / system_deps) so replay reproduces
    the exact environment admission ran in -- not just the single CVE'd purl.

The directory is git-trackable, so synth -> mutant -> obfuscation lineage shows
up as real diffs, and `replay.py` can rebuild and re-run *any* stored program
in isolation, re-deriving the full admit/reject verdict. The DB (`db.py`)
stores only a pointer (relative path + content sha) plus queryable metadata.
"""

from __future__ import annotations

import hashlib
import json
import shlex
import shutil
from pathlib import Path

from vexds.sandbox.docker import effective_pyver, harness_base_tag
from vexds.spec.models import Seed, VexJustification


# In-container driver. Reuses the *actual* verify.py oracle (the base image
# carries the vexds package + libcst/bandit/coverage), so the replay verdict is
# the same code path as generation-time V -- no reimplementation, no drift. The
# only stubbed-out piece at generation time was the LLM; here nothing is stubbed.
RUN_HARNESS = '''\
"""Auto-generated in-container harness driver. Do not edit by hand.

Runs the real V = V_spec /\\ V_stat /\\ V_dyn against the stored program and
prints a one-line JSON verdict on stdout.
"""
import json
from pathlib import Path

from vexds.spec.models import Seed, VexJustification
from vexds.sandbox import Sandbox
from vexds.verify import verify


def main():
    spec = json.load(open("harness.json"))
    seed = Seed.model_validate_json(Path("seed.json").read_text())
    source = Path("app.py").read_text()

    workdir = Path("/app")
    # v_dyn reads the PoC from <workdir>/poc.body (see verify.load_poc_body).
    poc_txt = Path("poc.txt")
    (workdir / "poc.body").write_text(poc_txt.read_text() if poc_txt.exists() else "")

    # In the container we ARE the pinned environment: the system interpreter at
    # /usr/local/bin/python has the vulnerable library installed, so the Sandbox
    # points venv_dir at /usr/local (-> /usr/local/bin/python) and workdir at /app.
    sandbox = Sandbox(
        library_purl=seed.library.purl,
        library_version=seed.library.version,
        venv_dir=Path("/usr/local"),
        workdir=workdir,
    )

    expect_affected = bool(spec["expect_affected"])
    just = spec.get("justification")
    justification = VexJustification(just) if just else None

    bd = verify(
        sandbox, seed, source,
        expect_affected=expect_affected,
        justification=justification,
    )

    print(json.dumps({
        "expect_affected": expect_affected,
        "justification": just,
        "v_spec_ok": bd.v_spec.ok,
        "v_stat_ok": bd.v_stat.ok,
        "v_dyn_ok": bd.v_dyn.ok,
        "admitted": bd.admitted,
        "location_reached": bd.v_dyn.location_reached,
        "side_effect_observed": bd.v_dyn.side_effect_observed,
        "library_function_reached": bd.v_dyn.library_function_reached,
        "runnable": bd.v_dyn.runnable,
        "v_stat_issues": bd.v_stat.issues_for_rule,
        "v_spec_calls_found": bd.v_spec.location_calls_found,
        "v_spec_detail": bd.v_spec.detail,
        "v_stat_detail": bd.v_stat.detail,
        "v_dyn_detail": bd.v_dyn.detail,
    }))


if __name__ == "__main__":
    main()
'''


# Per-program build context Dockerfile. The base is the same per-interpreter
# harness image the construction sandbox verified the program in
# (sandbox.docker.harness_base_tag, built on demand by replay.ensure_base_image);
# it carries the pipeline + analyzers, and here we only add the pinned
# vulnerable library, so the image reproduces the program's exact runtime
# environment.
def _direct_dockerfile(base_image: str) -> str:
    return (
        f"FROM {base_image}\n"
        "WORKDIR /app\n"
        "COPY requirements.txt .\n"
        "RUN pip install --no-cache-dir -r requirements.txt\n"
        "COPY . .\n"
        'CMD ["python", "run_harness.py"]\n'
    )


def _transitive_dockerfile(
    *,
    base_image: str,
    system_deps: list[str],
    library_pin: str | None,
) -> str:
    """Replay Dockerfile for a transitive `app:` program: install the FULL pinned
    closure (requirements.lock) + optional library_pin override, mirroring
    dockersandbox.ensure_app_image's layer order so replay stands up the SAME
    environment admission ran in -- not just the single CVE'd leaf purl.

    --no-deps: the lockfile is a full pip-freeze closure (every transitive dep
    already pinned), so install it verbatim without re-resolving (a frozen set
    can be un-resolvable by pip's resolver). Matches ensure_app_image."""
    lines = [f"FROM {base_image}", "WORKDIR /app"]
    if system_deps:
        deps = " ".join(shlex.quote(d) for d in system_deps)
        lines.append(
            "RUN apt-get update && apt-get install -y --no-install-recommends "
            f"{deps} && rm -rf /var/lib/apt/lists/*"
        )
    lines += [
        "COPY requirements.lock .",
        "RUN pip install --no-cache-dir --disable-pip-version-check --no-deps "
        "-r requirements.lock 'coverage>=7.4'",
    ]
    if library_pin:
        lines.append(
            "RUN pip install --no-cache-dir --disable-pip-version-check "
            f"{shlex.quote(library_pin)}"
        )
    lines += ["COPY . .", 'CMD ["python", "run_harness.py"]']
    return "\n".join(lines) + "\n"


def _purl_pkg_name(purl: str) -> str:
    # pkg:pypi/<name> -> <name>
    return purl.rsplit("/", 1)[-1] if "/" in purl else purl


def content_sha(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _entry_point_filename(expected_entrypoint: str | None) -> str:
    """The stored program is always written to app.py, so record the bare
    program filename here.

    `seed.synth.expected_entrypoint` is a launch *command* (e.g.
    "python app.py"), not a filename; the Dockerfile CMD runs the harness
    driver, so this field is metadata only. Pull the last token that looks
    like a .py file, falling back to "app.py".
    """
    if expected_entrypoint:
        for token in reversed(expected_entrypoint.split()):
            if token.endswith(".py"):
                return token
    return "app.py"


def build_harness_spec(
    seed: Seed,
    *,
    has_poc: bool,
    expect_affected: bool,
    justification: VexJustification | None,
) -> dict:
    """The replay contract for a program derived from `seed`.

    Carries everything the in-container driver needs that is NOT already in
    seed.json: which label to check (expect_affected + justification), the
    listen port, the PoC request shape, and the pinned requirements.
    """
    pkg = _purl_pkg_name(seed.library.purl)
    # Transitive `app:` seeds replay from the FULL pinned closure (app.lockfile)
    # plus an optional library_pin override, not the single CVE'd purl -- see
    # _materialize_app_closure. Direct seeds keep the one pinned requirement.
    app = seed.app
    closure = (
        {
            "app_lockfile": app.lockfile,          # repo-relative; copied in as requirements.lock
            "library_pin": app.library_pin,
            "system_deps": list(app.system_deps),
        }
        if app is not None
        else None
    )
    # The interpreter the Docker sandbox verified this program under; replay
    # uses the same one.
    pyver = effective_pyver(seed.library.python_version)
    return {
        "entry_point": _entry_point_filename(seed.synth.expected_entrypoint),
        "runtime": harness_base_tag(pyver),
        "python_version": pyver,
        "exposed_port": seed.synth.expected_port,
        "requirements": [f"{pkg}=={seed.library.version}"],
        "app_closure": closure,
        "expect_affected": expect_affected,
        "justification": justification.value if justification else None,
        "poc": (
            {
                "method": seed.synth.poc.method,
                "path": seed.synth.poc.path,
                "content_type": seed.synth.poc.content_type,
                "body_file": "poc.txt",
            }
            if has_poc
            else None
        ),
        "side_effect_path": seed.verification.v_dyn.side_effect_path,
        "expected_effect": seed.cve.exploit.expected_effect,
    }


def program_dir(base_dir: Path, run_id: str, program_id: str) -> Path:
    return Path(base_dir) / "programs" / run_id / program_id


def materialize(
    base_dir: Path,
    run_id: str,
    program_id: str,
    *,
    source: str,
    poc_body: str | None,
    seed_json: str,
    harness: dict,
    extra_file_overrides: dict[str, str] | None = None,
) -> Path:
    """Write a program out as a self-contained, buildable Docker context.

    Returns the program directory. Idempotent: re-materializing the same
    program_id overwrites in place.

    `extra_file_overrides` maps program-dir-relative paths to file content
    written AFTER `_copy_wrapper_packages`, so they win over the pristine
    fixture copy. This is how a transitive not_affected mutant archives its
    MUTATED wrapper file M (e.g. `config_ingest/__init__.py`) instead of the
    unmutated fixture copy -- otherwise the archived program would still show
    the vulnerable sink and be mislabeled.
    """
    pdir = program_dir(base_dir, run_id, program_id)
    pdir.mkdir(parents=True, exist_ok=True)

    (pdir / "app.py").write_text(source)
    poc_file = pdir / "poc.txt"
    if poc_body is not None:
        poc_file.write_text(poc_body)
    else:
        # Drop any stale PoC from a prior materialization of this program_id.
        poc_file.unlink(missing_ok=True)
    (pdir / "seed.json").write_text(seed_json)
    (pdir / "harness.json").write_text(json.dumps(harness, indent=2))
    (pdir / "run_harness.py").write_text(RUN_HARNESS)

    # Requirements + Dockerfile. A direct single-library seed installs one pinned
    # purl (requirements.txt). A transitive `app:` seed replays its FULL pinned
    # closure (requirements.lock) + optional library_pin override, so the replay
    # container matches the environment admission ran in -- not just the CVE'd
    # leaf, which would import-fail or run under a different closure.
    if not _materialize_app_closure(pdir, harness):
        (pdir / "requirements.txt").write_text("\n".join(harness["requirements"]) + "\n")
        (pdir / "Dockerfile").write_text(_direct_dockerfile(harness["runtime"]))

    # Transitive fixtures (P -> M -> L): the vulnerable call lives in the wrapper
    # package M; app.py (P) only *imports* M. Persist M's first-party package(s)
    # alongside app.py so the archived program is a self-contained P->M closure.
    # Without this, anything that reads the program dir (replay, and especially a
    # VEX generator / static analyzer scoring it) sees only `app.py` and cannot
    # observe the sink, wrongly concluding "vulnerable code not present".
    _copy_wrapper_packages(pdir, seed_json)

    # Also persist the fixture's first-party NON-package runtime files -- above
    # all `poc.py`, the proven exploit script V_dyn fires for a transitive app
    # (verify.load_poc/`use_fixture_poc`). Many transitive exploits build their
    # payload at runtime, so without poc.py `vexds replay` loses the exact script
    # that screened the fixture faithful and can no longer reproduce admission.
    _copy_app_runtime_files(pdir, seed_json)

    # Per-program overrides (e.g. a transitive mutant's MUTATED wrapper file)
    # applied last so they replace the pristine fixture copy staged above.
    for rel, content in (extra_file_overrides or {}).items():
        dst = pdir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content)
    return pdir


# Files materialize() writes itself: a fixture file of the same name must never
# clobber them (the mutated app.py, the harness contract, etc.).
_MATERIALIZE_OWNED = frozenset({
    "app.py", "poc.txt", "seed.json", "requirements.txt",
    "harness.json", "run_harness.py", "Dockerfile",
})
# Build/lock inputs are reconstructed from the harness spec, not runtime files;
# do not archive them as program source.
_BUILD_INPUTS = frozenset({
    "requirements.lock", "requirements.in", "pyproject.toml",
    "poetry.lock", "Pipfile", "Pipfile.lock", "setup.py", "setup.cfg",
})


def _materialize_app_closure(pdir: Path, harness: dict) -> bool:
    """For a transitive `app:` program, persist the full pinned closure
    (app.lockfile -> requirements.lock) and a Dockerfile that installs it plus
    any library_pin override / system_deps, mirroring
    dockersandbox.ensure_app_image. Returns True if it handled the program
    (transitive), False for a direct seed (caller writes the single-purl path).

    If the lockfile can't be resolved on disk we fall back to the single-purl
    path rather than emit a Dockerfile pointing at a file we couldn't copy."""
    closure = harness.get("app_closure")
    if not closure:
        return False
    lock_rel = closure.get("app_lockfile")
    if not lock_rel:
        return False
    from vexds.sandbox import resolve_repo_path
    lock_src = resolve_repo_path(lock_rel)
    if not lock_src.is_file():
        return False
    shutil.copy2(lock_src, pdir / "requirements.lock")
    (pdir / "Dockerfile").write_text(
        _transitive_dockerfile(
            base_image=harness["runtime"],
            system_deps=list(closure.get("system_deps") or []),
            library_pin=closure.get("library_pin"),
        )
    )
    return True


def _copy_app_runtime_files(pdir: Path, seed_json: str) -> None:
    """Copy the transitive app's first-party non-package runtime files (top-level
    regular files -- e.g. `poc.py`, a `gen_payload.py` helper) from the fixture's
    source dir into the program dir. Skips materialize()-owned outputs and
    build/lock inputs. No-op for direct-import seeds (no `app.source`)."""
    try:
        app_block = (json.loads(seed_json) or {}).get("app") or {}
        src = app_block.get("source")
        if not src:
            return
        from vexds.sandbox import resolve_repo_path
        src_dir = resolve_repo_path(src)
        if not src_dir.is_dir():
            return
        for entry in src_dir.iterdir():
            if not entry.is_file():
                continue
            if entry.name in _MATERIALIZE_OWNED or entry.name in _BUILD_INPUTS:
                continue
            shutil.copy2(entry, pdir / entry.name)
    except Exception:
        # Archiving runtime files is best-effort; never break materialization.
        pass


def _copy_wrapper_packages(pdir: Path, seed_json: str) -> None:
    """Copy the app's first-party wrapper package(s) (dirs with __init__.py) from
    the transitive fixture's source dir into the program dir. No-op for
    direct-import seeds (no `app.source`)."""
    try:
        app_block = (json.loads(seed_json) or {}).get("app") or {}
        src = app_block.get("source")
        if not src:
            return
        from vexds.sandbox import resolve_repo_path
        src_dir = resolve_repo_path(src)
        if not src_dir.is_dir():
            return
        for entry in src_dir.iterdir():
            if entry.is_dir() and (entry / "__init__.py").exists():
                dst = pdir / entry.name
                if dst.exists():
                    shutil.rmtree(dst)
                shutil.copytree(
                    entry, dst, ignore=shutil.ignore_patterns("__pycache__"))
    except Exception:
        # Archiving the wrapper is best-effort; never break materialization.
        pass
