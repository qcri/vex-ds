"""Program store: the on-disk layout of a built dataset.

Every program generated at any pipeline step lives in one folder named by its
lineage, beside its dataset record, and a seed's programs share one copy of
what they have in common:

    <dataset>/<seed_id>/
        seed.json               the effective seed the build used (interpreter pinned)
        metrics.json            build stats (written by build/run.py)
        shared/
            poc.py              the admitted PoC: the script V_dyn runs (client or builder)
            requirements.lock   the full pinned closure. Transitive seeds: what every
                                image installs. Direct seeds: a freeze of the per-CVE
                                image, for replay only; requirements.txt stays the
                                manifest a tool reads (2026-11-10)
        D/                      the benchmark: the admitted parent and mutants
            synth/              one folder per program, named by lineage:
            mut-<mutation_id>/    synth, mut-<mutation_id>, <parent>.obf-<obf_id>
                code/           the program: app.py + wrapper package(s) + other
                                app modules + any file this program overrides
                                (e.g. a mutated requirements.lock). Never PoC material.
                sample.json     the dataset record (label, evidence, provenance)
        D_obf/                  the admitted obfuscated variants (<parent>.obf-<obf_id>/)
        D_rej/                  every rejected candidate that produced a program, each
                                with rejection.json (kind, cause, blamed; store/rejection.py):
            synth.attempt-<n>/  a SYNTH attempt V, the fixed run or the comment strip
                                rejected: code/, poc.py, verdict.json; a transitive
                                parent also keeps its packaged M (deps/)
            mut-<mutation_id>/  a mutant or variant V rejected: code/, sample.json
            <parent>.obf-<obf_id>/  (status under_investigation); or a rewrite refused
                                as faulty (the rename-back check fails, or its app does
                                not start): code/, no sample.json

The three stores are the paper's D, D_OBF and D_rej
(wiki/decisions/2026-11-25-separate-stores.md); `programs.store` says the same in
the DB, and `programs.rej_kind` which kind of rejection a D_rej program is. A
dataset built before the stores has the program folders directly
under the seed folder and `rejected/attempt-<n>/`; `seed_dir_of` and
`find_program_dir` still read it (--reuse-app reads the freeze), and
`vexds migrate-stores` converts one.

Nothing Docker-specific is stored. `assemble_context` rebuilds a program's
self-contained build context (Dockerfile, harness.json, run_harness.py,
seed.json, requirements) from the folders above, the same way build-time
verification stages one in a temporary directory (verify/gate.py); replay and
`vexds export` use it. The DB (`db.py`) stores only a pointer (the program
folder relative to the dataset, and a content sha) plus queryable metadata.
"""

from __future__ import annotations

import hashlib
import json
import shlex
import shutil
from pathlib import Path

from vexds.sandbox.docker import (_REFRESH_INSTALLED, REPLAY_USER, deps_install, deps_names,
                                  pip_cache, pip_check, effective_pyver, harness_base_tag)
from vexds.spec.models import Seed, VexJustification, load_stored_seed
from vexds.store import rejection


# In-container driver. Reuses the *actual* `vexds.verify` oracle (the base image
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

from vexds.spec.models import Seed, VexJustification, load_stored_seed
from vexds.sandbox import Sandbox
from vexds.verify import verify
from vexds.verify.stat import engine_verdicts


def main():
    spec = json.load(open("harness.json"))
    seed = load_stored_seed(Path("seed.json").read_text())
    source = Path("app.py").read_text()

    # The PoC script (poc.py) arrived in /app with the rest of the build context.
    workdir = Path("/app")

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
        baseline=bool(spec.get("baseline", False)),
        parent_output=spec.get("parent_output"),
        vcnp=spec.get("vcnp"),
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
        # BUG FIX (2026-09-30): library_file_reached was computed in the
        # container and then dropped here, so every value the host ever
        # recorded for it was a constant False -- impossible by the runner's own
        # logic, which sets the file flag before the function flag. It gates
        # nothing, but the library_reach probe reports it as evidence, so it has
        # to be real before anyone reads it.
        "library_file_reached": bd.v_dyn.library_file_reached,
        "library_function_reached": bd.v_dyn.library_function_reached,
        "runnable": bd.v_dyn.runnable,
        # Per-probe results, so the host can say WHICH property broke rather
        # than only pass/fail. See vexds/verify/probes/.
        "probes": [p.to_dict() for p in bd.v_dyn.probes],
        "v_stat_issues": bd.v_stat.issues_for_rule,
        "v_spec_calls_found": bd.v_spec.location_calls_found,
        "v_spec_detail": bd.v_spec.detail,
        # The wrappers V_spec counted calls to in place of fq_call (#99 point 3).
        "v_spec_via": list(bd.v_spec.via),
        "v_stat_detail": bd.v_stat.detail,
        # Each engine's verdict (codeql_ok, pysa_ok, engines_agree, ...), #78.
        "v_stat_raw": engine_verdicts(bd.v_stat.raw),
        "v_dyn_detail": bd.v_dyn.detail,
        # What the app reported (stderr, answer), for SYNTH's retry feedback (#80).
        "app_output": bd.v_dyn.app_output,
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
def _uninstall_line(uninstall: str | None, allow: tuple[str, ...] = ()) -> str:
    """A component_not_present program replays in an image without the library,
    as it was verified (sandbox/docker.py ensure_uninstalled_image); `allow` are
    the packaged dependencies (M) whose need of it `pip check` accepts."""
    return (f"RUN pip uninstall -y {shlex.quote(uninstall)} && {pip_check(uninstall, allow)}\n"
            if uninstall else "")


def _direct_dockerfile(base_image: str, uninstall: str | None = None, *, deps: str,
                       lock: str | None = None) -> str:
    """`deps`: the requirements.txt text, the key of this build's pip cache.
    `lock`: the sample's frozen closure (shared/requirements.lock), when it has one.
    It is installed with `--no-deps`, so a replay gets the versions the sample was
    admitted with, not today's resolution of requirements.txt. It comes in through
    `REPLAY_LOCK_CONTEXT_DIR` and is removed with it, so /app holds requirements.txt
    alone, as at build time. A sample built before the lock keeps the old install."""
    if lock is None:
        install = ("COPY requirements.txt .\n"
                   # coverage for the app's interpreter: the coverage runner runs there,
                   # apart from the pipeline's venv (docker/harness.Dockerfile).
                   f"RUN {pip_cache(deps)} pip install -r requirements.txt 'coverage>=7.4'\n")
        chown = f"RUN chown -R {REPLAY_USER} /app\n"
    else:
        install = (f"COPY {REPLAY_LOCK_CONTEXT_DIR}/{LOCK_FILE} /tmp/{LOCK_FILE}\n"
                   f"RUN {pip_cache(lock)} pip install --disable-pip-version-check --no-deps "
                   f"-r /tmp/{LOCK_FILE} 'coverage>=7.4' && rm /tmp/{LOCK_FILE}\n")
        chown = f"RUN rm -rf /app/{REPLAY_LOCK_CONTEXT_DIR} && chown -R {REPLAY_USER} /app\n"
    return (
        f"FROM {base_image}\n"
        "WORKDIR /app\n"
        + install
        + _uninstall_line(uninstall) +
        "COPY . .\n"
        + chown +                                # replay runs as this non-root user (#50)
        'CMD ["/opt/vexds-venv/bin/python", "run_harness.py"]\n'
    )


def _transitive_dockerfile(
    *,
    base_image: str,
    system_deps: list[str],
    library_pin: str | None,
    uninstall: str | None = None,
    deps: str,
    packages: tuple[str, ...] = (),
) -> str:
    """Replay Dockerfile for a transitive `app:` program: install the FULL pinned
    closure (requirements.lock) + optional library_pin override, mirroring
    dockersandbox.ensure_app_image's layer order so replay stands up the SAME
    environment admission ran in -- not just the single CVE'd leaf purl.

    --no-deps: the lockfile is a full pip-freeze closure (every transitive dep
    already pinned), so install it verbatim without re-resolving (a frozen set
    can be un-resolvable by pip's resolver). Matches ensure_app_image.

    `deps`: the requirements.lock text; with library_pin, the key of this build's pip cache.
    `packages`: the app's packaged first-party dependencies (SYNTH's M) in the context's
    `DEPS_CONTEXT_DIR`, installed after the lock as ensure_app_image does."""
    cache = pip_cache(deps + "\n" + (library_pin or ""))
    lines = [f"FROM {base_image}", "WORKDIR /app"]
    if system_deps:
        deps = " ".join(shlex.quote(d) for d in system_deps)
        lines.append(
            "RUN apt-get update && apt-get install -y --no-install-recommends "
            f"{deps} && rm -rf /var/lib/apt/lists/*"
        )
    lines += [
        "COPY requirements.lock .",
        f"RUN {cache} pip install --disable-pip-version-check --no-deps "
        "-r requirements.lock 'coverage>=7.4'",
    ]
    if library_pin:
        lines.append(
            f"RUN {cache} pip install --disable-pip-version-check "
            f"{shlex.quote(library_pin)}"
        )
    if packages:
        lines += [f"COPY {DEPS_CONTEXT_DIR}/ /tmp/deps/", deps_install(cache)]
    if uninstall:
        lines.append(_uninstall_line(uninstall, packages).rstrip("\n"))
    lines += ["COPY . .",
              (f"RUN rm -rf /app/{DEPS_CONTEXT_DIR} && chown -R {REPLAY_USER} /app" if packages
               else f"RUN chown -R {REPLAY_USER} /app"),
              'CMD ["/opt/vexds-venv/bin/python", "run_harness.py"]']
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
    expect_affected: bool,
    justification: VexJustification | None,
    baseline: bool = False,
    parent_output: str | None = None,
    vcnp: dict | None = None,
) -> dict:
    """The replay contract for a program derived from `seed`.

    Carries everything the in-container driver needs that is NOT already in
    seed.json: which label to check (expect_affected + justification), the
    listen port, and the pinned requirements. (It used to carry the PoC request
    shape too; the PoC is a script now, stored beside the program.)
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
        # Also take the benign run in the container (admitting a parent or a
        # mutant; a replay re-checks a stored label and leaves it off), and the
        # parent's answer a mutant's is compared with.
        "baseline": baseline,
        "parent_output": parent_output,
        # A VCNP mutant's record (verify.vcnp.VCNP_KEYS): where the dummies are
        # in the installed library. Only present for VCNP.
        **({"vcnp": vcnp} if vcnp else {}),
    }


# ---------------------------------------------------------------------------
# Dataset layout
# ---------------------------------------------------------------------------

SEED_FILE = "seed.json"
SHARED_DIR = "shared"
CODE_DIR = "code"
SAMPLE_FILE = "sample.json"
LOCK_FILE = "requirements.lock"
#: A transitive seed's packaged wrapper M (and any other first-party package the app
#: depends on), one folder per package: `shared/deps/<dist>/` (AppSpec.deps).
DEPS_DIR = "deps"
#: Where a replay context carries them (kept apart from the app's own files).
DEPS_CONTEXT_DIR = "_vexds_deps"
#: Where a direct sample's replay context carries its frozen lock: not beside
#: requirements.txt, where the verifier (`build_manifest`) and the realism metric
#: would read it instead.
REPLAY_LOCK_CONTEXT_DIR = "_vexds_lock"
#: Before the stores (2026-11-25): rejected SYNTH attempts, `rejected/attempt-<n>/`.
REJECTED_DIR = "rejected"
#: The stores, one folder each in a seed folder (wiki/decisions/2026-11-25-separate-stores.md).
STORE_D = "D"
STORE_OBF = "D_obf"
STORE_REJ = "D_rej"
STORES = (STORE_D, STORE_OBF, STORE_REJ)

# Top-level entries of an app source that are not program code: build inputs
# (the closure is recorded once as shared/requirements.lock) and the exploit
# scripts V_dyn runs (kept in shared/, so the code a VEX generator is shown never
# contains the exploit).
BUILD_INPUTS = frozenset({
    "requirements.txt", "requirements.in", LOCK_FILE,
    "pyproject.toml", "poetry.lock", "Pipfile", "Pipfile.lock", "setup.py", "setup.cfg",
})
POC_SCRIPTS = frozenset({"poc.py", "gen_payload.py"})
_NOT_CODE = BUILD_INPUTS | POC_SCRIPTS | {"__pycache__", ".git"}


def lineage_name(step: str, transform: str | None = None, parent: str | None = None) -> str:
    """Folder name of a program: `synth`, `mut-<mutation id>`, `<parent>.obf-<obf id>`;
    a rejected SYNTH attempt is `synth.attempt-<n>` (transform `attempt-<n>`)."""
    if step == "synth":
        return f"synth.{transform}" if transform else "synth"
    if step == "mutate":
        return f"mut-{transform}"
    if step == "obfuscate":
        return f"{parent}.obf-{transform}"
    raise ValueError(f"unknown program step {step!r}")


def code_dir(program_dir: Path) -> Path:
    return Path(program_dir) / CODE_DIR


def store_path(seed_dir: Path, store: str, lineage: str) -> Path:
    """Where a program of `store` is written: `<seed_dir>/<store>/<lineage>`."""
    if store not in STORES:
        raise ValueError(f"unknown store {store!r}")
    return Path(seed_dir) / store / lineage


def store_of(admitted: bool, *, held_out: bool) -> str:
    """The store of a verified candidate: D or D_obf when V admitted it, else D_rej."""
    if not admitted:
        return STORE_REJ
    return STORE_OBF if held_out else STORE_D


def seed_dir_of(program_dir: Path) -> Path:
    """The seed folder of a program folder, in the store layout or the one before it."""
    parent = Path(program_dir).parent
    return parent.parent if parent.name in STORES else parent


def find_program_dir(seed_dir: Path, lineage: str) -> Path:
    """An admitted program's folder for reading, in either layout: `D/` or `D_obf/`
    first, then the seed folder itself (a dataset from before the stores, such as
    the freeze --reuse-app reads)."""
    seed_dir = Path(seed_dir)
    for store in (STORE_D, STORE_OBF):
        if (seed_dir / store / lineage).is_dir():
            return seed_dir / store / lineage
    return seed_dir / lineage


def seed_file_for(program_dir: Path) -> Path:
    """The effective seed of the program in `program_dir`."""
    return seed_dir_of(program_dir) / SEED_FILE


def _app_source_dir(seed: Seed) -> Path | None:
    if seed.app is None:
        return None
    from vexds.sandbox import resolve_repo_path
    src = resolve_repo_path(seed.app.source)
    return src if src.is_dir() else None


def write_shared(seed_dir: Path, seed: Seed, poc_py: str | None = None) -> Seed:
    """Write what every program of a seed shares: `seed.json` (the effective
    seed, with the interpreter the sandbox used pinned so replay picks the same
base image), `shared/poc.py` (the exploit script, when there is one), and for
    a transitive seed the closure lock file, its packaged M (`deps/`) and the app's own exploit scripts (e.g.
    a fixture's poc.py). A synthesized `poc_py` wins over a fixture script of the
    same name.
    Returns the seed as written."""
    seed_dir = Path(seed_dir)
    shared = seed_dir / SHARED_DIR
    shared.mkdir(parents=True, exist_ok=True)
    stored = seed.model_copy(deep=True)
    stored.library.python_version = effective_pyver(seed.library.python_version)
    (seed_dir / SEED_FILE).write_text(stored.model_dump_json(indent=2))
    if seed.app is not None:
        from vexds.sandbox import resolve_repo_path
        lock = resolve_repo_path(seed.app.lockfile)
        if lock.is_file() and lock.resolve() != (shared / LOCK_FILE).resolve():
            shutil.copy2(lock, shared / LOCK_FILE)
        deps = resolve_repo_path(seed.app.deps) if seed.app.deps else None
        if deps is not None and deps.is_dir() and deps.resolve() != (shared / DEPS_DIR).resolve():
            # A staged app's packaged M, as a SYNTH closure's is promoted (build/run.py).
            shutil.rmtree(shared / DEPS_DIR, ignore_errors=True)
            shutil.copytree(deps, shared / DEPS_DIR, ignore=shutil.ignore_patterns("__pycache__"))
        src = _app_source_dir(seed)
        if src is not None:
            for name in POC_SCRIPTS:
                if (src / name).is_file():
                    shutil.copy2(src / name, shared / name)
    if poc_py is not None:
        (shared / "poc.py").write_text(poc_py)
    return stored


def materialize(
    program_dir: Path,
    *,
    source: str,
    seed: Seed,
    extra_file_overrides: dict[str, str] | None = None,
) -> Path:
    """Write a program's own files to `<program_dir>/code/`: app.py, then for a
    transitive seed the rest of the app source (wrapper package(s) and other
    modules, minus build inputs and PoC material), then `extra_file_overrides`
    (code-dir-relative path -> content), which win over the pristine copy. That
    is how a transitive mutant archives its MUTATED wrapper M (and, for
    component_not_present, its rewritten requirements.lock).

    Returns the program directory. Idempotent: re-materializing overwrites."""
    program_dir = Path(program_dir)
    code = code_dir(program_dir)
    src = _app_source_dir(seed)
    # The synth program of an LLM-written closure IS the closure: the seed's
    # app.source already points at its code dir, so there is nothing to copy.
    in_place = src is not None and src.resolve() == code.resolve()
    if not in_place:
        if code.exists():
            shutil.rmtree(code)
        code.mkdir(parents=True)
        if src is not None:
            for entry in src.iterdir():
                if entry.name in _NOT_CODE or entry.name == "app.py":
                    continue
                if entry.is_dir():
                    shutil.copytree(
                        entry, code / entry.name, ignore=shutil.ignore_patterns("__pycache__"))
                else:
                    shutil.copy2(entry, code / entry.name)
    (code / "app.py").write_text(source)
    for rel, content in (extra_file_overrides or {}).items():
        dst = code / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):           # a VCCA mutant's shipped benign file (D6)
            dst.write_bytes(content)
        else:
            dst.write_text(content)
    return program_dir


#: A VCNP program's rewritten library files, under `<program_dir>/library/` (path
#: inside site-packages), and its record (`library.json`: the VCNP record, the
#: image's site-packages, the files): what replay copies over the installed
#: library (wiki/concepts/mutation-vcnp.md).
LIBRARY_DIR = "library"
LIBRARY_FILE = "library.json"


def _sha256(text: str) -> str:
    import hashlib
    return hashlib.sha256(text.encode()).hexdigest()


def write_library(program_dir: Path, files: dict[str, str], vcnp: dict | None, site: str) -> None:
    """Archive a VCNP program's rewritten library files and its record, with each
    file's hash (`sha256`), checked when it is read back (#57 review, 7d). `site`
    is where the build image had the library, kept as a record: replay finds the
    library in its own image (`_VCNP_INSTALL`)."""
    root = Path(program_dir) / LIBRARY_DIR
    if root.exists():
        shutil.rmtree(root)
    for rel, text in files.items():
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(text, encoding="utf-8")
    (Path(program_dir) / LIBRARY_FILE).write_text(json.dumps(
        {"vcnp": vcnp, "site": site, "files": sorted(files),
         "sha256": {rel: _sha256(text) for rel, text in sorted(files.items())}}, indent=2))


def read_library(program_dir: Path) -> tuple[dict[str, str], dict | None, str] | None:
    """(files, vcnp record, site-packages) of a VCNP program, or None. Raises
    ValueError when a file no longer matches its recorded hash."""
    meta = Path(program_dir) / LIBRARY_FILE
    if not meta.is_file():
        return None
    info = json.loads(meta.read_text())
    root = Path(program_dir) / LIBRARY_DIR
    files = {rel: (root / rel).read_text(encoding="utf-8") for rel in info.get("files", [])}
    for rel, digest in (info.get("sha256") or {}).items():
        if _sha256(files.get(rel, "")) != digest:
            raise ValueError(f"{meta}: {rel} does not match its recorded hash")
    return files, info.get("vcnp"), info.get("site", "")


#: Replay's install step for a VCNP program's library files: each goes where the
#: replay image has that package installed (found by import machinery, not the
#: build image's site-packages path), after its hash is checked (#57 review, 7d).
#: The file it replaces must be the one the mutant was built from (its hash in the
#: record's `originals`, read as `read_installed` reads it), or replay stops: a
#: different build of the library would otherwise get our file silently.
_VCNP_INSTALL = _REFRESH_INSTALLED + r"""
import hashlib, importlib.util, json, pathlib, shutil, sys
here = pathlib.Path(__file__).parent
for i, entry in enumerate(json.loads((here / "files.json").read_text())):
    rel, digest = entry[0], entry[1]
    original = entry[2] if len(entry) > 2 else None
    src = here / f"{i}.py"
    if hashlib.sha256(src.read_bytes()).hexdigest() != digest:
        sys.exit(f"{rel}: does not match its recorded hash")
    top = rel.split("/")[0]
    top = top[:-3] if top.endswith(".py") else top    # str.removesuffix is 3.9+
    spec = importlib.util.find_spec(top)
    if spec is None:
        sys.exit(f"{top} is not installed in this image")
    locations = list(spec.submodule_search_locations or [])
    site = pathlib.Path(locations[0]).parent if locations else pathlib.Path(spec.origin).parent
    dst = site / rel
    if original is not None:
        if not dst.is_file():
            sys.exit(f"{rel}: not in this image")
        text = dst.read_text(encoding="utf-8", errors="replace")
        if hashlib.sha256(text.encode()).hexdigest() != original:
            sys.exit(f"{rel}: this image's file is not the one the mutant was built from")
    shutil.copyfile(src, dst)
    refresh_installed(site, rel)
"""


def write_rejected(
    seed_dir: Path,
    attempt: int,
    *,
    files: dict[str, str],
    verdict: dict | None,
    error: str | None = None,
    poc_py: str | None = None,
    cause: str | None = None,
    blamed: str | None = None,
    detail: str | None = None,
    reused: bool = False,
) -> Path:
    """Archive a synth attempt that was not admitted under
    `D_rej/synth.attempt-<n>/`: its code, its PoC script, why it was rejected
    (verdict.json: the per-oracle verdict, or the error) and its rejection.json
    (`cause`, by default the first failed check of `verdict`; `blamed`, the attempt's
    blame as rej_blamed; `reused`, a --reuse-app parent the current gate rejected). Its DB rows are written when the seed is done
    (`db.Recorder.record_attempts`). An attempt whose verify errored is not a
    rejected candidate and is refused here (a `cause` given says it was rejected)."""
    if cause is None and rejection.is_infra_error({"verdict": verdict, "error": error}):
        raise ValueError(f"attempt {attempt}: an infrastructure error is not a rejection ({error})")
    d = store_path(seed_dir, STORE_REJ, lineage_name("synth", f"attempt-{attempt}"))
    if d.exists():
        shutil.rmtree(d)
    code = d / CODE_DIR
    code.mkdir(parents=True)
    for rel, content in files.items():
        dst = code / rel.lstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content)
    if poc_py is not None:
        (d / "poc.py").write_text(poc_py)
    (d / "verdict.json").write_text(json.dumps({"verdict": verdict, "error": error}, indent=2))
    rejection.write(d, rejection.record(rejection.SYNTH_REJECTED,
                                        cause or rejection.synth_cause(verdict, error), blamed,
                                        reused),
                    detail)
    return d


def program_requirements(program_dir: Path, seed: Seed) -> tuple[str, str]:
    """(file name, content) of the program's dependency manifest: the closure
    lock file for a transitive seed (the program's own override first), else
    the pinned vulnerable library and the seed's `extra_reqs`, the same set the
    per-CVE image installs (sandbox/docker.py ensure_cve_image)."""
    program_dir = Path(program_dir)
    if seed.app is not None:
        for lock in (code_dir(program_dir) / LOCK_FILE,
                     seed_dir_of(program_dir) / SHARED_DIR / LOCK_FILE):
            if lock.is_file():
                return LOCK_FILE, lock.read_text()
    return "requirements.txt", _direct_requirements(seed)


def _direct_requirements(seed: Seed) -> str:
    """A direct seed's manifest: the pinned library and its `extra_reqs`, as the per-CVE image
    installs them. The one copy behind program_requirements and build_manifest (#94 review)."""
    pkg = _purl_pkg_name(seed.library.purl)
    return "".join(f"{r}\n" for r in (f"{pkg}=={seed.library.version}", *seed.library.extra_reqs))


def build_manifest(seed: Seed, workdir: Path) -> str:
    """The dependency manifest a program is verified with: the closure lock staged
    in the workdir for a transitive seed, else the `requirements.txt` that
    `program_requirements` gives every direct program (the seed's pin), which is
    also what replay and `nat inputs` show a tool. One source, so the verifier and
    the tools see the same declaration (component_not_present needs it)."""
    lock = Path(workdir) / LOCK_FILE
    if lock.is_file():
        return lock.read_text()
    return _direct_requirements(seed)


#: The last commit whose code replays programs built before the V_dyn rework (PR #33).
PRE_REWORK_COMMIT = "05e1120"


class PreReworkProgramError(RuntimeError):
    """The program was built before the V_dyn rework and cannot run on this code."""


def refuse_pre_rework_program(program_dir: Path) -> None:
    """A program built before PR #33 stored its exploit as `shared/poc.txt`; V_dyn
    now runs only a `shared/poc.py` script. Running one on this code gives
    misleading verdicts (affected samples are rejected, not_affected ones pass with
    no attack sent), so every way of running or exporting one refuses and says where
    to replay it instead. `assemble_context` calls this, which covers `vexds replay`,
    `vexds export` and the realism metric."""
    shared = seed_dir_of(program_dir) / SHARED_DIR
    if (shared / "poc.txt").is_file() and not (shared / "poc.py").is_file():
        raise PreReworkProgramError(
            f"{seed_dir_of(program_dir).name} was built before the V_dyn rework (it stores "
            f"its exploit as shared/poc.txt, not a poc.py script), so this version cannot "
            f"run it faithfully. Use the code at commit {PRE_REWORK_COMMIT} "
            f"(`git worktree add ../pre-rework {PRE_REWORK_COMMIT}`); the step-10 rebuild "
            f"replaces these datasets.")


def _with_vcnp_install(dockerfile: str) -> str:
    """`dockerfile` with the VCNP library install (as root) before the app's COPY,
    so the chown of /app to `REPLAY_USER` still comes after both."""
    return dockerfile.replace(
        "COPY . .\n", "COPY _vcnp_lib /tmp/_vcnp_lib\n"
        "RUN python /tmp/_vcnp_lib/install.py && rm -rf /tmp/_vcnp_lib\n" "COPY . .\n", 1)


def assemble_context(
    program_dir: Path,
    dest: Path,
    *,
    expect_affected: bool,
    justification: str | None,
) -> Path:
    """Write the program's self-contained Docker build context into `dest`:
    shared runtime files (incl. poc.py), code/, seed.json, harness.json,
    run_harness.py, the dependency manifest (a direct sample's frozen lock in
    `REPLAY_LOCK_CONTEXT_DIR`) and a Dockerfile FROM the same per-interpreter
    harness base the build verified it in. Returns `dest`."""
    program_dir = Path(program_dir)
    refuse_pre_rework_program(program_dir)
    seed = load_stored_seed(seed_file_for(program_dir).read_text())
    shared = seed_dir_of(program_dir) / SHARED_DIR
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    if shared.is_dir():
        for entry in shared.iterdir():
            if entry.is_file() and entry.name != LOCK_FILE:
                shutil.copy2(entry, dest / entry.name)
    shutil.copytree(code_dir(program_dir), dest, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("__pycache__"))
    just = VexJustification(justification) if justification else None
    library = read_library(program_dir)
    harness = build_harness_spec(
        seed, expect_affected=expect_affected, justification=just,
        vcnp=library[1] if library else None)
    (dest / SEED_FILE).write_text(seed.model_dump_json())
    (dest / "harness.json").write_text(json.dumps(harness, indent=2))
    (dest / "run_harness.py").write_text(RUN_HARNESS)
    name, content = program_requirements(program_dir, seed)
    (dest / name).write_text(content)
    # Every component_not_present program is built with uninstall_from_image (its
    # only form), so the label says which image it needs.
    uninstall = (_purl_pkg_name(seed.library.purl)
                 if just == VexJustification.component_not_present else None)
    if seed.app is not None:
        packages = deps_names(shared / DEPS_DIR)
        if packages:
            shutil.copytree(shared / DEPS_DIR, dest / DEPS_CONTEXT_DIR, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("__pycache__"))
        dockerfile = _transitive_dockerfile(
            base_image=harness["runtime"],
            system_deps=list(seed.app.system_deps),
            library_pin=seed.app.library_pin,
            uninstall=uninstall,
            deps=content,
            packages=packages,
        )
    else:
        lock = shared / LOCK_FILE
        frozen = lock.read_text() if lock.is_file() else None
        if frozen is not None:
            (dest / REPLAY_LOCK_CONTEXT_DIR).mkdir(exist_ok=True)
            (dest / REPLAY_LOCK_CONTEXT_DIR / LOCK_FILE).write_text(frozen)
        dockerfile = _direct_dockerfile(harness["runtime"], uninstall, deps=content, lock=frozen)
    if library:
        # A VCNP program replays with its rewritten library files over the
        # installed ones, as it was verified (sandbox/docker.py ensure_patched_image),
        # wherever this image installed the library (`_VCNP_INSTALL`).
        files, vcnp, _site = library
        originals = (vcnp or {}).get("originals") or {}
        lib = dest / "_vcnp_lib"
        lib.mkdir(exist_ok=True)
        order = sorted(files.items())
        for i, (_rel, text) in enumerate(order):
            (lib / f"{i}.py").write_text(text, encoding="utf-8")
        (lib / "files.json").write_text(json.dumps(
            [[rel, _sha256(text), originals.get(rel)] for rel, text in order]))
        (lib / "install.py").write_text(_VCNP_INSTALL)
        dockerfile = _with_vcnp_install(dockerfile)
    (dest / "Dockerfile").write_text(dockerfile)
    return dest
