"""Per-CVE Python sandbox.

A sandbox is a Docker image pinned to the vulnerable library version, plus a
working directory into which the synthesized `app.py` (and, for a transitive
seed, the wrapper package M) is staged and bind-mounted at /app; the whole
V = V_spec /\\ V_stat /\\ V_dyn oracle runs inside a throwaway container (see
sandbox/docker.py). Docker is the only backend -- there is no host-venv path.

The in-container driver (`progstore.RUN_HARNESS`) constructs a `Sandbox`
directly (backend defaults to "host") and re-enters `verify()`'s in-process
branch, so the `backend`/`venv_dir` fields below still exist for that path.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

if False:  # typing only; avoids a runtime import cycle with models
    from vexds.spec.models import AppSpec


# Repo root: vexds/sandbox/__init__.py -> ../../.
from vexds.paths import REPO_ROOT  # noqa: E402


# ----- app-closure helpers (transitive/real-app mode) --------------------------
# All shared with sandbox/docker.py (which imports them) so the closure's
# identity -- the exact thing that keys the cache and gets asserted at build
# time -- is defined once.


def resolve_repo_path(rel: str) -> Path:
    """Resolve an AppSpec repo-relative path against the repo root."""
    p = Path(rel)
    return p if p.is_absolute() else (REPO_ROOT / p)


#: A library "version" that is a commit (`FixedCommit.ref`): `git+<https repo>@<full hash>`.
COMMIT_REF = re.compile(r"git\+(https://[^\s@#?]+)@([0-9a-f]{40})")


def commit_of(version: str) -> str | None:
    """The commit hash of a commit ref (`git+<repo>@<hash>`), None for a release."""
    m = COMMIT_REF.fullmatch(version or "")
    return m.group(2) if m else None


def library_requirement(dist: str, version: str) -> str:
    """The pip requirement that installs the library at `version`: `dist==version` for a
    release, `dist @ git+<repo>@<hash>` for a commit ref (the fixed run of a fix that
    never reached PyPI). pip refuses a commit whose package has another name."""
    return f"{dist} @ {version}" if commit_of(version) else f"{dist}=={version}"


def version_tag(version: str) -> str:
    """`version` as an image tag part: `5_3_1`, or `git_<full hash>` for a commit ref, so
    a commit's image never shares a tag with a release (templated_dictionary's fix
    commit still says version 1.2, the affected release)."""
    sha = commit_of(version)
    return f"git_{sha}" if sha else version.replace(".", "_").replace("+", "_")


def parse_library_pin(pin: str) -> tuple[str, str]:
    """Split "name==version" (an AppSpec.library_pin) into (name, version), or
    "name @ git+<repo>@<hash>" into (name, "git+<repo>@<hash>").

    Only those fully-pinned forms are accepted: the pin's whole purpose is to
    force L to one exact version (or commit), and resolved.json asserts that it
    actually won, so an unpinned/ranged spec would have nothing to assert.
    """
    m = re.fullmatch(r"\s*([A-Za-z0-9._-]+)\s*==\s*([^\s;]+)\s*", pin)
    c = re.fullmatch(r"\s*([A-Za-z0-9._-]+)\s*@\s*(" + COMMIT_REF.pattern + r")\s*", pin)
    if not (m or c):
        raise ValueError(
            f"library_pin must be 'name==version' or 'name @ git+<repo>@<full hash>' "
            f"(got {pin!r}); the pin forces L to one exact version and is asserted in "
            f"resolved.json"
        )
    return (m.group(1), m.group(2)) if m else (c.group(1), c.group(2))


def lockfile_hash(lockfile: Path) -> str:
    """8-hex digest of the lockfile bytes: editing the lockfile busts the cache
    (acceptance criterion 3b) and the digest is short enough to sit in a tag."""
    return hashlib.sha256(lockfile.read_bytes()).hexdigest()[:8]


#: A synthesized seed's own frozen closure, next to its seed.yaml: the per-CVE image
#: installs it instead of resolving today (wiki/decisions/2026-12-23-seed-lock.md).
SEED_LOCK_FILE = "requirements.lock"


def lock_pin(text: str, dist: str) -> str | None:
    """The version a lock pins `dist` at, None when it does not list it. The lock is
    `docker.pinned_lock`'s form: every line `name==version`, `#` lines allowed; any
    other line is refused (ValueError), as it cannot be installed with `--no-deps`. The
    version must be concrete: a wildcard (`six==1.*`) or a second specifier would let
    pip pick a release on build day (#192 review)."""
    canon = lambda n: re.sub(r"[-_.]+", "-", n).lower()  # noqa: E731
    found = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([A-Za-z0-9._-]+)==([A-Za-z0-9._+!-]+)", line)
        if not m:
            raise ValueError(f"lock line {line!r} is not name==version")
        if canon(m.group(1)) == canon(dist):
            found = m.group(2)
    return found


def same_version(a: str, b: str) -> bool:
    """`a` and `b` name the same release (PEP 440: `1.0` == `1.0.0`); a string that is
    not a version (a commit ref) only equals itself."""
    from packaging.version import InvalidVersion, Version
    try:
        return Version(a) == Version(b)
    except InvalidVersion:
        return a == b


def app_closure_key(app_spec: "AppSpec", pyver: str) -> str:
    """The closure's cache identity: (app source name, lockfile hash,
    library_pin, the packaged M's hash when `deps` is set, pyver). Distinct
    from any single-purl key so a closure image/
    venv is never confused with a one-library one, and the vulnerable-pin and
    patched-pin builds land in SEPARATE cache entries (the version-bump mutation
    needs both to coexist)."""
    src_name = re.sub(r"[^A-Za-z0-9]+", "_", Path(app_spec.source.rstrip("/")).name)
    lh = lockfile_hash(resolve_repo_path(app_spec.lockfile))
    pin = app_spec.library_pin or "nopin"
    pin_safe = re.sub(r"[^A-Za-z0-9]+", "_", pin)
    if app_spec.library_pin and "git+" in pin:
        # A commit pin: the name and the full hash, not the repo URL (a tag is <= 128 chars)
        name, ref = parse_library_pin(pin)
        pin_safe = re.sub(r"[^A-Za-z0-9]+", "_", name) + "_" + version_tag(ref)
    deps = f"_m{deps_hash(resolve_repo_path(app_spec.deps))}" if app_spec.deps else ""
    return f"app_{src_name}_{lh}_{pin_safe}{deps}+py{pyver}"


def deps_hash(deps_dir: Path) -> str:
    """A short hash of every file under `deps_dir` (path and bytes): the packaged
    M's identity in the image key, so two attempts' Ms never share an image."""
    h = hashlib.sha256()
    for p in sorted(Path(deps_dir).rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            h.update(p.relative_to(deps_dir).as_posix().encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()[:12]


@dataclass
class Sandbox:
    """A sandbox bound to a specific library@version.

    The per-run `workdir` is ephemeral and removed by `close()` / `__exit__`;
    it holds `app.py` (and, for a transitive seed, the wrapper package M) and is
    bind-mounted into the verification container at /app. Prefer using Sandbox
    as a context manager:

        with open_sandbox(purl, version) as sandbox:
            ...
        # sandbox.workdir is gone here.
    """

    library_purl: str       # e.g. "pkg:pypi/pyyaml"
    library_version: str    # e.g. "5.3.1"
    venv_dir: Path          # interpreter root (/usr/local in-container); see below
    workdir: Path           # ephemeral; removed by close() / __exit__
    # Verification backend. `open_sandbox` always returns "docker": the whole
    # oracle runs inside a per-CVE container image (sandbox/docker.py) and
    # `docker_image` is that image's tag, with `venv_dir` set to the workdir as a
    # harmless placeholder. The in-container driver (progstore.RUN_HARNESS)
    # constructs a Sandbox directly with the DEFAULT "host" -> `verify()` runs its
    # in-process branch against /usr/local + /app inside the container.
    backend: str = "host"
    docker_image: str | None = None
    # Set on the transitive/real-app path (wiki/raw/v3-docs/HANDOFF-full-closure-sandbox.md):
    # the app whose pinned closure this sandbox stood up. None => single-purl seed.
    app_spec: "AppSpec | None" = None

    @property
    def python(self) -> Path:
        return self.venv_dir / "bin" / "python"

    def close(self) -> None:
        """Remove the ephemeral workdir if it still exists.

        Idempotent and tolerant of missing/already-cleaned dirs so
        callers can call it from `try/finally` without extra guards.
        """
        try:
            if self.workdir.exists():
                shutil.rmtree(self.workdir, ignore_errors=True)
        except Exception:
            # Workdir cleanup is best-effort; failing should never
            # propagate over the pipeline's actual output.
            pass

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def popen_python(
        self,
        script: str | Path,
        *,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        cwd: Path | None = None,
        stdin: int | None = None,
        text: bool = True,
    ) -> subprocess.Popen:
        """Long-running variant: caller manages lifecycle (e.g. for the HTTP server).

        `stdin` defaults to None (inherit the parent's stdin, unchanged) so the
        HTTP transport is byte-identical to before. Pass subprocess.PIPE to make
        the child's stdin writable -- the CLI `stdin` transport uses this to
        deliver the payload as the program's standard input.

        `text=False` returns stdout/stderr as raw bytes. The PoC payload builder
        needs it: its stdout IS the payload, which may be binary (a pickle)."""
        merged_env = os.environ.copy()
        if env:
            merged_env.update(env)
        merged_env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
        merged_env.setdefault("PYTHONUNBUFFERED", "1")
        cmd = [str(self.python), str(script), *(args or [])]
        return subprocess.Popen(
            cmd,
            cwd=str(cwd or self.workdir),
            env=merged_env,
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=text,
            # Put the app in its own process group so V_dyn teardown can kill the
            # WHOLE tree (the server plus any child it spawned, e.g. the `sh`/
            # `touch` from an os.system/subprocess payload). Killing only the
            # parent leaves those children orphaned; they can then write the
            # shared side-effect canary into the next sample's window (false
            # "still exploitable") or keep the fixed port held (EADDRINUSE).
            start_new_session=True,
        )


def _stage_app_source(app_spec: "AppSpec", workdir: Path) -> None:
    """Copy the app's checked-in files into the ephemeral workdir, so
    V_dyn/replay run the REAL app (workdir/app.py + any first-party package)
    exactly as a single-purl seed's synthesized app.py is run from workdir."""
    src = resolve_repo_path(app_spec.source)
    if not src.exists():
        raise RuntimeError(f"app source missing: {src}")
    if src.is_dir():
        for child in src.iterdir():
            if child.name in {"requirements.in", "requirements.lock"}:
                continue  # build inputs, not runtime files
            dst = workdir / child.name
            if child.is_dir():
                shutil.copytree(child, dst)
            else:
                shutil.copy(child, dst)
    else:
        shutil.copy(src, workdir / "app.py")


def open_sandbox(
    purl: str,
    version: str,
    *,
    extra_reqs: list[str] | None = None,
    python_version: str | None = None,
    app_spec: "AppSpec | None" = None,
    lockfile: str | None = None,
) -> Sandbox:
    """Materialize a Docker sandbox for `library@version` in a fresh workdir.

    Docker is the only backend: a per-CVE (or per-app-closure) image is built/
    reused and the whole oracle runs inside a throwaway container over the
    bind-mounted workdir (sandbox/docker.py). Raises if Docker is unavailable --
    there is no host-venv fallback. `lockfile` is the seed's own lock
    (`Library.lockfile`), which the per-CVE image installs instead of resolving.
    """
    from vexds.sandbox import docker as dockersandbox
    if not dockersandbox.docker_available():
        raise RuntimeError(
            "docker not found on PATH; the sandbox is Docker-only (no host-venv "
            "fallback). Install/start Docker to run verification."
        )
    workdir = Path(tempfile.mkdtemp(prefix="vexds-sample-"))
    if app_spec is not None:
        # Stage the real app's files (app.py + wrapper package M) so the
        # container runs workdir/app.py against workdir/<M> via the /app mount.
        _stage_app_source(app_spec, workdir)
        image = dockersandbox.ensure_app_image(app_spec, python_version=python_version)
    else:
        image = dockersandbox.ensure_cve_image(
            purl, version, extra_reqs=extra_reqs, python_version=python_version,
            lockfile=lockfile,
        )
    # venv_dir is unused on the docker path; point it at workdir so the dataclass
    # invariant (a real Path) still holds.
    return Sandbox(
        library_purl=purl,
        library_version=version,
        venv_dir=workdir,
        workdir=workdir,
        backend="docker",
        docker_image=image,
        app_spec=app_spec,
    )


def wait_for_port(host: str, port: int, *, timeout_s: float = 5.0,
                  alive: Callable[[], bool] | None = None) -> bool:
    """Block until a TCP port accepts connections, or timeout. With `alive` (e.g. "the
    server process has not exited"), stop as soon as it returns False: a server that died
    will never bind, so a long budget costs nothing when the start fails."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        # Connect first, then ask `alive`: an app that forks its server and exits 0 has
        # a bound port and no live parent (#104 review).
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            try:
                sock.connect((host, port))
                return True
            except OSError:
                pass
        if alive is not None and not alive():
            return False
        time.sleep(0.1)
    return False


def _only_time_wait(port: int) -> bool:
    """Whether every socket the kernel lists on local `port` is in TIME_WAIT (state 06): a
    closed connection, which no wait here outlasts. Anything else on the port (a listener, a
    socket bound but not yet listening, a live connection) may still go, so it is waited
    out (#93 review). False when the tables cannot be read (not Linux): wait as before."""
    states, read = set(), False
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            rows = Path(table).read_text().splitlines()[1:]
        except OSError:
            continue
        read = True
        for row in rows:
            f = row.split()
            if len(f) > 3 and int(f[1].rsplit(":", 1)[1], 16) == port:
                states.add(f[3])
    return read and states == {"06"}


def wait_for_port_free(host: str, port: int, *, timeout_s: float = 10.0) -> bool:
    """Block until a TCP port can actually be bound, or timeout. Inverse of
    wait_for_port: guards against a prior run's server whose socket has not yet
    been released, which otherwise makes the next launch fail with EADDRINUSE.
    Returns True if the port is bindable.

    We probe by *binding*, not by connecting. A connect probe cannot see a
    socket lingering in TIME_WAIT (a prior child that used a plain
    ``socketserver.TCPServer``, i.e. ``allow_reuse_address=False``): the socket
    is no longer listening, so connect() is refused and the port looks "free",
    yet bind() still raises EADDRINUSE. We deliberately do NOT set SO_REUSEADDR
    on the probe socket, so its bindability matches exactly what the child's
    default TCPServer will experience.

    TIME_WAIT is not waited out. When every socket on the port is in TIME_WAIT,
    which lasts ~60 s, longer than any timeout here, return False at once instead
    of running the timeout out (every benign run paid 10 s for it); anything else
    holding the port is waited for as before."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            # No SO_REUSEADDR: mirror a default TCPServer's bind semantics so a
            # TIME_WAIT remnant is correctly seen as "not yet free".
            try:
                sock.bind((host, port))
                return True  # bind succeeded -> genuinely free
            except OSError:
                pass
        if _only_time_wait(port):
            return False  # only TIME_WAIT: waiting cannot help
        time.sleep(0.1)
    return False
