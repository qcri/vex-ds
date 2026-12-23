"""Docker-backed construction sandbox.

This module builds a per-CVE Docker *image* and runs
each candidate's full oracle V = V_spec /\\ V_stat /\\ V_dyn inside a throwaway
container -- reusing the exact same `run_harness.py` driver that `replay.py`
already runs post-hoc (progstore.RUN_HARNESS), so the verdict is the identical
code path with no drift.

Why this eliminates the run4 bug class *by construction*:

  * the exploit's effect (a file in the watched directory, the SSRF canary's
    marker) is written to a per-container tmpfs -- invisible to the host and to every other container, so
    cross-sample contamination is impossible (no shared-canary window);
  * the fixed verification port lives in the container's own network namespace,
    so there is no EADDRINUSE / TIME_WAIT and containers can run in parallel;
  * teardown is the container exiting (`--rm`) -- no orphaned sh/touch children,
    no process-group kill, no wait_for_port_free.

The whole oracle runs *inside* one container (the app server, the PoC client,
and the SSRF canary are all on 127.0.0.1 within run_harness.py, `verify/probes/net.py`),
so no port is published and the container has no network. `isolation_args` is
the one definition of that isolation; the build-time verify and `vexds replay`
both use it, and no caller can opt out (#48).

Docker is the only backend: `sandbox.open_sandbox` always builds/uses one of
these images and runs the oracle in a throwaway container.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from vexds.sandbox import (
    app_closure_key,
    library_requirement,
    lock_pin,
    parse_library_pin,
    same_version,
    resolve_repo_path,
    version_tag,
)

if False:  # typing only
    from vexds.spec.models import AppSpec


from vexds import IMAGE_VERSION  # noqa: E402

BASE_REPO = "vexds-harness"           # per-pyver tag: vexds-harness:base-py3.14
CVE_REPO = "vexds-cve"                # per-library tag: vexds-cve:<pkg>_<ver>_py<pyver>


def _repo_root() -> Path:
    from vexds.paths import REPO_ROOT
    return REPO_ROOT


def docker_available() -> bool:
    return shutil.which("docker") is not None


def _host_pyver() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}"


def effective_pyver(python_version: str | None) -> str:
    """The MAJOR.MINOR the container base should use for this seed.

    None -> the host interpreter's version (so seeds that declared no
    python_version -- the run5 clean set -- get the *same* interpreter family
    they were verified under on the host, not an arbitrary 3.11). A "3.14.3"
    is normalized to "3.14" so it maps onto a python:<ver>-slim tag.
    """
    ver = python_version or _host_pyver()
    parts = ver.split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else ver


def _image_exists(tag: str) -> bool:
    return subprocess.run(
        ["docker", "image", "inspect", tag],
        capture_output=True, text=True,
    ).returncode == 0


def _image_id(tag: str) -> str:
    """The image's ID, hex without the `sha256:` prefix."""
    return subprocess.run(
        ["docker", "image", "inspect", "-f", "{{.Id}}", tag],
        capture_output=True, text=True, check=True,
    ).stdout.strip().removeprefix("sha256:")


def harness_base_tag(pyver: str) -> str:
    return f"{BASE_REPO}:base-py{pyver}-{IMAGE_VERSION}"


#: The pipeline's own interpreter inside every image (docker/harness.Dockerfile):
#: a venv apart from the system Python the app and its library use, so a mutant
#: image can uninstall the library without breaking the oracle.
HARNESS_PYTHON = "/opt/vexds-venv/bin/python"

#: Every `pip install` in a build keeps its downloads in a BuildKit cache, outside the
#: image: a rebuild (fresh images after a code change, #88) installs from local disk
#: instead of fetching again, and the image is the same as without it. `docker rmi`
#: leaves the cache.
#:
#: The caches are kept apart (#95 review). A seed's or app's dependencies may come from
#: source distributions, whose build code runs with write access to the cache: in a cache
#: shared with our tooling or with another seed it could plant a wheel that a later build
#: installs. So our tooling (docker/harness.Dockerfile, docker/relabel.Dockerfile) has its
#: own cache, `vexds-pip-tooling`, and every build that installs a seed's or app's
#: dependencies has one keyed by what it installs (`pip_cache`). A first build of a new
#: seed downloads again; a rebuild of the same image does not.
#:
#: To drop only these caches on a shared daemon (a bare `docker builder prune` clears
#: everyone's), prune their records by ID:
#:   for id in $(docker buildx du --verbose |
#:       awk 'BEGIN{RS=""} /with id "\/vexds-pip-/' | awk '/^ID:/{print $2}'); do
#:     docker builder prune -f --filter "id=$id"; done
PIP_CACHE_TOOLING_ID = "vexds-pip-tooling"


def pip_cache(key: str) -> str:
    """The `RUN --mount` for a build that installs a seed's or app's dependencies: a cache of
    its own, keyed by `key` (what the build installs, e.g. its image tag or its lockfile)."""
    digest = hashlib.sha256(key.encode()).hexdigest()[:16]
    return f"--mount=type=cache,id=vexds-pip-seed-{digest},target=/root/.cache/pip"


def deps_install(cache: str) -> str:
    """The RUN that installs every package folder under /tmp/deps (the app's packaged
    first-party dependencies, `AppSpec.deps`: SYNTH's M) without its requirements,
    which the lock already installed, then drops the sources so only the installed
    copy is left in the image. `cache` is the lock's pip cache: pip never caches a
    wheel it builds from a local folder, and M's build runs no model-written code
    (the builder writes its pyproject.toml; the model's files are the package)."""
    return (f"RUN {cache} pip install --disable-pip-version-check --no-deps /tmp/deps/*/ "
            "&& rm -rf /tmp/deps")


def docker_build(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    """`docker build <args>` with BuildKit on. The pip caches' `RUN --mount` needs it: the legacy
    builder (an engine before 23.0, or DOCKER_BUILDKIT=0) reads the mount as a command and the
    build fails (#95 review). Every image vexds builds goes through here."""
    return subprocess.run(["docker", "build", *args],
                          env={**os.environ, "DOCKER_BUILDKIT": "1"}, **kwargs)


#: The oldest app interpreter a harness image takes (docker/harness.Dockerfile): V_dyn's
#: audit hook (sys.addaudithook) needs 3.8. Below 3.11 the pipeline itself runs on a
#: separate CPython 3.11 inside the image; the app keeps python:<pyver>.
MIN_APP_PYVER = (3, 8)


def check_app_pyver(pyver: str) -> None:
    """Refuse an interpreter older than MIN_APP_PYVER with a clear message, before a build."""
    try:
        major, minor = (int(p) for p in pyver.split(".")[:2])
    except ValueError:
        raise ValueError(f"python_version {pyver!r} is not MAJOR.MINOR") from None
    if (major, minor) < MIN_APP_PYVER:
        raise ValueError(f"python_version {pyver} is older than the harness supports "
                         f"({'.'.join(map(str, MIN_APP_PYVER))}: V_dyn's audit hook needs it)")


def ensure_harness_base(pyver: str, *, build_timeout_s: int = 1800) -> str:
    """Build vexds-harness:base-py<pyver> (pipeline + analyzers on python:<pyver>)
    if it is not already present. Idempotent; returns the tag. Below 3.11 the
    pipeline's venv gets its own CPython 3.11 (docker/harness.Dockerfile)."""
    check_app_pyver(pyver)
    if not docker_available():
        raise RuntimeError("docker not found on PATH; the sandbox is Docker-only")
    tag = harness_base_tag(pyver)
    if _image_exists(tag):
        return tag
    repo = _repo_root()
    dockerfile = repo / "docker" / "harness.Dockerfile"
    if not dockerfile.exists():
        raise RuntimeError(f"base Dockerfile missing at {dockerfile}")
    build = docker_build(
        ["--build-arg", f"PYVER={pyver}",
         "-f", str(dockerfile), "-t", tag, str(repo)],
        capture_output=True, text=True, timeout=build_timeout_s,
    )
    if build.returncode != 0:
        raise RuntimeError(f"harness base build (py{pyver}) failed:\n{build.stderr[-2000:]}")
    return tag


def _purl_pkg_name(purl: str) -> str:
    if not purl.startswith("pkg:pypi/"):
        raise ValueError(f"only pkg:pypi/<name> PURLs are supported: {purl}")
    return purl[len("pkg:pypi/"):]


def cve_image_tag(purl: str, version: str, pyver: str, extra_reqs: list[str] | None = None,
                  lock: str | None = None) -> str:
    """The per-CVE image's tag. The seed's `extra_reqs` are part of it (a short
    hash), so a seed that pins a dependency (terminal-controller's `mcp<2`) never
    reuses an image built without the pin. So is the seed's lock (`_l<hash>` of its
    text), so an image resolved without it, or with another lock, is never reused.
    A commit ref's tag carries the full hash (`version_tag`)."""
    safe = _purl_pkg_name(purl).lower().replace("-", "_")
    ver = version_tag(version)
    extra = ""
    if extra_reqs:
        extra = "_x" + hashlib.sha256("\n".join(sorted(extra_reqs)).encode()).hexdigest()[:8]
    if lock is not None:
        extra += "_l" + hashlib.sha256(lock.encode()).hexdigest()[:8]
    return f"{CVE_REPO}:{safe}_{ver}_py{pyver.replace('.', '_')}{extra}_{IMAGE_VERSION}"


def ensure_cve_image(
    purl: str,
    version: str,
    *,
    extra_reqs: list[str] | None = None,
    python_version: str | None = None,
    lockfile: str | None = None,
    build_timeout_s: int = 1200,
) -> str:
    """Build (once) and return the per-CVE image tag: the pinned vulnerable
    library on top of the pipeline+analyzer base for the seed's interpreter.

    The image IS the per-CVE environment, cached by tag across all candidates
    of the seed.

    `lockfile` (the seed's own `requirements.lock`, `Library.lockfile`): the image
    installs that frozen closure with `--no-deps` instead of resolving the library
    and `extra_reqs` against PyPI today (the lock already holds the extras). At a
    `version` other than the one the lock pins (the fixed run), the library is then
    installed over the lock, as `ensure_app_image` does with a `library_pin`
    (wiki/decisions/2026-12-23-seed-lock.md).
    """
    pyver = effective_pyver(python_version)
    base = ensure_harness_base(pyver, build_timeout_s=build_timeout_s)
    lock = None
    if lockfile:
        path = resolve_repo_path(lockfile)
        if not path.is_file():
            raise RuntimeError(f"seed lock missing: {path}")
        lock = path.read_text()
    tag = cve_image_tag(purl, version, pyver, extra_reqs, lock)
    if _image_exists(tag):
        return tag

    pkg = _purl_pkg_name(purl)
    if lock is not None:
        dockerfile = _locked_cve_dockerfile(base, pkg, version, lock, lockfile)
    else:
        # `pkg==version`, or `pkg @ git+<repo>@<hash>` for the fixed run of a fix only a commit has
        reqs = [library_requirement(pkg, version), "coverage>=7.4", *(extra_reqs or [])]
        # shlex.quote so requirement specifiers with shell metacharacters (e.g.
        # "numpy<2") survive the Dockerfile RUN /bin/sh -c layer intact.
        req_str = " ".join(shlex.quote(r) for r in reqs)
        dockerfile = (
            f"FROM {base}\n"
            f"WORKDIR /app\n"
            f"RUN {pip_cache(tag)} pip install --disable-pip-version-check {req_str}\n"
        )
    with tempfile.TemporaryDirectory(prefix="vexds-cveimg-") as ctx:
        (Path(ctx) / "Dockerfile").write_text(dockerfile)
        if lock is not None:
            (Path(ctx) / "requirements.lock").write_text(lock)
        build = docker_build(
            ["-t", tag, ctx],
            capture_output=True, text=True, timeout=build_timeout_s,
        )
    if build.returncode != 0:
        raise RuntimeError(
            f"cve image build for {library_requirement(pkg, version)} (py{pyver}) failed:\n"
            f"{build.stderr[-2000:]}"
        )
    return tag


def _locked_cve_dockerfile(base: str, pkg: str, version: str, lock: str, where: str) -> str:
    """The per-CVE Dockerfile of a seed with its own lock: the lock with `--no-deps`
    (+ coverage, which every image adds itself), from /tmp so /app holds no lock a
    manifest reader would take for the app's. A lock that does not list the library
    is refused; one that pins another version than `version` (the fixed run) gets the
    library installed over it, as `library_pin_install` does for an app closure."""
    try:
        pinned = lock_pin(lock, pkg)
    except ValueError as exc:
        raise RuntimeError(f"seed lock {where}: {exc}") from None
    if pinned is None:
        raise RuntimeError(f"seed lock {where} does not pin {pkg}")
    cache = pip_cache(lock)
    lines = [f"FROM {base}", "WORKDIR /app",
             "COPY requirements.lock /tmp/requirements.lock",
             f"RUN {cache} pip install --disable-pip-version-check --no-deps "
             "-r /tmp/requirements.lock 'coverage>=7.4' && rm /tmp/requirements.lock"]
    if not same_version(pinned, version):
        lines.append(library_pin_install(library_requirement(pkg, version), cache))
    return "\n".join(lines) + "\n"


def pinned_lock(freeze: str, header: str) -> str:
    """`pip freeze` output as a lock file the app image installs verbatim: every line
    `name==version`. Anything else (a `name @ file://...` from a local build, an
    editable install) cannot be reinstalled from PyPI and is refused."""
    lines = [ln.strip() for ln in freeze.splitlines() if ln.strip()]
    bad = [ln for ln in lines if not re.fullmatch(r"[A-Za-z0-9._-]+==[^\s;]+", ln)]
    if bad:
        raise RuntimeError(f"pip freeze gave lines that are not name==version: {bad[:5]}")
    return "\n".join([f"# {header}", *lines]) + "\n"


def freeze_cve_image(purl: str, version: str, *, extra_reqs: list[str] | None = None,
                     python_version: str | None = None, lockfile: str | None = None,
                     timeout_s: int = 300) -> str:
    """The per-CVE image's installed closure as a lock file: `pip freeze --all` of
    the app's Python (the harness has its own venv), without coverage, which every
    image adds itself. `--all` keeps pip, setuptools and wheel, which a plain freeze
    leaves out on Python <= 3.11, so an extra that pins one (`setuptools<81`) is in
    the lock too (#118 review). A synthetic transitive seed has no `app:` lock (#111):
    its library is resolved with today's dependencies as for a direct seed, and
    this lock is what the app image then installs with `--no-deps`. It pins L
    (M asks only for `L>=x.y`) and never holds M, which is installed after it.
    With the seed's own lock (`lockfile`), the image installs it, so the freeze
    gives the same pins back (wiki/decisions/2026-12-23-seed-lock.md)."""
    tag = ensure_cve_image(purl, version, extra_reqs=extra_reqs,
                           python_version=python_version, lockfile=lockfile)
    run = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "python",
                          tag, "-m", "pip", "freeze", "--all", "--disable-pip-version-check",
                          "--exclude", "coverage"],
                         capture_output=True, text=True, timeout=timeout_s)
    if run.returncode != 0:
        raise RuntimeError(f"pip freeze in {tag} failed: {run.stderr[-400:]}")
    return pinned_lock(run.stdout, f"pip freeze of {_purl_pkg_name(purl)}=={version} "
                                   f"{' '.join(extra_reqs or [])}".rstrip())


def _canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pip_check(dist: str, allow: tuple[str, ...] | list[str] = ()) -> str:
    """The shell command that checks an image after `dist` is uninstalled: `pip
    check`, so nothing else installed needed it. Every "X requires Y, which is not
    installed." line fails it, except X one of `allow` (the app's packaged
    first-party dependencies, `AppSpec.deps`: SYNTH's M) needing `dist`, as a
    transitive app's M declares L (handoff/2026-11-05-transitive-m-as-dependency).
    A version conflict ("X has requirement Y, but you have Z") or a platform line
    is left out: removing `dist` cannot cause one, so it was in the image already
    (dtale's: the harness's wheel 0.46.3 wants packaging>=24, the app pins 23;
    #109). Anything else pip prints (a crash on stderr) fails."""
    name = lambda n: "[-_.]".join(_canon(n).split("-"))
    allow_re = "|".join(name(a) for a in allow) or "^$"
    # stderr joins the stream, so a check that fails without a stdout line fails here.
    return ("{ pip check --disable-pip-version-check 2>&1 || true; } | awk "
            f"-v l='^{name(dist)}$' -v ok='^({allow_re})$' "
            "'/^No broken requirements found\\.$/ {next} "
            "/^[^ ]+ [^ ]+ has requirement .*, but you have / {next} "
            "/ is not supported on this platform/ {next} "
            "/^[^ ]+ [^ ]+ requires [^ ]+, which is not installed\\.$/ "
            "{ r = tolower($4); sub(/,$/, \"\", r); if (r ~ l && tolower($1) ~ ok) next } "
            "{ print; bad = 1 } END { exit bad }'")


def deps_names(deps_dir: Path | None) -> tuple[str, ...]:
    """The package folders under an app's `deps` dir (each one's distribution name)."""
    if deps_dir is None or not Path(deps_dir).is_dir():
        return ()
    return tuple(p.name for p in sorted(Path(deps_dir).iterdir()) if p.is_dir())


def ensure_uninstalled_image(base_tag: str, dist: str, *, allow: tuple[str, ...] = (),
                             build_timeout_s: int = 600) -> str:
    """A component_not_present mutant's image (wiki/concepts/mutation-cnp.md): the
    seed's image with `dist` uninstalled from the app's interpreter, then `pip
    check` (`pip_check`, with `allow`), so nothing else installed needed it. The
    pipeline's own venv is not touched (docker/harness.Dockerfile). The tag keeps
    the base's version suffix, so the usual `docker rmi` of `*-v<version>` images
    refreshes it too. Raises when the build fails (e.g. `pip check` finds a
    package that needed `dist`)."""
    head, _, ver = base_tag.rpartition("_")
    safe = re.sub(r"[^a-z0-9]+", "_", dist.lower()).strip("_")
    tag = f"{head}_no_{safe}_{ver}"
    if _image_exists(tag):
        return tag
    dockerfile = (f"FROM {base_tag}\n"
                  f"RUN pip uninstall -y {shlex.quote(dist)} && {pip_check(dist, allow)}\n")
    with tempfile.TemporaryDirectory(prefix="vexds-cnpimg-") as ctx:
        (Path(ctx) / "Dockerfile").write_text(dockerfile)
        build = docker_build(["-t", tag, ctx],
                              capture_output=True, text=True, timeout=build_timeout_s)
    if build.returncode != 0:
        raise RuntimeError(f"image without {dist} failed to build: {_uninstall_failure(build.stderr)}")
    return tag


#: What `pip check` prints for a broken requirement; the reason a CNP is refused (#109).
#: A whole pip check line ("<dist> <version> requires ..."), so the RUN step's command,
#: whose filter quotes these phrases, is not taken for one (titiler-run4).
_PIP_CHECK_LINE = re.compile(r"^[^ ]+ [^ ]+ (requires [^ ]+, which is not installed\."
                             r"|has requirement .+, but you have .+|is not supported on this platform\.?)$")
#: pip's own chatter in the RUN step, which is not the reason.
_PIP_NOISE = re.compile(r"Running pip as the 'root' user|pip\.pypa\.io/warnings/venv|root-user-action"
                        r"|^Found existing installation|^Uninstalling |^Successfully uninstalled ")


def _uninstall_failure(stderr: str) -> str:
    """Why the image without L did not build, from BuildKit's output: pip check's lines
    ("s3fs 2024.9.0 requires fsspec, which is not installed."), without the step and
    timing prefixes, each once; else the RUN step's other lines (pip's warnings left
    out); else the output's tail."""
    lines = [re.sub(r"^(#\d+\s+)?\d+(\.\d+)?\s+", "", ln).strip() for ln in stderr.splitlines()]
    checks = [ln for ln in lines if _PIP_CHECK_LINE.search(ln)]
    if checks:
        return "pip check: " + "; ".join(dict.fromkeys(checks))
    step = [ln for ln in stderr.splitlines() if re.match(r"^#\d+\s+\d+(\.\d+)?\s", ln)]
    rest = [ln for ln in (re.sub(r"^#\d+\s+\d+(\.\d+)?\s+", "", s).strip() for s in step)
            if ln and not _PIP_NOISE.search(ln)]
    return "; ".join(dict.fromkeys(rest))[-600:] if rest else stderr[-600:]


#: Run in a seed's image with the app's interpreter: where fq_call is defined
#: (vexds.build.vcnp_dummy.resolve_fq_call, kept self-contained: the app's Python
#: has no vexds) and the image's site-packages, as one JSON line.
_RESOLVE_SCRIPT = r"""
import importlib, inspect, json, sys, sysconfig
module, fq = sys.argv[1], sys.argv[2]
mod = importlib.import_module(module)
parts = fq.split(".")
head, last = (parts[-2], parts[-1]) if len(parts) > 1 else (None, parts[-1])
owner = mod if head is None or head == module.rsplit(".", 1)[-1] else getattr(mod, head)
obj = inspect.unwrap(getattr(owner, last))
print(json.dumps({"site": sysconfig.get_paths()["purelib"], "file": inspect.getsourcefile(obj),
                  "qualname": obj.__qualname__, "is_class": inspect.isclass(obj)}))
"""


def read_installed(image: str, module: str, fq_call: str, *, timeout_s: int = 300) -> dict:
    """VCNP (`dummy_function`): the seed's installed library, read from its image.
    Returns {"def": [file inside site-packages, qualname, is_class], "files": {path
    inside site-packages: source}} for every .py file of fq_call's top-level
    package (or its single module), the shape `apply_mutation(installed=...)`
    takes. Raises RuntimeError when fq_call cannot be resolved there."""
    run = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "python",
                          image, "-c", _RESOLVE_SCRIPT, module, fq_call],
                         capture_output=True, text=True, timeout=timeout_s)
    if run.returncode != 0:
        raise RuntimeError(f"cannot resolve {fq_call} in {image}: {run.stderr[-400:]}")
    info = json.loads(run.stdout.strip().splitlines()[-1])
    site = info["site"].rstrip("/") + "/"
    if not info["file"].startswith(site):
        raise RuntimeError(f"{fq_call} is defined outside site-packages: {info['file']}")
    rel = info["file"][len(site):]
    top = rel.split("/", 1)[0]
    cid = subprocess.run(["docker", "create", image], capture_output=True, text=True,
                         check=True).stdout.strip()
    try:
        with tempfile.TemporaryDirectory(prefix="vexds-vcnp-lib-") as tmp:
            subprocess.run(["docker", "cp", f"{cid}:{site}{top}", tmp], capture_output=True,
                           check=True, timeout=timeout_s)
            root = Path(tmp)
            files = {str(p.relative_to(root)): p.read_text(encoding="utf-8", errors="replace")
                     for p in sorted(root.rglob("*.py")) if "__pycache__" not in p.parts}
    finally:
        subprocess.run(["docker", "rm", cid], capture_output=True)
    return {"def": [rel, info["qualname"], bool(info["is_class"])], "files": files,
            "site": info["site"]}


def imports_ok(image: str, module: str, *, timeout_s: int = 300) -> tuple[bool, str]:
    """Whether `module` imports in `image` with the app's interpreter: for CNP, whether
    the wrapper M imports in the image without L (#109: pandas does without pyarrow),
    which decides that only the calls are guarded. Returns (ok, the error's last
    line, "" when it imports)."""
    run = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "python",
                          image, "-c", f"import {module}"],
                         capture_output=True, text=True, timeout=timeout_s)
    lines = [ln for ln in run.stderr.splitlines() if ln.strip()]
    return run.returncode == 0, (lines[-1][:300] if run.returncode and lines else "")


#: The VCNP image's import check: the first module must import; every other one
#: too, unless it needs another package that is not installed (an optional
#: dependency fails the same way without the rewrite).
_SMOKE_SCRIPT = r"""
import importlib, sys
mods = sys.argv[1:]
importlib.import_module(mods[0])
for m in mods[1:]:
    try:
        importlib.import_module(m)
    except ModuleNotFoundError as e:
        if (e.name or "").split(".")[0] == m.split(".")[0]:
            raise
"""


#: Run after a VCNP file is copied over the installed library (here and in
#: store/progstore.py `_VCNP_INSTALL`): the module's old bytecode is removed and
#: recompiled from the new file, and the package's RECORD line gets the new hash
#: and size. Otherwise the image still ships the vulnerable code as `.pyc`, and a
#: tool that reads bytecode or checks RECORD never sees the stub (#133). A legacy
#: `<module>.pyc` next to the file goes too, and RECORD keeps its own line ending
#: (pip writes CRLF), so the patched dist's RECORD looks like every other one.
#: Stdlib only and 3.6-safe: it runs under the app's interpreter.
_REFRESH_INSTALLED = r"""
import base64 as _b64, csv as _csv, hashlib as _hl, io as _io, pathlib as _pl, py_compile as _pyc

def refresh_installed(site, rel):
    site = _pl.Path(site)
    dst = site / rel
    cache = dst.parent / "__pycache__"
    if cache.is_dir():
        for old in cache.glob(dst.stem + ".*.pyc"):
            old.unlink()
    legacy = dst.with_suffix(".pyc")
    if legacy.is_file():
        legacy.unlink()
    _pyc.compile(str(dst), doraise=True)
    data = dst.read_bytes()
    digest = "sha256=" + _b64.urlsafe_b64encode(_hl.sha256(data).digest()).rstrip(b"=").decode()
    for record in site.glob("*.dist-info/RECORD"):
        with open(str(record), encoding="utf-8", newline="") as f:
            text = f.read()
        rows = list(_csv.reader(_io.StringIO(text, newline="")))
        hit = False
        for row in rows:
            if row and row[0] == rel:
                row[1:3] = [digest, str(len(data))]
                hit = True
        if hit:
            out = _io.StringIO(newline="")
            _csv.writer(out, lineterminator="\r\n" if "\r\n" in text else "\n").writerows(rows)
            with open(str(record), "w", encoding="utf-8", newline="") as f:
                f.write(out.getvalue())
"""

_REFRESH_SCRIPT = _REFRESH_INSTALLED + r"""
import sys
for _rel in sys.argv[2:]:
    refresh_installed(sys.argv[1], _rel)
"""


def ensure_patched_image(base_tag: str, files: dict[str, str], site: str,
                         smoke_import: str | list[str], *, build_timeout_s: int = 600) -> str:
    """A VCNP mutant's image (wiki/concepts/mutation-vcnp.md): the seed's image with
    `files` (path inside site-packages -> source) copied over the installed
    library, version unchanged, its bytecode and RECORD line refreshed
    (`_REFRESH_INSTALLED`), then the import check (`_SMOKE_SCRIPT`): the
    package, then each changed module (a list), so a rewrite that breaks the
    library's import fails here, in a submodule too (#57 review, 7b). The tag
    keeps the base's version suffix (the usual `docker rmi` refreshes it) and
    names the hash of the files and of the refresh script, so a change to the
    refresh rebuilds the image instead of reusing one built without it."""
    smoke = [smoke_import] if isinstance(smoke_import, str) else list(smoke_import)
    import hashlib
    digest = hashlib.sha256((json.dumps(files, sort_keys=True) + _REFRESH_SCRIPT).encode()).hexdigest()[:10]
    head, _, ver = base_tag.rpartition("_")
    tag = f"{head}_vcnp_{digest}_{ver}"
    if _image_exists(tag):
        return tag
    with tempfile.TemporaryDirectory(prefix="vexds-vcnpimg-") as ctx:
        lines = [f"FROM {base_tag}"]
        for i, (rel, text) in enumerate(sorted(files.items())):
            (Path(ctx) / f"f{i}.py").write_text(text)
            lines.append(f"COPY f{i}.py {site.rstrip('/')}/{rel}")
        (Path(ctx) / "_vexds_refresh.py").write_text(_REFRESH_SCRIPT)
        lines.append("COPY _vexds_refresh.py /tmp/_vexds_refresh.py")
        lines.append("RUN python /tmp/_vexds_refresh.py " + shlex.quote(site.rstrip("/"))
                     + "".join(" " + shlex.quote(rel) for rel in sorted(files))
                     + " && rm /tmp/_vexds_refresh.py")
        (Path(ctx) / "_vexds_smoke.py").write_text(_SMOKE_SCRIPT)
        lines.append("COPY _vexds_smoke.py /tmp/_vexds_smoke.py")
        lines.append("RUN python /tmp/_vexds_smoke.py " + " ".join(shlex.quote(m) for m in smoke)
                     + " && rm /tmp/_vexds_smoke.py")
        (Path(ctx) / "Dockerfile").write_text("\n".join(lines) + "\n")
        build = docker_build(["-t", tag, ctx],
                              capture_output=True, text=True, timeout=build_timeout_s)
    if build.returncode != 0:
        raise RuntimeError(f"VCNP image failed to build: {build.stderr[-600:]}")
    return tag


def app_image_tag(app_spec: "AppSpec", pyver: str) -> str:
    """Per-closure image tag, keyed on the closure identity (source name,
    lockfile hash, library_pin, pyver) -- NOT a single-purl key -- so a closure
    image is never confused with a one-library one and the vulnerable-pin /
    patched-pin builds are distinct tags."""
    key = app_closure_key(app_spec, pyver).replace("+", "_").replace(".", "_")
    return f"{CVE_REPO}:{key}_{IMAGE_VERSION}"


# Emits resolved.json inside the built image AND fails the build (exit 1) if the
# requested library_pin did not win -- stdlib only, so it runs on the slim base.
_RESOLVED_EMITTER = r'''
import json, re, sys
import importlib.metadata as md

def canon(n): return re.sub(r"[-_.]+", "-", n).lower()

lock = sys.argv[1]; pin = sys.argv[2] or None; out = sys.argv[3]
names = set()
for line in open(lock):
    line = line.strip()
    if not line or line.startswith("#") or line.startswith("-"): continue
    m = re.match(r"([A-Za-z0-9._-]+)\s*==", line)
    if m: names.add(canon(m.group(1)))
pin_name = pin_ver = pin_commit = None
if pin:
    pm = re.fullmatch(r"\s*([A-Za-z0-9._-]+)\s*==\s*([^\s;]+)\s*", pin)
    if pm:
        pin_name, pin_ver = pm.group(1), pm.group(2)
    else:   # `name @ git+<repo>@<hash>`: the version is the commit's, so check the commit
        cm = re.fullmatch(r"\s*([A-Za-z0-9._-]+)\s*@\s*git\+\S+@([0-9a-f]{40})\s*", pin)
        pin_name, pin_commit = cm.group(1), cm.group(2)
    names.add(canon(pin_name))
resolved = {}
for n in sorted(names):
    try: resolved[n] = md.version(n)
    except Exception: resolved[n] = None
payload = {"requested_library_pin": pin, "resolved": resolved}
if pin:
    got = resolved.get(canon(pin_name))
    if pin_commit:
        try: du = json.loads(md.distribution(pin_name).read_text("direct_url.json") or "{}")
        except Exception: du = {}
        got = (du.get("vcs_info") or {}).get("commit_id")
        payload["library_commit"] = got
    want = pin_commit or pin_ver
    payload["library_pin_satisfied"] = (got == want)
    if got != want:
        sys.stderr.write("library_pin NOT satisfied: requested %s, resolved %r\n" % (pin, got))
        json.dump(payload, open(out, "w"), indent=2); sys.exit(1)
json.dump(payload, open(out, "w"), indent=2)
print("resolved.json:", json.dumps(payload))
'''


def library_pin_install(pin: str, cache: str) -> str:
    """The Dockerfile line installing `library_pin` over the lock. A commit pin
    (`name @ git+<repo>@<hash>`) is forced in without dependencies: its version can
    equal the locked release's (templated_dictionary's fix commit says 1.2), so pip
    could keep the locked one, and the closure stays the lock's; resolved.json then
    checks the commit that was installed."""
    force = " --force-reinstall --no-deps" if parse_library_pin(pin)[1].startswith("git+") else ""
    return f"RUN {cache} pip install --disable-pip-version-check{force} {shlex.quote(pin)}"


def system_dep_check(dep: str) -> str:
    """The Dockerfile line asserting one `system_deps` entry is there: a command on
    PATH, or else an installed apt package. A library package (`libexpat1`) is no
    command, so `command -v` alone always failed it (#63, point 4)."""
    q = shlex.quote(dep)
    return (f"RUN command -v {q} >/dev/null 2>&1 || dpkg -s {q} >/dev/null 2>&1 || "
            f"(echo {shlex.quote('missing system_dep: ' + dep)} >&2; exit 1)")


def ensure_app_image(
    app_spec: "AppSpec",
    *,
    python_version: str | None = None,
    build_timeout_s: int = 1800,
) -> str:
    """Build (once) a per-closure image standing up the app's FULL pinned
    closure (app.py + wrapper M + library L) plus its native system_deps.

    Layers: base -> apt system_deps -> COPY+install lockfile (+coverage) ->
    library_pin override -> COPY app source -> emit+assert resolved.json ->
    assert system_deps binaries present. The pin assert and the binary assert
    both FAIL THE BUILD (nonzero) so a lost pin or a missing native tool can
    never silently ship.
    """
    pyver = effective_pyver(python_version)
    base = ensure_harness_base(pyver, build_timeout_s=build_timeout_s)
    tag = app_image_tag(app_spec, pyver)
    if _image_exists(tag):
        return tag

    lockfile = resolve_repo_path(app_spec.lockfile)
    if not lockfile.exists():
        raise RuntimeError(f"app lockfile missing: {lockfile}")
    app_src = resolve_repo_path(app_spec.source)
    if not app_src.exists():
        raise RuntimeError(f"app source missing: {app_src}")
    if app_spec.library_pin:
        parse_library_pin(app_spec.library_pin)  # validate early
    deps_dir = resolve_repo_path(app_spec.deps) if app_spec.deps else None
    if deps_dir is not None and not deps_dir.is_dir():
        raise RuntimeError(f"app deps missing: {deps_dir}")
    # The pip cache is keyed by what the lock installs, not by M: every attempt's
    # image then shares the lock-install layer and its downloads.
    cache = pip_cache(app_image_tag(app_spec.model_copy(update={"deps": None}), pyver))

    lines = [f"FROM {base}"]
    if app_spec.system_deps:
        deps = " ".join(shlex.quote(d) for d in app_spec.system_deps)
        lines.append(
            "RUN apt-get update && apt-get install -y --no-install-recommends "
            f"{deps} && rm -rf /var/lib/apt/lists/*"
        )
    lines += [
        "WORKDIR /app",
        "COPY requirements.lock /app/requirements.lock",
        # --no-deps: the lockfile is a FULL pip-freeze closure (every transitive dep
        # already pinned), so install it verbatim without re-resolving. A frozen set
        # can be un-resolvable by pip's resolver (e.g. giskard-agents), and re-
        # resolution would also drift versions away from the pinned closure. coverage
        # has no runtime deps, so --no-deps is safe for it too.
        f"RUN {cache} pip install --disable-pip-version-check --no-deps "
        "-r /app/requirements.lock 'coverage>=7.4'",
    ]
    if app_spec.library_pin:
        lines.append(library_pin_install(app_spec.library_pin, cache))
    if deps_dir is not None:
        lines += ["COPY deps/ /tmp/deps/", deps_install(cache)]
    lines += [
        "COPY appsrc/ /app/",
        "COPY _emit_resolved.py /app/_emit_resolved.py",
        "RUN python /app/_emit_resolved.py /app/requirements.lock "
        f"{shlex.quote(app_spec.library_pin or '')} /app/resolved.json",
    ]
    lines += [system_dep_check(dep) for dep in app_spec.system_deps]
    dockerfile = "\n".join(lines) + "\n"

    with tempfile.TemporaryDirectory(prefix="vexds-appimg-") as ctx:
        ctxp = Path(ctx)
        (ctxp / "Dockerfile").write_text(dockerfile)
        shutil.copy(lockfile, ctxp / "requirements.lock")
        (ctxp / "_emit_resolved.py").write_text(_RESOLVED_EMITTER)
        if deps_dir is not None:
            shutil.copytree(deps_dir, ctxp / "deps", ignore=shutil.ignore_patterns("__pycache__"))
        appsrc = ctxp / "appsrc"
        if app_src.is_dir():
            shutil.copytree(
                app_src, appsrc,
                ignore=shutil.ignore_patterns("requirements.in", "requirements.lock"),
            )
        else:
            appsrc.mkdir()
            shutil.copy(app_src, appsrc / "app.py")
        build = docker_build(
            ["-t", tag, str(ctxp)],
            capture_output=True, text=True, timeout=build_timeout_s,
        )
    if build.returncode != 0:
        raise RuntimeError(
            f"app closure image build for {app_spec.source} (py{pyver}) failed:\n"
            f"{build.stdout[-1500:]}\n{build.stderr[-2000:]}"
        )
    return tag


#: The user `vexds replay` runs as: its /app is baked into the image and handed to
#: this uid there (progstore's Dockerfiles), so nothing else needs to be writable.
REPLAY_USER = "65534:65534"


def isolation_args(*, memory: str = "2g", tmpfs_size: str = "128m", user: str,
                   read_only: bool = False) -> list[str]:
    """The `docker run` flags of every container that runs a model-written program,
    at build time and in `vexds replay` (#48): no network, a memory and a process
    limit, a private tmpfs `/tmp` (where the canary lands) and HOME in it. Hardening
    (#50): a non-root `user`, every Linux capability dropped, no privilege gain
    through setuid binaries, and with `read_only` a read-only root filesystem (only
    /tmp and the mounted /app are writable). USER/LOGNAME are set for every
    container so `getpass.getuser()` works: the verify container runs as the host
    uid, which has no account in the `python:<ver>-slim` image (1000 on a laptop, an
    LDAP uid on a cluster), and a library asking for the user name (GitPython's
    commit author) otherwise dies on getpwuid (2026-10-29). Replay's 65534 is
    `nobody` there, so it now reports the same name as verify."""
    return [
        "--network", "none",
        "--memory", memory, "--pids-limit", "512",
        "--tmpfs", f"/tmp:exec,size={tmpfs_size}",
        "--user", user,
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        *(["--read-only"] if read_only else []),
        "--env", "HOME=/tmp",
        "--env", "USER=vexds", "--env", "LOGNAME=vexds",
        "--env", "PYTHONDONTWRITEBYTECODE=1",
    ]


def host_user() -> str:
    """This process's uid:gid: the container user that may write the bind-mounted
    staging folder, which belongs to it. The verify container is non-root only when
    vexds is: run as root, it gets 0:0 (the other hardening still holds), with a
    warning."""
    import os
    if os.getuid() == 0:
        import warnings
        warnings.warn("vexds runs as root, so the verify container does too (--user 0:0)",
                      stacklevel=2)
    return f"{os.getuid()}:{os.getgid()}"


def isolation_limits(engine: str | None) -> dict[str, str]:
    """The memory and /tmp size for a seed's V_stat engine: the reachability engines
    (CodeQL over the install closure, then Pysa) need far more than Bandit."""
    from vexds.verify.stat import REACH_ENGINES
    return ({"memory": "6g", "tmpfs_size": "4g"} if engine in REACH_ENGINES
            else {"memory": "2g", "tmpfs_size": "128m"})


def run_verify_container(
    image: str,
    staging_dir: Path,
    *,
    run_timeout_s: int = 120,
    memory: str = "2g",
    tmpfs_size: str = "128m",
    driver: str = "run_harness.py",
) -> dict:
    """Run run_harness.py (or another staged `driver`, e.g. the fixed run's)
    inside a fresh container over the staged candidate.

    `staging_dir` holds app.py / poc.py / seed.json / harness.json /
    run_harness.py (written by verify._verify_docker). It is bind-mounted
    read-write at /app (the app rewrites app.py + emits its coverage trace
    there); the security-sensitive canary lands in the container-private tmpfs
    /tmp. Returns the parsed one-line JSON verdict from run_harness.py; on any
    failure returns a dict carrying `docker_error` so the caller can surface a
    non-admitting verdict rather than crash the run.
    """
    container = f"vexds-verify-{staging_dir.name}"
    cmd = [
        "docker", "run", "--rm", "--name", container,
        *isolation_args(memory=memory, tmpfs_size=tmpfs_size, user=host_user(), read_only=True),
        "-v", f"{staging_dir}:/app", "-w", "/app",
        image, HARNESS_PYTHON, driver,
    ]
    try:
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=run_timeout_s)
        stdout, stderr, code = run.stdout, run.stderr, run.returncode
    except subprocess.TimeoutExpired as exc:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
        return {
            "docker_error": "run timed out",
            "stderr": (exc.stderr or "")[-500:] if isinstance(exc.stderr, str) else "",
        }

    verdict = _parse_verdict(stdout)
    if "docker_error" not in verdict and not verdict:
        verdict = {"docker_error": "empty output"}
    if "docker_error" in verdict or verdict.get("parse_error"):
        verdict.setdefault("exit_code", code)
        verdict.setdefault("stderr", stderr[-500:])
    return verdict


def _parse_verdict(stdout: str) -> dict:
    """Pull the last JSON object out of run_harness.py stdout (tolerant of any
    leading logging noise). Mirrors replay._parse_verdict."""
    for line in reversed(stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return {"docker_error": "no JSON verdict on stdout"}
