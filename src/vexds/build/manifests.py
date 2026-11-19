"""The manifests a transitive sample ships with its packaged wrapper M
(handoff/2026-11-05-transitive-m-as-dependency, decided 2026-11-08), written to
`<seed>/shared/` since no mutant changes them:

    requirements.txt   the app's direct dependencies, from its imports: for a SYNTH app
                       (standard library only) just M by its folder, ./deps/config-ingest
                       (never L), so pip never looks M up on PyPI
    pyproject.toml     the app as a uv project: those dependencies, M as a local source
                       (`[tool.uv.sources]`), every installed version as an override
    uv.lock            `uv lock` on it: the graph app -> config-ingest -> pyyaml, with M
                       recorded as `source = { directory = "deps/config-ingest" }`

Versions are the image's: the lock, then `library_pin`, then M, as
`sandbox.docker.ensure_app_image` installs them. A synthetic transitive seed's lock is
a freeze of its library with today's dependencies (#111, `freeze_cve_image`). `uv lock` runs in a container
with a pinned uv, and the build fails unless every package in uv.lock is
installed in the image at the same version.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import libcst as cst

from vexds.sandbox import docker as dockersandbox
from vexds.store import progstore

UV_VERSION = "0.11.7"
#: The app project's name in pyproject.toml and uv.lock (the SBOM's root component).
#: Generic on purpose: the seed id names the CVE.
APP_PROJECT = "app"
REQUIREMENTS_FILE = "requirements.txt"
PYPROJECT_FILE = "pyproject.toml"
UV_LOCK_FILE = "uv.lock"
MANIFEST_FILES = (REQUIREMENTS_FILE, PYPROJECT_FILE, UV_LOCK_FILE)
#: Installed in the app's interpreter by the harness, not by the app
#: (sandbox.docker.ensure_app_image): never written into the app's manifests.
HARNESS_DISTS = frozenset({"coverage"})

#: The app's interpreter in its image (python:<ver>-slim's; the pipeline's own is a venv).
APP_PYTHON = "/usr/local/bin/python3"
#: Run with the app's interpreter in its image: every installed distribution and
#: version, which distributions provide each top-level import name, and the
#: interpreter's own version.
_INSTALLED = r"""
import importlib.metadata as md, json, platform


def packages_distributions():
    # importlib.metadata.packages_distributions is 3.10+; on 3.8 and 3.9 the same
    # logic as the 3.10 standard library's: top_level.txt, else the top folder (or
    # module) of each installed .py file.
    if hasattr(md, "packages_distributions"):
        return md.packages_distributions()
    out = {}
    for d in md.distributions():
        tops = (d.read_text("top_level.txt") or "").split() or {
            f.parts[0] if len(f.parts) > 1 else f.with_suffix("").name
            for f in (d.files or ()) if f.suffix == ".py"}
        for top in tops:
            out.setdefault(top, []).append(d.metadata["Name"])
    return out


print(json.dumps({"dists": {d.metadata["Name"]: d.version for d in md.distributions()},
                  "top": packages_distributions(),
                  "python": platform.python_version()}))
"""


def canon(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def app_imports(files: dict[str, str]) -> set[str]:
    """The top-level names the app's files import absolutely, minus the standard
    library, the app's own modules (a file or folder at the top of `files`) and
    presence probes (`verify.spec.module_imports`: an optional package the app only
    checks is installed, never uses, is not one of its requirements)."""
    from vexds.verify.spec import module_imports
    own = {Path(rel).parts[0].removesuffix(".py") for rel in files}
    names: set[str] = set()

    def head(node: cst.BaseExpression) -> str | None:
        while isinstance(node, cst.Attribute):
            node = node.value
        return node.value if isinstance(node, cst.Name) else None

    for rel, source in files.items():
        if not rel.endswith(".py"):
            continue
        try:
            tree = cst.parse_module(source)
        except cst.ParserSyntaxError:
            continue
        for node, guarded in module_imports(tree):
            if guarded:
                continue
            if isinstance(node, cst.Import):
                names.update(h for a in node.names if (h := head(a.name)))
            elif not node.relative and node.module is not None and (h := head(node.module)):
                names.add(h)
    return {n for n in names if n not in sys.stdlib_module_names and n not in own}


def installed(image: str) -> tuple[dict[str, str], dict[str, list[str]], str]:
    """(distribution -> version, import name -> distributions, interpreter version
    such as 3.11.15) in `image`."""
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", image, APP_PYTHON, "-c", _INSTALLED],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError(f"reading {image}'s installed packages failed: {r.stderr[-600:]}")
    out = json.loads(r.stdout.strip().splitlines()[-1])
    dists = {n: v for n, v in out["dists"].items() if canon(n) not in HARNESS_DISTS}
    return dists, out["top"], out["python"]


def direct_requirements(imports: set[str], dists: dict[str, str],
                        top: dict[str, list[str]]) -> list[str]:
    """`Name==version` for each distribution an import of the app comes from. An
    import no installed distribution provides is left out (an optional import
    inside try/except ImportError)."""
    versions = {canon(n): (n, v) for n, v in dists.items()}
    reqs: dict[str, str] = {}
    for name in sorted(imports):
        for dist in top.get(name, []):
            if canon(dist) in versions:
                real, ver = versions[canon(dist)]
                reqs[canon(dist)] = f"{real}=={ver}"
    return sorted(reqs.values(), key=str.lower)


def requirements_text(requirements: list[str], packages: tuple[str, ...]) -> str:
    """requirements.txt: each direct requirement pinned, but a packaged first-party
    dependency (M) by its folder, `./deps/config-ingest`, so pip never looks it up on
    PyPI, where anyone could publish the name (Mohannad's #108 review)."""
    local = {canon(p): f"./{progstore.DEPS_DIR}/{p}" for p in packages}
    return "".join(f"{local.get(canon(r.split('==')[0]), r)}\n" for r in requirements)


def app_pyproject(requirements: list[str], dists: dict[str, str], packages: tuple[str, ...],
                  python: str) -> str:
    """The app as a uv project: its direct `requirements`, each packaged dependency
    in `deps/` as a local source, and every other installed version as an override,
    so uv resolves exactly the image (the image installs the lock with --no-deps, a
    set pip's resolver may reject, so constraints could fail where overrides do not).
    Resolution covers the image's platform and interpreter only: requires-python is
    the image's exact version (`==3.11.15`), since `==3.11.*` makes uv also solve for
    3.11.0-3.11.4, where a frozen package needing a later patch (soupsieve 4.1:
    >=3.11.5) has no solution."""
    local = {canon(p) for p in packages}
    overrides = sorted((f"{n}=={v}" for n, v in dists.items() if canon(n) not in local), key=str.lower)
    sources = "\n".join(f'{p} = {{ path = "{progstore.DEPS_DIR}/{p}" }}' for p in packages)
    return (f'[project]\nname = "{APP_PROJECT}"\nversion = "0.1.0"\n'
            f'requires-python = "=={python}"\n'
            f"dependencies = {json.dumps(requirements)}\n\n"
            "[tool.uv]\npackage = false\n"
            "environments = [\"sys_platform == 'linux' and platform_machine == 'x86_64'\"]\n"
            f"override-dependencies = {json.dumps(overrides)}\n\n"
            f"[tool.uv.sources]\n{sources}\n")


def pypi_has_project(name: str, *, timeout_s: int = 20) -> bool:
    """Whether `name` is a project on PyPI (its JSON page answers 200; 404: no).
    Raises when PyPI cannot be asked: a build needs it anyway."""
    import urllib.error
    import urllib.request
    try:
        with urllib.request.urlopen(f"https://pypi.org/pypi/{canon(name)}/json", timeout=timeout_s):
            return True
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise RuntimeError(f"PyPI lookup of {name} failed: HTTP {e.code}") from None
    except OSError as e:
        raise RuntimeError(f"PyPI lookup of {name} failed: {e}") from None


def refuse_published(packages: tuple[str, ...]) -> None:
    """Raise when a packaged first-party dependency (M, under shared/deps/) is named
    like a project on PyPI. Every path that writes the manifests calls it: a reused
    closure and a staged app with `app.deps` skip the check `build/run.py` makes
    before SYNTH (Mohannad's #108 review)."""
    taken = [p for p in packages if pypi_has_project(p)]
    if taken:
        raise RuntimeError(f"packaged dependency named like a PyPI project: {', '.join(taken)}; "
                           f"rename it (the wrapper package in the seed's reach_via)")


def ensure_uv_image(pyver: str, *, build_timeout_s: int = 900) -> str:
    """The seed's harness base with a pinned uv, for `uv lock`. The tag holds the base's
    image ID, so a rebuilt base (newer Python patch) gets a new uv image (Mohannad, #128)."""
    base = dockersandbox.ensure_harness_base(pyver)
    base_id = dockersandbox._image_id(base)[:12]
    tag = (f"{dockersandbox.BASE_REPO}:uv-{UV_VERSION.replace('.', '-')}-py{pyver}-{base_id}"
           f"-{dockersandbox.IMAGE_VERSION}")
    if dockersandbox._image_exists(tag):
        return tag
    pin = f"uv=={UV_VERSION}"
    dockerfile = (f"FROM {base}\n"
                  f"RUN {dockersandbox.pip_cache(pin)} pip install --disable-pip-version-check {pin}\n")
    with tempfile.TemporaryDirectory(prefix="vexds-uvimg-") as ctx:
        (Path(ctx) / "Dockerfile").write_text(dockerfile)
        build = dockersandbox.docker_build(["-t", tag, ctx], capture_output=True, text=True,
                                           timeout=build_timeout_s)
    if build.returncode != 0:
        raise RuntimeError(f"uv image build failed: {build.stderr[-600:]}")
    return tag


def uv_lock(project: Path, pyver: str, *, timeout_s: int = 900) -> str:
    """Run `uv lock` on `project` (pyproject.toml + deps/) in the uv image; the lock text."""
    image = ensure_uv_image(pyver)
    r = subprocess.run(
        ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
         "-e", "HOME=/tmp", "-e", "UV_CACHE_DIR=/tmp/uv-cache", "-e", "UV_PYTHON_DOWNLOADS=never",
         "-v", f"{Path(project).resolve()}:/w", image,
         "uv", "lock", "--directory", "/w", "--python", APP_PYTHON],
        capture_output=True, text=True, timeout=timeout_s)
    if r.returncode != 0:
        raise RuntimeError(f"uv lock failed: {r.stderr[-1500:]}")
    return (Path(project) / UV_LOCK_FILE).read_text()


def lock_disagreements(lock_text: str, dists: dict[str, str]) -> list[str]:
    """Every package in uv.lock that the image does not have at the same version
    (the app project itself and local sources aside)."""
    versions = {canon(n): v for n, v in dists.items()}
    bad = []
    for pkg in tomllib.loads(lock_text).get("package", []):
        source = pkg.get("source", {})
        if "virtual" in source or "editable" in source or "directory" in source:
            continue
        name, ver = canon(pkg["name"]), pkg.get("version")
        if versions.get(name) != ver:
            bad.append(f"{pkg['name']} {ver} (image: {versions.get(name, 'not installed')})")
    return bad


def write_manifests(seed_dir: Path, app_files: dict[str, str], image: str, pyver: str) -> None:
    """Write requirements.txt, pyproject.toml and uv.lock to `<seed_dir>/shared/`,
    next to the packaged M in `shared/deps/`. Raises when uv.lock does not match
    the image."""
    shared = Path(seed_dir) / progstore.SHARED_DIR
    packages = dockersandbox.deps_names(shared / progstore.DEPS_DIR)
    refuse_published(packages)
    dists, top, python = installed(image)
    reqs = direct_requirements(app_imports(app_files), dists, top)
    pyproject = app_pyproject(reqs, dists, packages, python)
    with tempfile.TemporaryDirectory(prefix="vexds-uvlock-") as tmp:
        project = Path(tmp)
        (project / PYPROJECT_FILE).write_text(pyproject)
        shutil.copytree(shared / progstore.DEPS_DIR, project / progstore.DEPS_DIR)
        lock = uv_lock(project, pyver)
    bad = lock_disagreements(lock, dists)
    if bad:
        raise RuntimeError("uv.lock does not match the image: " + "; ".join(bad))
    (shared / REQUIREMENTS_FILE).write_text(requirements_text(reqs, packages))
    (shared / PYPROJECT_FILE).write_text(pyproject)
    (shared / UV_LOCK_FILE).write_text(lock)
