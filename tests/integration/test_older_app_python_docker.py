"""An app on Python 3.8 in its real harness image: the scripts the pipeline runs under
the app's interpreter RUN there, not only parse (#115 review). The unit tests check
`check_app_pyver` and the Dockerfile text; these build `base-py3.8` and use it.

  - every app-side script compiles on 3.8;
  - the two that used 3.9+/3.10+ APIs run on 3.8: the installed-distribution listing
    the manifests read (`importlib.metadata.packages_distributions`, 3.10+) and the
    VCNP replay installer (`str.removesuffix`, 3.9+);
  - the hand-written transitive pyyaml fixture, moved to 3.8, goes through the real
    gate and is admitted: the per-CVE image's resolve/smoke/emit scripts, the closure
    lock, V_dyn's coverage runner and PoC audit runner all run under 3.8.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import textwrap

import pytest

from vexds.sandbox import open_sandbox
from vexds.sandbox.docker import docker_available, ensure_harness_base
from vexds.spec.models import load_seed
from vexds.verify import verify


pytestmark = pytest.mark.slow

from pathlib import Path

SEED_PYYAML_TRANSITIVE = (Path(__file__).resolve().parents[1] / "fixtures" / "seeds"
                          / "pyyaml_cve_2020_14343_transitive.yaml")

PYVER = "3.8"
APP_PYTHON = "/usr/local/bin/python"

#: Every script the pipeline ships into an app's interpreter, as (module, attribute).
#: `~/vexds-work/tools/app_side_scripts.py`-style: module strings that parse as Python
#: with an import (2026-11-10); the CodeQL preamble in verify/boundary.py is not Python.
APP_SIDE_SCRIPTS = [
    ("vexds.build.context", "_PATH_SCRIPT"),
    ("vexds.build.manifests", "_INSTALLED"),
    ("vexds.harvest.recipe", "_SOURCE"),
    ("vexds.harvest.recipe", "_CHECK"),
    ("vexds.harvest.resolve", "_RESOLVE"),
    ("vexds.harvest.resolve", "_PUBLIC_API"),
    ("vexds.harvest.resolve", "_SHAPE"),
    ("vexds.relabel.pysa", "_RESOLVER"),
    ("vexds.sandbox.docker", "_RESOLVE_SCRIPT"),
    ("vexds.sandbox.docker", "_SMOKE_SCRIPT"),
    ("vexds.sandbox.docker", "_RESOLVED_EMITTER"),
    ("vexds.store.progstore", "RUN_HARNESS"),
    ("vexds.store.progstore", "_VCNP_INSTALL"),
    ("vexds.verify.dyn", "_POC_AUDIT_RUNNER"),
    ("vexds.verify.gate", "FIXED_DRIVER"),
    ("vexds.verify.stat_pysa", "_RESOLVER"),
]

#: Run inside the image under the app's interpreter, fed on stdin (Docker here cannot
#: bind-mount the home directories the tests run from): write `files` under /tmp/w,
#: run `argv` there with `env`, print the result as JSON.
_DRIVER = textwrap.dedent("""
    import json, os, subprocess, sys
    job = json.loads(sys.stdin.readline())
    for rel, text in job["files"].items():
        p = os.path.join("/tmp/w", rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
    r = subprocess.run([sys.executable] + job["argv"], cwd="/tmp/w", env=dict(os.environ, **job["env"]),
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    out = {"rc": r.returncode, "stdout": r.stdout, "stderr": r.stderr[-2000:], "files": {}}
    for rel in job["read"]:
        p = os.path.join("/tmp/w", rel)
        out["files"][rel] = open(p).read() if os.path.exists(p) else None
    print(json.dumps(out))
""")


@pytest.fixture(scope="module")
def image() -> str:
    if not docker_available():
        pytest.skip("Docker-only sandbox; docker not available")
    return ensure_harness_base(PYVER)


def _in_app_python(image: str, files: dict[str, str], argv: list[str], *,
                   env: dict[str, str] | None = None, read: list[str] | None = None) -> dict:
    job = json.dumps({"files": files, "argv": argv, "env": env or {}, "read": read or []})
    r = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--entrypoint", APP_PYTHON,
                        image, "-c", "import sys\nexec(" + repr(_DRIVER) + ")"],
                       input=job + "\n", capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr[-2000:]
    return json.loads(r.stdout)


#: The app-side files V_dyn copies into the workdir as they are (the chain tracer and its
#: bootstrap run in the app's interpreter).
APP_SIDE_FILES = ["tracer.py", "bootstrap.py"]


def _script(module: str, name: str) -> str:
    import importlib
    return textwrap.dedent(getattr(importlib.import_module(module), name))


def _chain_file(name: str) -> str:
    from vexds.verify import dyn
    return (Path(dyn.__file__).resolve().parent / "chain" / name).read_text()


def test_the_app_keeps_38_and_the_pipeline_gets_311(image):
    r = _in_app_python(image, {"v.py": "import sys; print(sys.version_info[:2])"}, ["v.py"])
    assert r["stdout"].strip() == "(3, 8)", r
    pipe = subprocess.run(["docker", "run", "--rm", "--network", "none", "--entrypoint",
                           "/opt/vexds-venv/bin/python", image, "-c",
                           "import sys, vexds; print(sys.version_info[:2] >= (3, 11))"],
                          capture_output=True, text=True, timeout=120)
    assert pipe.stdout.strip() == "True", pipe.stderr[-1000:]


def test_every_app_side_script_compiles_on_38(image):
    files = {f"{m}__{n}.py": _script(m, n) for m, n in APP_SIDE_SCRIPTS}
    files.update({f"vexds.verify.chain.{f}": _chain_file(f) for f in APP_SIDE_FILES})
    files["check.py"] = ("import glob, py_compile, sys\nbad = []\n"
                         "for f in sorted(glob.glob('vexds.*.py')):\n"
                         "    try:\n        py_compile.compile(f, doraise=True)\n"
                         "    except py_compile.PyCompileError as e:\n        bad.append(str(e))\n"
                         "print('\\n'.join(bad))\nsys.exit(1 if bad else 0)\n")
    r = _in_app_python(image, files, ["check.py"])
    assert r["rc"] == 0, r["stdout"] + r["stderr"]


def test_the_installed_listing_runs_on_38(image):
    """`packages_distributions` is 3.10+; on 3.8 the listing falls back to the
    standard library's own logic (#115 review, point 2)."""
    r = _in_app_python(image, {"installed.py": _script("vexds.build.manifests", "_INSTALLED")},
                       ["installed.py"])
    assert r["rc"] == 0, r["stderr"]
    out = json.loads(r["stdout"])
    assert "pip" in out["dists"] and out["top"].get("pip") == ["pip"], out
    assert out["python"].startswith("3.8."), out


def test_the_vcnp_replay_installer_runs_on_38(image):
    """`str.removesuffix` is 3.9+; the replay image runs this script with the app's
    Python (#115 review, point 1). A module file `mypkg.py` takes the `.py` branch."""
    original = "def load(s):\n    return s\n"
    mutant = "def load(s):\n    raise NotImplementedError('feature disabled')\n"
    sha = lambda s: hashlib.sha256(s.encode()).hexdigest()
    files = {
        "site/mypkg.py": original,
        "_vcnp_lib/install.py": _script("vexds.store.progstore", "_VCNP_INSTALL"),
        "_vcnp_lib/files.json": json.dumps([["mypkg.py", sha(mutant), sha(original)]]),
        "_vcnp_lib/0.py": mutant,
    }
    r = _in_app_python(image, files, ["_vcnp_lib/install.py"], env={"PYTHONPATH": "/tmp/w/site"},
                       read=["site/mypkg.py"])
    assert r["rc"] == 0, r["stderr"]
    assert r["files"]["site/mypkg.py"] == mutant


#: The fixture's closure as of Python 3.8: the same Flask, Jinja2, Werkzeug and PyYAML
#: 5.3.1; the rest at their last releases that still install on 3.8 (the fixture's own
#: lock pins blinker 1.9.0 and urllib3 2.7.0, which need 3.9+).
LOCK_38 = """\
Flask==2.2.5
Jinja2==3.1.2
MarkupSafe==2.1.3
PyYAML==5.3.1
Werkzeug==2.2.3
blinker==1.8.2
certifi==2024.8.30
charset-normalizer==3.4.0
click==8.1.7
idna==3.10
itsdangerous==2.1.2
packaging==24.2
requests==2.31.0
urllib3==2.2.3
"""


def test_the_transitive_pyyaml_fixture_is_admitted_on_38(image, tmp_path):
    """The whole app side on 3.8: the per-CVE image (resolve, smoke and emit scripts),
    a closure lock, V_dyn's chain tracer, its bootstrap and the PoC tracer. The fixture's app,
    wrapper and PoC, with a lock that installs on 3.8."""
    seed = load_seed(SEED_PYYAML_TRANSITIVE).model_copy(deep=True)
    seed.library.python_version = PYVER
    app = tmp_path / "app"
    shutil.copytree(SEED_PYYAML_TRANSITIVE.parents[1] / "apps" / "transitive" / "pyyaml-cve-2020-14343", app)
    (app / "requirements.lock").write_text(LOCK_38)
    seed.app.source, seed.app.lockfile = f"{app}/", str(app / "requirements.lock")
    with open_sandbox(seed.library.purl, seed.library.version, python_version=PYVER,
                      app_spec=seed.app) as sb:
        app_py = (sb.workdir / "app.py").read_text()
        res = verify(sb, seed, app_py, expect_affected=True)
    x_a = res.v_dyn.run("x_a")
    assert x_a["client"] is True, x_a
    assert x_a["exec_request"]["entry"] is not None and x_a["exec_request"]["sink"], res.v_dyn.detail
    assert res.v_dyn.run("x_h")["ok"] is True, res.v_dyn.detail
    assert res.v_dyn.ok, res.v_dyn.detail
    assert res.admitted, (res.v_spec.detail, res.v_stat.detail, res.v_dyn.detail)
