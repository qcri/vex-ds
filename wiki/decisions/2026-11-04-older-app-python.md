---
title: An app on an older Python keeps its interpreter; the pipeline runs on its own 3.11
type: decision
status: draft
sources: [../../docker/harness.Dockerfile, ../../src/vexds/sandbox/docker.py, ../../tests/unit/test_older_app_python.py]
updated: 2026-11-18
updated_by: claude (vex-ds-v4-53)
---

Decided by Cathrine on 2026-11-04.

**Problem.** The harness image is `python:<pyver>-slim`, and that one interpreter served both the
app (its packages installed system-wide, `/usr/local/bin/python`) and the pipeline's own venv
(`/opt/vexds-venv`), which requires Python 3.11 or newer. So every seed ran its app on 3.11+.
A real app at a past commit often ran on 3.7-3.10, and its pinned dependencies do not build or
import on 3.11: WPI-LNL/lnldb at 58dc44d (reportlab 3.6.5's C extension, html5lib 1.0.1's
`collections.Mapping`, xhtml2pdf 0.2.5 against a newer reportlab) and pygments 2.0.2 (parked
2026-11-01). Swapping each for a newer version would no longer be the app's closure.

**Decision.** For `python_version` below 3.11 the image keeps the app's interpreter as its system
Python, unchanged, and builds the pipeline's venv from a separate CPython 3.11 (a standalone
build that uv fetches into `/opt/vexds-python`; uv itself goes to a throwaway `--target` dir,
not the app's site-packages). On 3.11+ the venv is made from the system interpreter as before
(`/opt/vexds-python-path` names the interpreter either way, so `pyvenv.cfg` keeps
`home = /usr/local/bin`). uv is the version `build/manifests.py` pins for `uv lock` (0.11.7; a
unit test keeps them equal; the uv image's tag holds the harness base's image ID, so a
rebuilt base gets a new uv image on the same Python patch, Mohannad's #128 review).
Everything the pipeline runs under the app's interpreter runs on Python 3.8: V_dyn's coverage runner and PoC audit runner, the image's resolve/smoke/emit scripts,
the recipe, resolver and PoC-context source probes, the Pysa resolver, the manifests' installed
listing and the replay image's VCNP installer. A sample's `program.config.runtime` is the app's
interpreter (`cpython-3.8`), not the pipeline's.

**Floor: 3.8.** V_dyn's audit-hook probe needs `sys.addaudithook` (3.8). `check_app_pyver`
refuses anything older before a build. An app whose own runtime is 3.7 (lnldb: `runtime.txt`
3.7.7) runs on 3.8 with its own pins; the step is recorded in the comment at the top of that seed
(`~/vexds-work/realapps/lnldb-58dc44d/pipeline/seed.yaml`), and the seed's `python_version` is 3.8.

**Checked (2026-11-04).** A test image on `python:3.8-slim`: the pipeline venv on 3.11.18, the app
on 3.8.20; lnldb's own lock (Django 3.1.14, reportlab 3.6.5, xhtml2pdf 0.2.5, html5lib 1.0.1,
Pillow 8.3.2) installs and imports.

**Runs on 3.8, not only parses (#115 review, 2026-11-10).** Jawed found two runtime APIs that
parsed on 3.8 but failed there: `str.removesuffix` (3.9+) in the VCNP installer and
`importlib.metadata.packages_distributions` (3.10+) in the manifests' listing, which on 3.8/3.9
now falls back to the 3.10 standard library's own logic (equal to it on 3.11, checked). A scan of
every script the package ships into an app (`vermin` targeting 3.8, plus a grep for 3.9+ string
and typing features) found no other. `tests/integration/test_older_app_python_docker.py` builds
`base-py3.8` and runs them there: every app-side script compiles, the two fixed ones run, and the
transitive pyyaml fixture moved to 3.8 is admitted through the real gate. openml.org (3.8) was
admitted end to end from its v2 seed on 2026-11-09.

## See also
- [[2026-11-03-poc-context]] - the source probes, which run under the app's interpreter
