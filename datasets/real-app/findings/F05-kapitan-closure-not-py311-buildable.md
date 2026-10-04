# Finding F05 — kapitan's frozen 2021 closure does not build on Python 3.11

**Candidate:** 04 kapitan · **Stage:** `ensure_app_image` (app closure install) · **Severity:** blocker

## What
With `python_version: "3.11"` (run2, chosen after F03), the app-closure image install fails:

    Failed to build 'pyyaml' when getting requirements to build wheel
    AttributeError: 'build_ext' object has no attribute 'cython_sources'

kapitan's `requirements.txt` pins `pyyaml==5.4.1`. There is no cp311 wheel for 5.4.1, so pip
(`--no-deps`, from the lockfile) builds it from sdist, and PyYAML 5.4.x's `setup.py` is
incompatible with the Cython 3 in a modern build env (the well-known 5.4 + Cython breakage).
Other 2021 pins (jsonnet 0.18.0, pydantic 1.9.2, markupsafe 2.0.1, pyrsistent 0.18.0) are
likely to fail on 3.11 for the same class of reason.

## Why it matters
F03 + F05 together show the real tension: the app's faithful deployment closure is **3.10-era**,
but the harness couples the app interpreter to vexds's (>=3.11). Neither "build on 3.10" (F03)
nor "build the frozen closure on 3.11" (F05) works as-is. This is intrinsic to staging a real
2021–2022 app, not specific to kapitan.

## Two honest paths (user decision)
- **A. Relock kapitan's closure for 3.11** — bump pyyaml (→6.0.1), jsonnet, pydantic, etc. to
  versions with cp311 wheels, keeping `gitpython==3.1.24` (the vulnerable L) pinned via
  `library_pin`. No `src/` change. Cost: iterative (each incompatible pin is a new break), and
  it drifts the P/M closure away from the real deployment — though L, the thing under test,
  stays exact. Less faithful, but inside the current framework.
- **B. Decouple the app interpreter from the harness interpreter** — run vexds/tools on 3.11 and
  the app closure in its own in-container venv on **py3.10** (matching S3a's 3.10.14 exactly).
  Most faithful; keeps the frozen closure. Cost: a change to `src/vexds/sandbox/docker.py`
  (owned by merged synth-targets work) → needs a decision page in `wiki/decisions/` and the
  user's go-ahead before any `src/` edit.

## Status
Stopped here for a decision rather than guessing at a 3.11 relock. The app:-mode plumbing itself
is exercised and sound up to the closure install; the blocker is Python-version coupling.
