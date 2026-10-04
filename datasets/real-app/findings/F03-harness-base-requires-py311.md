# Finding F03 — an app that needs Python 3.10 cannot build a harness base (vexds requires >=3.11)

**Candidate:** 04 kapitan · **Stage:** `vexds build` → `ensure_harness_base(py3.10)` · **Severity:** blocker

## What
The kapitan seed set `library.python_version: "3.10"` (S3a ran CPython 3.10.14, and kapitan's
2021 pins are 3.10-era). `vexds build` builds a **harness base image parameterised by that
python version** and installs vexds itself into it
([sandbox/docker.py](../../../src/vexds/sandbox/docker.py) `ensure_harness_base`;
`harness.Dockerfile:59` `pip install -e . semgrep`). vexds's `pyproject.toml` pins
`requires-python = ">=3.11"`, so the base build fails:

    ERROR: Package 'vexds' requires a different Python: 3.10.22 not in '>=3.11'
    harness base build (py3.10) failed

The seed crashed; `rq1_metrics.json` records `n_seeds_crashed: 1`, 0 samples.

## Why it matters
`Library.python_version` is meant to let a seed's closure build on an older interpreter, but the
harness base (vexds + semgrep + codeql) is built on that SAME interpreter and vexds needs 3.11+.
So any real app whose dependency closure is 3.10-only (a common case for 2021–2022 apps) cannot
run as written: the harness python and the app python are coupled.

## Fix options
1. **Build the app closure on 3.11** (omit/raise `python_version`), relaxing any pins that lack
   3.11 wheels. Only `gitpython==3.1.24` (the vulnerable L, via `library_pin`) must stay pinned;
   kapitan's other deps can float to 3.11-compatible versions as long as kapitan still runs.
   Tried next (run2).
2. **Decouple the app interpreter from the harness interpreter**: run vexds/tools on 3.11 and the
   app closure in a separate in-container venv on its own python. This is a `sandbox/docker.py`
   change (owned by merged synth-targets work) → needs a decision page + user go-ahead.

## Chosen
Option 1 for run2: `python_version: "3.11"`. If kapitan's frozen closure will not install on
3.11, that is the next finding and option 2 becomes the real fix to propose.
