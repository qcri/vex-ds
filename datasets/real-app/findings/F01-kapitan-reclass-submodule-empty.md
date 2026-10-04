# Finding F01 — kapitan's reclass submodule is empty in the S3a clone

**Candidate:** 04 kapitan (CVE-2022-24439, gitpython) · **Stage:** app staging, before any vexds run
**Severity:** blocker for vendoring, resolvable

## What
Vendoring kapitan@9921d31 as the staged "M" wrapper, `kapitan/resources.py:27` does
`import reclass` and `kapitan/targets.py:22` imports `reclass.errors` at module load. The
scratchpad clone used for discovery has `kapitan/reclass/` present as an (empty) submodule
directory — the submodule was never `git submodule update --init`'d. So `from kapitan.cli
import main` raises `ModuleNotFoundError: No module named 'reclass'`.

## Why it matters
reclass is the kapicorp/reclass fork, a git submodule, NOT a PyPI dependency (absent from
kapitan's requirements.txt). The S3a lab run had it populated; this clone does not.

## Resolution options
1. `git submodule update --init` in a fresh kapitan clone (needs network to github).
2. `pip install` the reclass fork into the lockfile closure (it ships a `reclass` package).
3. Vendor reclass source alongside kapitan under the app dir.

## Chosen
(attempting 1/2 — see run log)
