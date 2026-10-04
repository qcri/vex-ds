# Finding F02 — kapitan's clone_from runs in a spawned pool worker, invisible to V_dyn coverage

**Candidate:** 04 kapitan · **Stage:** V_dyn design (pre-run, from reading dyn.py + kapitan)
**Severity:** forces a weaker config for this app; real faithfulness gap in the benchmark.

## What
kapitan sets the multiprocessing start method to **spawn** (`cli.py`) and fetches git
dependencies through a `Pool` (`dependency_manager/base.py:85` `partial(...)` + `:89`
`pool.imap_unordered`). So `fetch_git_source` → `git.Repo.clone_from` executes in a **child
process**. V_dyn's coverage runner traces only the parent: `coverage.Coverage(branch=False,
include=["*"], data_file=None)` with `runpy.run_path(APP)` and **no `concurrency=
["multiprocessing"]`** ([dyn.py](../../../src/vexds/verify/dyn.py), `_COVERAGE_RUNNER`).

Consequence for the trace of an affected run:
- `location_reached` (kapitan `fetch_git_source`) → **False** (ran in the child).
- `library_function_reached` (gitpython `clone_from` in site-packages) → **False**.
- the filesystem canary → **True** (the child's `git ext::` writes it).
- `runnable` → True (the parent app.py still runs to a clean completion).

## Why it matters
`VDynSpec.require_library_reach: true` gates admission on `library_function_reached`
(models.py: "V_dyn admission GATE"). With F02 that reading is always False, so
`require_library_reach: true` would **false-reject** this genuinely-exploitable app. The seed
must therefore set `require_library_reach: false`, which drops the project's anti-"mirror app"
guard (the proof that the exploit went THROUGH the library rather than being re-implemented in
app.py). For kapitan the guard is recovered out-of-band: S3a's live py-reach run already
confirmed `clone_from` executes, and app.py provably contains no filesystem write (the canary
can only come from the child git), with the benign baseline + poc_client audit as further guards.

## Fix option (NOT taken here — would edit synth-targets' dyn.py)
Give the coverage runner `concurrency=["multiprocessing"]` and bootstrap coverage in spawned
children (`COVERAGE_PROCESS_START` + a sitecustomize shim), then combine child data. That makes
`location_reached` / `library_function_reached` sound for pool-based apps and lets
`require_library_reach: true` stand. It touches `src/vexds/verify/dyn.py` (owned by the merged
synth-targets work), so it needs a decision page and the user's go-ahead first.

## Chosen for now
`require_library_reach: false` in the kapitan seed, with this finding cited in a seed comment.
