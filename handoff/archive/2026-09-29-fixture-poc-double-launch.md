---
topic: fixture poc.py start their own app.py beside V_dyn's traced runner
status: done
owner: claude
created: 2026-09-29
branch: claude/poc-double-launch
---

> **Design point 0 of 5** (the bugfix the other four assume is done).
> The five: 0 this · 1+2 synth-targets · 3 poc-form · 4 vdyn-probes.

## Goal
Make the two transitive fixture `poc.py` **clients, not drivers**: they must not start
`app.py`. V_dyn owns the launch because its coverage runner is what produces
`library_function_reached`, half the admission verdict when `require_library_reach` is set
(`src/vexds/verify/dyn.py:553`).

Standalone bugfix. **No design dependency** — it does not wait on [[poc-form]],
[[synth-targets]] or [[vdyn-probes]], and all three assume it is done.

## Current state (what is done, what is verified)

**DONE 2026-09-29 (claude, branch `claude/poc-double-launch`).** Both `poc.py` are now
clients: the `subprocess.Popen` launch and the matching teardown are gone, the health-wait
loop stays, `requests` is replaced with `urllib.request`, and the exploit and payload are
unchanged. Each file now carries a header saying why no Popen belongs there. Only the two
fixture files changed; no `models.py`, `synth*.py` or `dyn.py` edits, and the fixed marker
content was left alone for [[vdyn-probes]].

Verified through the real Docker gate (`verify(expect_affected=True)` via `stage_affected`,
the same path `build/run.py` takes for `app:` seeds), on freshly rebuilt images:

| fixture | admitted | side_effect | library_function_reached | location_reached |
|---|---|---|---|---|
| pyyaml-cve-2020-14343-transitive | True | True | not measured (see below) | **True** (`yaml/__init__.py::load`) |
| banks-cve-2026-44209-transitive  | True | True | **True** (gating, `require_library_reach: true`) | False |

Both prove the exploit ran inside V_dyn's coverage-traced process. `make test-slow`:
**147 passed, 0 failed**; the 7 Docker-marked tests ran (not skipped).

Next-step 4 ("assert the absence of a second bind") was NOT implemented: asserting it would
mean binding the port to test it, which would itself race V_dyn's server. The header comment
in each file is the regression guard instead.

- Both fixtures called `subprocess.Popen([sys.executable, 'app.py'])`:
  - `tests/fixtures/apps/transitive/pyyaml-cve-2020-14343/poc.py`
  - `tests/fixtures/apps/transitive/banks-cve-2026-44209/poc.py:11`
- V_dyn *also* launches `app.py` under `_COVERAGE_RUNNER` and then runs `poc.py`
  (`dyn.py:416-424`). So two instances exist. The fixture's own copy loses the port bind and
  the request lands on V_dyn's traced instance, so it passes **by accident**.
- Failure mode if the ordering ever flips: the exploit fires in the untraced process,
  `library_function_reached` comes back False, and a correct sample is rejected with a
  misleading reason.
- Found independently by two sessions (see wiki/concepts/vdyn-flow.md "Observations" and the
  review section of wiki/suggestions/vdyn-probes.md).

## Next steps
1. Remove the `subprocess.Popen` + server teardown from both fixture `poc.py`. Keep the
   health-wait loop: V_dyn's instance still needs time to bind.
2. Replace `requests` with `urllib.request`. The fixtures pull in a dependency outside the
   "pinned library + stdlib" rule the synth prompt enforces.
3. Confirm the exploit still fires and `library_function_reached` is True for both fixtures.
4. Consider asserting the *absence* of a second bind, so a regression is loud.

## Gotchas / do not repeat
- Do not "fix" this by making V_dyn skip its own launch — the tracer is the point.
- The fixtures write a fixed marker content that V_dyn does not check (it tests existence
  only). Leave that alone here; it is [[vdyn-probes]]'s territory.
- After changing framework code: `docker rmi` the `*-v<version>` images, then `make test-slow`,
  or the Docker tests run stale in-container code.

## Branch and merge protocol
- Branch `claude/poc-double-launch` in its own `git worktree` (AGENTS.md: one agent, one branch).
- **Merges first, alone.** The other three assume it is done.
- Touches only the two fixture files, so it has no schema or `dyn.py` overlap with the others.
- **Docker images are global, not per-worktree.** `make test-slow` needs `docker rmi` of every
  `*-v<version>` image, and the tag comes from `IMAGE_VERSION` in `src/vexds/__init__.py`, which
  is identical in every worktree. Two agents running it at once delete each other's images, or
  silently reuse an image built from the other branch's code. Either serialise `make test-slow`
  across agents, or bump `IMAGE_VERSION` to a unique suffix for the life of the branch and
  revert it before merge.

## Found along the way (for the other three work items)

1. **`library_file_reached` is always False on the Docker path.** The runner computes it and
   writes it to the trace (`dyn.py:193,202`) and `dyn.py:517` reads it back, but
   `store/progstore.py:100` serialises only `library_function_reached` and
   `verify/gate.py:144` rebuilds `VDynResult` without the file field. Docker is the only
   backend, so the recorded value is meaningless. Measurement-only, so no verdict is wrong
   today — but [[vdyn-probes]] should fix the plumbing before relying on it, and anything
   reading it from `vexds.db` is reading a constant.
2. **The pyyaml transitive seed never measures library reach**: no `library_reach_file` /
   `library_reach_function`, `require_library_reach` unset. The runner skips the measurement
   when the substring is empty (`dyn.py:184`), so False means "not measured". Setting
   `library_reach_file: yaml` + `library_reach_function: load` makes it True and v_dyn still
   passes with `require_library_reach: true` — a cheap way to make this fixture cover the
   faithful-construction gate, if [[synth-targets]] wants a second seed exercising it.
3. **banks' lockfile has rotted**: `requirements.lock` pins `litellm==1.51.1`, which is no
   longer on PyPI, so `ensure_app_image` can no longer build that closure from scratch.
   Nothing in `tests/integration/` covers the transitive fixtures, so `make test-slow` does
   not hit it; only a direct build of that seed does. Verifying banks here needed a locally
   reconstructed image (the pre-existing closure image with the current `vexds` reinstalled
   over it). Left unfixed: re-pinning is a lockfile change outside this handoff's scope.
4. **No integration test covers the transitive fixtures at all** (`grep -rl transitive
   tests/integration/` is empty), which is why this bug survived. [[poc-form]] is the
   natural place to add one, since it is reshaping the PoC contract anyway.

## Relevant wiki pages and files
- wiki/concepts/vdyn-flow.md (Observations), wiki/suggestions/poc-form.md
- src/vexds/verify/dyn.py:416-424, :553
- tests/fixtures/apps/transitive/{pyyaml-cve-2020-14343,banks-cve-2026-44209}/poc.py
