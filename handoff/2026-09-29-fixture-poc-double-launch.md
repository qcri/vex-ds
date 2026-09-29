---
topic: fixture poc.py start their own app.py beside V_dyn's traced runner
status: in-progress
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
- Nothing changed. Diagnosis only.
- Both fixtures call `subprocess.Popen([sys.executable, 'app.py'])`:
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

## Relevant wiki pages and files
- wiki/concepts/vdyn-flow.md (Observations), wiki/suggestions/poc-form.md
- src/vexds/verify/dyn.py:416-424, :553
- tests/fixtures/apps/transitive/{pyyaml-cve-2020-14343,banks-cve-2026-44209}/poc.py
