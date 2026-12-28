---
title: Synthetic transitive seeds have no app block and no lock; v2, with their direct seed's CVE facts
type: decision
status: draft
sources: [../../src/vexds/build/run.py, ../../src/vexds/sandbox/docker.py, ../../src/vexds/spec/models.py, ../../src/vexds/spec/adapt.py, ../../datasets/paper10/spec/seeds/, ../../tests/unit/test_transitive_frozen_lock.py, ../../tests/unit/test_transitive_flag.py, ../../tests/integration/test_frozen_lock_docker.py, ../../handoff/2026-11-08-transitive-v3-cleanup.md]
updated: 2026-12-23
updated_by: claude (session fec4c9dd, for Jawed)
---

A synthetic transitive seed (SYNTH writes the app and its wrapper M) no longer has an `app:` block
or a hand-made lock: the build resolves its library with today's dependencies, as a direct seed's
image does, freezes the result into the lock and makes the `app:` block itself. The 7 paper
transitive seeds are schema v2 folders whose vulnerability facts are their direct seed's. Decided by
Jawed on 2026-11-08 and 2026-11-09 (issue #111, plan agreed by Cathrine; reply to #37).

Since [[2026-12-23-seed-lock]], a seed may keep the frozen lock of its first admitted build beside
its seed.yaml (written by that build); the freeze is then made from an image that installs it, so
"today's dependencies" applies only to a seed's first build. The seed still has no `app:` block.

## Why
The 10 transitive seeds still carried the v3 setup they were generated with
(`prep_transitive_seeds.py`, not in v4): a legacy one-file seed with an `app:` block pointing at
`datasets/paper10/spec/locks/<seed>/requirements.lock`, the closure of the v3 fixtures
(`tests/fixtures/apps/transitive/*/app.py`), which use Flask.
- SYNTH's apps never import Flask: the app prompt allows only the pinned library and the standard
  library (`build/prompt.py`), and every generated transitive app uses `http.server`. Flask,
  Werkzeug and Jinja2 were installed, unused, and listed by an image SBOM.
- banks' lock pinned `litellm==1.51.1`, deleted from PyPI: banks transitive could not be built.
- The `app:` block exists to bring in a real project and its own lock (titiler: source, commit,
  lock). For a SYNTH app it only supplied that lock.
- The v2 adapter refused transitive seeds until #37 decided the `app:` block (`spec/adapt.py`).

## What was decided
1. **No `app:` block in a synthetic transitive seed's file.** `run_seed` makes it
   (`build/run.py:_synthetic_app`): with `--synthesize` around a freeze of the per-CVE image
   (`sandbox/docker.py:freeze_cve_image`: `pip freeze --all` (since the #118 review, so pip,
   setuptools and wheel are pinned too) of the app's Python, not the harness venv;
   coverage left out; only `name==version` lines, anything else refused), with `--reuse-app`
   around the reused closure's lock. `library_pin` is the library at the seed's version, so the
   fixed run still swaps it. A seed with neither flag is refused before its folder is made.
2. **#108's path runs unchanged.** The whole M closure lives on `AppSpec` (closure staging, the
   per-M image key, the CNP check and its pip-check allow-list, replay, manifests), so the block is
   made rather than removed. The frozen lock pins L (M declares only `L>=x.y`) and never holds M,
   which the image installs after it with `--no-deps`. `write_shared` keeps it in `shared/`, so a
   replay gets the same versions.
3. **Today's dependencies**, as for the direct images, not a lock resolved as of the CVE date.
4. **v2, with the direct seed's CVE facts.** Each paper transitive seed is
   `datasets/paper10/spec/seeds/<id>-transitive/`. `seed.yaml` and `mutation.yaml` are its direct
   seed's; its own parts are `transitive: true`, `reach_via`, the port and path, and V_stat (CodeQL
   and Pysa follow the app into the installed M, #103; advisory for monai and snorkel). The two
   settings had drifted: pyyaml transitive still asked for `yaml.load` (unsafe in every version,
   so it fires on the fixed release, #34), banks for `banks.Prompt`, terminal-controller lacked
   `mcp<2` and `shlex.quote`, utcp-cli its library reach, and banks, pyjwt, pyyaml and utcp-cli had
   no `fixed_version`, so their fixed run was skipped. `test_transitive_flag.py` now checks that a
   transitive seed's library and advisory equal its direct seed's.
5. **The ai-prompter, ply and giskard-agents seeds are gone**, direct and transitive (none is among
   the paper's 20 CVEs; Cathrine checked the paper never names them). The legacy ply seed stays as
   a test fixture, `tests/fixtures/seeds/ply_cve_2025_56005.yaml`, the reference of the v2 example.

## What stays
- `app:` for real projects (`consumer: provided`): the only way to bring in their code and their
  own lock. They are v2 seeds too since #112 (Cathrine, [[2026-11-09-v2-provided-apps]]): `adapt.py` builds their `app:` block from `synth.yaml`.
- The hand-written Flask fixtures (`tests/fixtures/apps/transitive/`, `tests/fixtures/seeds/*_transitive.yaml`):
  tests, not what SYNTH produces. Tests that need a transitive seed with `app:` use them.
- "A transitive seed names its wrapper" (`reach_via` required). Leaving it empty for the harvester,
  filling it from SYNTH's M and refusing to verify while it is empty (Cathrine's rule on #37) is
  the harvester PR for #37, not this one.

## Checked
- Unit suite 1760 passed; full suite on fresh images 1797 passed, 5 skipped (2026-11-09),
  including a real freeze of the pyyaml image and an app image built from it with the pin asserted.
- Rebuild of the 7 seeds with SYNTH ([[2026-11-09-transitive-cleanup-rebuild]]): 6 fully admitted
  (parent, every mutant, every obfuscation; 85 samples, $0.33), banks included; pyjwt rejected by
  the now-running fixed run (the http canary also fires on 2.13.0: the file-read witness gap, #98).

## Open
- pyjwt (direct and transitive) needs a witness that tests 2.13.0's scheme check (#98), or it
  leaves the paper set.
- A direct sample does not freeze its versions: its replay installs `<library>==<version>` and
  `extra_reqs` again (`store/progstore.py:_direct_dockerfile`), so a replay months later can resolve
  newer dependencies. Freezing it changes the direct `requirements.txt` that VEX tools read
  (`build_manifest`), so it is a separate decision. **Done 2026-11-10**: a lock for replay only,
  `requirements.txt` unchanged ([[2026-11-10-direct-replay-lock]]).

## See also
- [[2026-12-23-seed-lock]] - the seed keeps its lock; later builds install it instead of resolving today
- [[2026-11-05-vspec-cases]] - the transitive V_spec check (T) these seeds go through
- [[2026-10-18-v2-migration]] - phase 2 of the v2 migration is this work (synthetic part)
- [[vdyn-flow]] - C2 and the Docker hop
