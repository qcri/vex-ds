---
topic: clean the v3 setup of the synthetic transitive seeds
status: done
owner: Jawed (Claude, session 591967a6)
created: 2026-11-08
branch: claude/transitive-cleanup
---

## Goal

The synthetic transitive seeds still carry the v3 setup they were generated with. Remove it in **one
PR, right after #108 merges and before the 24-seed rebuild**, so a synthetic transitive seed is built
like a direct one plus its dummy package M, and is a v2 seed. Decided by Jawed on 2026-11-08:

- the timing: everything in one PR after #108, nothing before;
- delete the ai-prompter, ply and giskard-agents transitive seeds (none is among the 20 CVEs);
- dependencies are today's, as for the direct images (no lock resolved as of the CVE date);
- tracked on a new issue linked from #37;
- (2026-11-09) also delete the ai-prompter, ply and giskard-agents **direct** seeds;
- (2026-11-09) keep #108's `app:` machinery: the seed file has no `app:` block, the build freezes
  a lock and fills `AppSpec` internally (step 2);
- (2026-11-09, for #37) the harvester leaves `reach_via` empty; the build fills it from the M that
  SYNTH writes.
- (Cathrine, 2026-11-09, #37) the build refuses to verify a transitive seed while its `reach_via`
  is still empty. **Not in #111** (Jawed, 2026-11-09): all 7 seeds have `reach_via`, so the empty
  case, the fill-from-M step and this refusal go in the harvester PR for #37; #111 keeps the
  "transitive needs `reach_via`" check;
- (Cathrine, 2026-11-09, #111) split of `spec/adapt.py`: Cathrine converts the provided apps (#107)
  and owns that part (plus `system_deps` on `app:`); this work keeps the synthetic transitive part.
  Whoever merges second resolves the overlap. Cathrine reviews this PR.

## Current state (checked on origin/main and #108's branch, 2026-11-08; nothing changed yet)

**What is left from v3**
- `datasets/paper10/spec/seeds/*_transitive.yaml`: 10 seeds in the legacy one-file format, headed
  "AUTO-GENERATED transitive seed (prep_transitive_seeds.py) — app:-mode closure over the faithful
  P->M->L fixture". The script is not in v4.
- Each has an `app:` block (`source` = a folder holding only a lock, `lockfile`, `library_pin`) pointing
  at `datasets/paper10/spec/locks/<seed>/requirements.lock`. The locks are the closure of the v3
  fixtures (`tests/fixtures/apps/transitive/*/app.py`, which use Flask), so they pin Flask (2.2.5 to
  3.1.3), Werkzeug, Jinja2.
- SYNTH's apps never import Flask. The app prompt says "The program runs with only the pinned library
  and the standard library" (`build/prompt.py` RULES), and all 8 generated transitive apps in
  `datasets/paper10/*-transitive/synth/code/app.py` use `http.server`. Flask is installed and unused,
  and is listed by an image SBOM.
- banks' lock pins `litellm==1.51.1`, deleted from PyPI (404): banks transitive cannot be built.
- `spec/models.py:412`: a transitive seed must have `app:`. `spec/adapt.py:57`: the v2 adapter
  refuses transitive seeds and provided apps ("phase 2 of the v2 migration (#37 decides the `app:`
  block)").
- Two image paths (`sandbox/docker.py`): a direct seed gets the per-CVE image
  (`pip install <pkg>==<version> coverage <extra_reqs>`, dependencies resolved at build time); a seed
  with `app:` gets the app image (`pip install --no-deps -r requirements.lock`, then `library_pin`,
  then, with #108, M from `deps/`).

**What #108 touches** (draft, owned by the vex-ds-v4-07 session; do not edit its handoffs)
- the `mutations:` block of all 10 transitive seed files;
- `sandbox/docker.py` (installs M from `deps/`, M's hash in the image tag), `build/run.py`,
  `spec/models.py` (`AppSpec.deps`), `build/manifests.py` (requirements.txt, pyproject.toml and
  uv.lock from the app's imports, versions taken from the image: "the lock, then `library_pin`,
  then M"; its docstring example lists `Flask==2.2.5`, from the fixture its pyyaml test reused).
- It does not touch `spec/locks/`.

**What #108 ties to `app:`** (from the vex-ds-v4-07 session, 2026-11-09). For a synthetic
transitive seed the whole M closure lives on `AppSpec`, so dropping `app:` must replace each of:
1. SYNTH closure (`build/run.py`): `_stage_closure` copies the lock from `seed.app.lockfile`;
   `_retarget` / `_promote_closure` set `app.source`, `app.lockfile`, `app.deps`.
2. Image: `ensure_app_image(app_spec)` (lock, then `library_pin`, then `deps/`), keyed by
   `app_closure_key` = source name + lock hash + pin + M hash. The per-M key must survive, or
   attempts share an M again.
3. CNP: V_spec's "manifest still declares L" reads `build_manifest` (the workdir lock for an `app:`
   seed); `ensure_uninstalled_image`'s pip-check allow-list comes from `app_deps_names(seed)`.
4. Replay/export: `progstore.assemble_context` uses `_transitive_dockerfile` (which installs M,
   `_vexds_deps`) only when `seed.app` is set; `write_shared` copies the lock and `app.deps` into
   `shared/`.
5. Manifests: `_write_closure_manifests` runs only when `seed.app.deps` is set; app files from
   `app.source`, versions from `ensure_app_image(seed.app)`.
6. `Seed` validation: a transitive seed must have `app:`; the unit tests build transitive seeds that
   way (`_seed(..., transitive=True)`).

Also landing in #108 (Jawed's decisions on Mohannad's review), to build on: requirements.txt names M
as a local path (`./deps/<dist>`); the build refuses an M name that exists on PyPI (snorkel's M is
renamed); M declares L with a lower bound (`pyyaml>=5.3`), not an exact pin.

## Progress (2026-11-09, all on this branch, local until the PR)

- Steps 1-4 done: 467f645 (3 seeds dropped), 88db338 (no `app:`, frozen lock), 4bab89b (7 seeds to
  v2 with the direct seed's CVE facts, Jawed 2026-11-09; locks deleted). Unit 1760; full suite on
  fresh images 1797 passed, 5 skipped.
- Step 5 answered: direct samples are NOT frozen (replay re-resolves); left open, separate decision.
- Step 6 rebuild: 6/7 fully admitted, pyjwt rejected by the fixed run (#98 gap).
  wiki/sources/2026-11-09-transitive-cleanup-rebuild.md.
- Step 7: wiki/decisions/2026-11-09-transitive-seeds-no-app-block.md, vdyn-flow C2, log.
- Left: the PR (text to Jawed first), then archive this handoff.

## Next steps (after #108 merges; rebase this branch on main first)

1. Delete the ai-prompter, ply and giskard-agents seeds, **direct and transitive**, and everything
   committed for them (list from `git ls-tree -r origin/main`, 2026-11-09):
   - transitive: `datasets/paper10/spec/seeds/{ai_prompter_cve_2026_10478,ply_cve_2025_56005,giskard_agents_cve_2026_34172}_transitive.yaml`,
     their `datasets/paper10/spec/locks/<seed>/`, and the sample folders
     `datasets/paper10/{ai-prompter-cve-2026-10478,giskard-agents-cve-2026-34172,ply-cve-2025-56005}-transitive/`;
   - direct: `datasets/paper10-direct/spec/seeds/{ai_prompter_cve_2026_10478,ply_cve_2025_56005}.yaml`,
     `datasets/paper10-direct/spec/seeds/giskard-agents-cve-2026-34172/` (v2), and the sample folders
     `datasets/paper10-direct/{ai-prompter-cve-2026-10478,giskard-agents-cve-2026-34172,ply-cve-2025-56005}/`;
   - golden prompts: `tests/fixtures/golden_prompts/{ai_prompter_cve_2026_10478,ply_cve_2025_56005,giskard-agents-cve-2026-34172}.*`
     and the three `*_transitive.*`;
   - **keep** `tests/fixtures/seeds_v2/ply-cve-2025-56005/`: a framework test fixture, not paper data
     (check what uses it first);
   - then `git grep` for anything else naming them (wiki tables, `configs/`, paper counts, #54).
2. A synthetic transitive seed has no `app:` block **in its seed file**; the build makes one
   (decided 2026-11-09, so #108's six places above keep working):
   - build: install `<library>==<version>` as for a direct seed (today's dependencies, plus any
     `extra_reqs`), `pip freeze` it into the workdir's `requirements.lock`, and fill
     `AppSpec(source=<workdir>, lockfile=<that lock>, library_pin=<library>==<version>)` before
     `_stage_closure`. From there #108's closure, image (`app_closure_key`, per-M), CNP, replay and
     manifests paths run unchanged;
   - the frozen lock is **what pins L**: #108's M declares L only as a lower bound, and the image
     installs the lock, then M, both with `--no-deps`. So the lock must hold L at the seed's version
     and must **not** contain M (freeze before M is installed);
   - the frozen lock is copied into `shared/` (`write_shared`), so a rebuild uses the same versions
     (this also answers step 5 for transitive);
   - `spec/models.py`: the seed file may omit `app:` for a synthetic transitive seed; `app:` is
     required only for a provided app (`consumer: provided`, #101's `is_provided_app`). Where the
     internal `AppSpec` gets attached (load time vs build time) and how the unit tests'
     `_seed(..., transitive=True)` build it is the first design point to settle;
   - `build/manifests.py`: fix the docstring's Flask example.
3. Delete the remaining 7 Flask locks (banks, monai, pyjwt, pyyaml, snorkel, terminal-controller,
   utcp-cli).
4. Convert those 7 seeds to v2 (four files: seed, synth, verification, mutation), keeping #108's
   mutation choices as `mutation.yaml` skips with their reasons. `spec/adapt.py`: build a synthetic
   transitive seed; keep refusing provided apps (real apps stay legacy for now, #107).
   `reach_via` may be empty in the seed (the harvester cannot know M's name, #37) and is filled
   from the M that SYNTH writes; the validator accepts empty until synthesis. Note #108 now
   refuses an M name that exists on PyPI: `_refuse_a_published_wrapper_name(seed)` in
   `_generate_transitive_closure` reads `seed.cve.location.reach_via`, so with an empty
   `reach_via` it must run on M's name once SYNTH has written it. snorkel's M is now `model_vault`
   (its seed's `reach_via` and golden prompt): convert snorkel with that name.
5. Direct seeds: check whether a direct sample freezes the versions its image installed (the workdir's
   `requirements.lock`, `build/run.py` ~1045). If not, freeze them for both settings: with no lock,
   a rebuild months later could resolve newer versions.
6. Tests: each converted seed loads to the same `Seed` as its old file apart from `app:`; unit suite;
   `make test-slow` on fresh images (delete every `-v0-2-0`/`_v0-2-0` image first, and ask the other
   sessions before deleting the shared images); rebuild the 7 seeds.
7. Wiki: a decision page (synthetic transitive seeds have no `app:` block and no lock), the log, and
   `concepts/vdyn-flow.md` C2 (still lists `requirements.lock` for transitive).

## Gotchas / do not repeat

- `app:` stays for real apps: it is the only way to bring in their code and their own lock.
- The Flask fixtures in `tests/fixtures/apps/transitive/` stay: hand-written tests, not SYNTH output.
- A seed's dependencies change when its lock goes: a seed that needed an old pin (monai's torch, an
  old Python) must keep it, as `library.extra_reqs`. Compare each lock with a fresh resolve before
  deleting it.
- Do not start before #108 merges: it edits the same seed files and image code.

## Relevant wiki pages and files

- `wiki/decisions/2026-10-18-v2-migration.md` (phase 2 is this work), `wiki/concepts/vdyn-flow.md`
- `spec/models.py`, `spec/adapt.py`, `spec/v2.py` (`SynthFile`, `App`), `sandbox/docker.py`,
  `build/run.py`, `build/manifests.py` (#108)
- #37 (the harvester and transitive seeds), #106/#108 (M as a dependency), #46 (v2 migration)

## Done (2026-11-10)
PR #117 merged (8f96766) on Cathrine's approval. pyjwt transitive moved to `witness: file_read` with #98.
