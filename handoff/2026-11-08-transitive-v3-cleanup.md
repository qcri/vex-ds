---
topic: clean the v3 setup of the synthetic transitive seeds
status: open
owner:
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
- tracked on a new issue linked from #37.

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

## Next steps (after #108 merges; rebase this branch on main first)

1. Delete the ai-prompter, ply and giskard-agents transitive seeds, their `spec/locks/` folders and
   their golden prompts (`tests/fixtures/golden_prompts/*_transitive.*`). Check what else names them
   (`git grep`).
2. A synthetic transitive seed has no `app:` block:
   - `spec/models.py`: `transitive` requires `app:` only for a provided app (`consumer: provided`,
     #101's `is_provided_app`);
   - `build/run.py`, `sandbox/docker.py`: choose the image by "provided app or not", not by
     "transitive or not". A synthetic transitive seed gets the per-CVE image plus M (`deps/`);
   - `build/manifests.py`: versions come from that image (no lock layer); fix the Flask example.
3. Delete the remaining 7 Flask locks (banks, monai, pyjwt, pyyaml, snorkel, terminal-controller,
   utcp-cli).
4. Convert those 7 seeds to v2 (four files: seed, synth, verification, mutation), keeping #108's
   mutation choices as `mutation.yaml` skips with their reasons. `spec/adapt.py`: build a synthetic
   transitive seed; keep refusing provided apps (real apps stay legacy for now, #107).
5. Check whether a direct sample freezes the versions its image installed (the workdir's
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
