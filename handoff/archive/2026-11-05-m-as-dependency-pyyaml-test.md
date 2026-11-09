---
topic: one-seed test, pyyaml with the wrapper M as an installed dependency
status: done
owner: Jawed (claude session 0404f9a7)
created: 2026-11-05
branch: claude/transitive-m-dependency
---

## Result (2026-11-08)

Done. Results: `wiki/sources/2026-11-08-m-as-dependency-test.md`, evidence in
`wiki/raw/2026-11-08-m-as-dependency-test/`. The parent and the VCNP, VCNIEP and VCCA mutants were admitted on
app.py, with M byte-identical in every image. CNP waits on #103's V_stat. Fixed along the way: ff461e5
(CodeQL and an installed M), f1f4cb8 (VCNP mutator).

## Goal

Show, on one seed, that the plan in `handoff/2026-11-05-transitive-m-as-dependency.md` works:
M (`config_ingest`) is packaged and installed in site-packages instead of sitting next to app.py.
Then:
- the parent is admitted by V_spec, V_stat and V_dyn;
- the four mutants are made on **app.py's call to the wrapper**, with M untouched, and admitted;
- SBOM tools show `pyyaml dependency-of config-ingest`.

This is evidence for an issue, not a PR. Prototype changes stay on your branch.

## Starting point

- Fixture: `tests/fixtures/apps/transitive/pyyaml-cve-2020-14343/` (`app.py`, `config_ingest/`,
  `poc.py`, `requirements.lock`, `requirements.txt`).
- Seed: `tests/fixtures/seeds/pyyaml_cve_2020_14343_transitive.yaml` (`reach_via:
  [config_ingest.parse_config]`, `fq_call: yaml.load`).
- Template for packaging M: variants V1/V2 in `~/Documents/Vex-DS/sbom-transitive-view/`.

## Steps

1. **Make the sample.** Copy the fixture to a scratch folder and do not edit the fixture in place.
   Move `config_ingest/` to `deps/config-ingest/config_ingest/`, and add
   `deps/config-ingest/pyproject.toml` (name `config-ingest`, version `1.0`,
   `dependencies = ["PyYAML==5.3.1"]`). Keep `app.py`, `poc.py`, and the lock with PyYAML in it.
   `requirements.txt` names `flask` and `config-ingest==1.0`, not PyYAML. Point a copy of the
   seed's `app.source` / `app.lockfile` at it.
2. **Install M in the image (prototype).** In `src/vexds/sandbox/docker.py` (~245-290), after
   the lock install and before `COPY appsrc/`, copy `deps/` into the build context and
   `pip install --no-deps` each package. Keep the change minimal. It is a prototype, not the
   final design.
3. **Build the seed** with `vexds build` (staged mode, no `--synthesize`). Record for the parent:
   V_spec, V_stat, V_dyn and the benign run. Also check that the image runs this build's own M:
   hash `site-packages/config_ingest/` against `deps/config-ingest/config_ingest/`. Every SYNTH
   attempt names its M `config-ingest 1.0` with different code, and #95 shares one pip cache
   across image builds, so a reused wheel would put an older attempt's M in the image silently.
   If you can, build twice with two different M's under the same name and version.
4. **Check the mutants.** For each of CNP, VCNP, VCNIEP and VCCA:
   - which file was mutated: expected app.py for VCNIEP/VCCA, the library or manifest for
     VCNP/CNP;
   - that M in the image is byte-identical to the parent's (hash
     `site-packages/config_ingest/`);
   - the mutated `app.py` diff;
   - the verdict of each verifier.

   Expected routing: `resolve_wrapper_file` returns None, because there is no
   `<workdir>/config_ingest`. So `build/run.py:646-665` calls `apply_mutation` on app.py, with
   `reach_via` treated as an alias of `fq_call`. Report anything else.

   **Expected exception, CNP:** read from the code, not run. `_apply_uninstall_from_image`
   (`build/mutate.py:1070`) looks for an import of `yaml` in app.py, finds none and refuses the
   mutant. Confirm this, then prototype the fix from the plan (section 3): guard app.py's import
   of `config_ingest` instead, and check that the CNP mutant runs, answers the benign request and
   reaches the feature-off raise.
5. **V_dyn library reach:** confirm the reach is recorded in `site-packages/yaml/` and that a hit
   in `site-packages/config_ingest/` does not count (`verify/dyn.py:108-127`).
6. **V_stat:** report CodeQL's verdict (transitive mode, database over site-packages,
   `verify/stat.py:166-200`). If you can, also run the Pysa engine from PR #103 (worktree
   `.claude/worktrees/vstat-pysa`) on the parent and the VCNIEP mutant: does it follow app →
   site-packages M → `yaml.load`?
7. **SBOM:** run Syft and cyclonedx-py on the parent's image, and check that `pyyaml` is listed
   under `config-ingest`.
8. **Obfuscations:** check that they touch app.py only.

## What to report

- A table: program (parent and each mutant) × V_spec / V_stat / V_dyn / admitted, plus the file
  that was mutated and whether M is byte-identical.
- The prototype diff (step 2).
- Anything that did not route as expected in steps 4-6, with file:line.
- Evidence goes to `wiki/raw/2026-11-05-m-as-dependency-test/`, plus a `wiki/sources/` page and a
  `wiki/log.md` entry (`wiki/SCHEMA.md`).

## Gotchas / do not repeat

- Work in your own worktree. The main checkout has uncommitted work, and the
  `.claude/worktrees/*` results must not be touched.
- After the docker.py change, remove stale images before testing (AGENTS.md: `docker rmi` the
  `-v<version>` / `_v<version>` tags), or the build reuses the old image.
- Do not commit datasets or results. `wiki/raw/` is add-only.
- `/tmp` is tmpfs on this machine. Keep image tars and scratch on the home disk.
- Never give the PoC model or any VEX tool the oracle verdict, the probe's watched path, or the
  canonical payload.
