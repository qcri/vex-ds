---
topic: seed inspection: real apps get honest not_affected mutants
status: done
owner: Jawed (Claude, session vex-ds-v4-f5)
created: 2026-11-08
branch: claude/realapp-mutants
---

## Goal

Real-world apps (#107: realworld-direct, realworld-transitive) give only an affected sample plus
its obfuscations, never a not_affected mutant. Give them the same mutation forms as SYNTH's apps,
under the same rule: rewrite the app's own call sites (to L for a direct app, to the dummy package
M for a transitive one), never mutate M, and change L itself only for VCNP and CNP.

## Current state

**2026-11-10 (vex-ds-v4-f5): coded on claude/realapp-mutants, not pushed.** Design and choices:
`wiki/decisions/2026-11-10-realapp-mutants.md`; runs: `wiki/sources/2026-11-10-realapp-mutants-check.md`;
choices made during the work: `.claude/FREEZE-DECISIONS.md` (#109 entries). The text below is the
design as it was before coding (2026-11-08), kept for reference.

- Done: code and unit tests (`tests/unit/test_realapp_mutants.py` and the updated tests); pre-review
  points 1-8 fixed; merged with main `07507d9` (#118, #119, #121).
- Verified: paper10 pyyaml, utcp-cli and utcp-cli-transitive admit the same 4/4 forms and all
  obfuscations on main `07507d9` and on the branch (`8ce3bde`), so decision 7's condition is met.
  titiler-multidim (run3): VCNP and VCNIEP admitted, VCCA applied but rejected by V_dyn (its constant
  is the PoC's own loopback URL), CNP refused (s3fs needs fsspec). dtale (run4): VCNIEP admitted over
  both files, VCCA refused (FileStorage argument), CNP refused by a pip-check conflict since fixed.
- Verified on `8ce3bde` / `6cfa86e`, fresh images: titiler-run4 as run3; dtale-run7/run8 VCNIEP
  admitted, CNP built in call-only mode but rejected by V_dyn (the PoC imports pyarrow to build its
  payload). `6cfa86e` fixed the call-only mode detection and the CNP refusal text. `make test-slow`:
  1922 passed (8ce3bde code), 1924 passed (6cfa86e).
- Not done: push and PR (waiting for Jawed's OK, listed in FREEZE-DECISIONS); the PR text is the
  coordinator's (`.claude/pr-109.md` in the main checkout).
- Follow-ups: refuse a VCCA constant that is a loopback URL at mutation time; build a CNP PoC's
  payload where L is installed (dtale).

### Design before coding (2026-11-08)

Why no real app has a mutant today, checked against origin/main, #101 and the #108 worktree:

0. **Every #107 seed has `mutations: []`** (all 8 `staging/seed.yaml`), so no mutant is tried.
1. **Mutations rewrite `app.py`, a real app's call is elsewhere.** `build/run.py:run_seed` asks
   `resolve_wrapper_file`, which returns None for a real direct app (or matches the app's own
   `titiler/` folder for titiler-eopf), so the transformer runs on the `app.py` glue, finds no call
   and skips. If one applied, `verify/gate.py` refuses it (`_APP_REWRITE_FORMS`: "rewrote app.py
   only"). The calls are in `titiler/xarray/reader.py` (titiler-multidim), `dtale/views.py` and
   `dtale/cli/loaders/parquet_loader.py` (dtale), `titiler/eopf/main.py` (titiler-eopf).
2. **VCNP** (`build/mutate.py:_apply_dummy_function`) already leaves the app alone and dummies the
   installed library; it fails on real apps only because the mutator's call count and
   `verify/vcnp.py:check_installed`'s count calls in `app.py`.
3. **A mutant's V_stat runs on `app.py` only**, so "no alert" on a real-app mutant proves nothing.
4. **Static taint misses framework input.** `_tainted_names` taints function parameters; dtale's
   upload comes from `flask.request`, so static taint alone cannot show a VCCA mutant is honest.

#101 (V_spec cases A/C/T) already scans every app file for the affected parent, and its comment says
"C and real transitive apps have none" (mutants). #108 brings the CNP guard on the app's import of
M, `cnp_import_module`, M as an installed dependency, and mutants on the app's call to M.

### Per form, on one app of each setting

"Files" = the app files holding calls, from #101's C/T scan.

| form | real direct (titiler-multidim, fsspec) | real transitive (dtale, pandas → pyarrow) | checks that make it honest | main risk |
|---|---|---|---|---|
| CNP | refused, honestly: s3fs and xarray need fsspec, `pip check` fails | feasible in a call-only mode: pandas imports without pyarrow, so each `pd.read_parquet` site gets #108's ImportError guard raising the feature-off error | V_spec over every file (each import of L or M guarded unless M imports without L; every call guarded); V_dyn `component_absent`, `feature_off_*`, `library_reach` NOT reached; #108's `pip check` allows only "M requires L" | other packages needing L; module-level uses |
| VCNP | feasible: dummy `ReferenceFileSystem._process_gen`, app unchanged | refused: pyarrow's vulnerable code is compiled (`lib.so`); dummying `read_table` removes an entry point, not the code | `check_installed` counts calls over all app files (`reach_via` for transitive, as in #108); V_stat expects the alert; V_dyn `feature_off_reached`/`handled` | real seeds need `vulnerable_functions`, or `fq_call`'s own def becomes the dummy |
| VCNIEP | dead guard on both `fsspec.filesystem` calls in `reader.py` | dead guard in `views.py` **and** `parquet_loader.py` (the `/web-upload` URL path) | V_spec: every call in every file under the dead guard; V_stat on the mutated files; V_dyn feature-off probes plus `library_reach` NOT reached (new) | L reached by a path the app does not call; a module-level call (titiler-eopf's route) is refused |
| VCCA | refused today: arguments arrive through `**reference_args` | refused: the argument is a werkzeug `FileStorage`, not a literal | `benign_sink_args` as today, plus a **new runtime check**: in the PoC run, the arguments L receives equal the benign run's | attacker input entering inside the framework; the runtime check catches it |

So each of the two apps would gain two honest forms; the others are refused with a recorded reason.

## Next steps

**Open on merge (2026-11-10, vex-ds-v4-f5):** when main has #99 (VSpecResult.via, the `result()`
helper inside `v_spec`), the `cnp_call_only` branch of `verify/spec.py:v_spec` must return
`result(ok, found, detail)` and say `{shown}`, not `{target}`. git does not flag this. Add a unit
test: a transitive call-only CNP result has `via == reach_via` and names the wrapper. In
`verify/probes/__init__.py`, `__all__` conflicts with #98: keep both sides.
After #121 (claude/witness-check-99): the mutant's `_emit_obfs(...)` call in `run_seed` gains
`parent_probes=na.v_dyn.probes`; keep it with #109's loop changes, and assert in a test that a
real app's CNP obfuscation carries the inherited `component_absent` reading.


Steps 1-5 need #101 and #108 merged; 1, 2, 4 and 6 can be written and unit-tested now on a branch
stacked on them; 6 is independent.

1. `verify/spec.py`: `app_sink_sites(files, target, reach_via, m) -> {rel: n}`, factored out of
   `v_spec_files` and `v_spec_through_m` (#101).
2. `verify/spec.py`: `v_spec_mutant_files(...)`: every file with calls meets the form's
   postcondition, at least one call overall; for CNP also imports in files with no call (#108's
   `cnp_import_module`).
3. `verify/gate.py:verify`: use (2) for mutants of a provided app, and of every transitive app once
   #108 lands; drop the `_APP_REWRITE_FORMS` refusal (2 covers it); VCNP counts calls over all app
   files; V_stat runs `_v_stat_on` on the mutated files.
4. `build/mutate.py`: `apply_mutation_files(seed, spec, files, sites, ...)` runs the existing
   transformer on each file with calls, all or nothing, returning every rewritten file in
   `file_overrides`; `_apply_dummy_function` counts from `sites`; CNP call-only mode (#108's guard).
5. `build/run.py:run_seed`: `staged_app_files` + `app_sink_sites` instead of `resolve_wrapper_file`;
   save and restore every overridden file, not only M and the manifest; for CNP, check that
   `import M` works in the image without L (new `sandbox/docker.py:imports_ok`).
   `resolve_wrapper_file` returns None for provided apps, and goes after #108.
6. Probes (`verify/probes/rerun.py`, `registry.py`): a `poc_sink_args` probe, decisive for VCCA;
   `library_reach` must be NOT reached for VCNIEP and CNP.
7. #107 seeds: `mutations:` blocks and `vulnerable_functions`; LegalAssistant's `reach_via` gains
   `pdfplumber.open` now that #101's matcher follows imports.

### Test plan

- **Unit, no Docker**, on trimmed copies of titiler-multidim (`reader.py`) and dtale (`views.py`,
  `parquet_loader.py`): the sites found; each multi-file rewrite; a negative control (a dtale mutant
  rewriting only `views.py` is rejected, the `parquet_loader.py` call is left).
- **Docker, on main after the merges**, fresh images:
  - titiler-multidim: CNP skipped (`pip check`), VCNP admitted, VCNIEP admitted, VCCA refused (`**kwargs`).
  - dtale: CNP admitted (call-only), VCNIEP admitted, VCNP and VCCA refused, each with its reason.
  - Pass when a diff shows only app files changed; M and L byte-identical except VCNP's library
    files and CNP's uninstall; the PoC has no effect; the benign run is handled; new probes recorded.
  - Rerun pyyaml and utcp-cli (paper10) to check synthetic seeds do not change.

### Decisions to take (recommendation first)

1. **CNP when other installed packages need L** (titiler-multidim): refuse and record why / uninstall
   them too / ignore `pip check`. *Recommend: refuse.*
2. **CNP when M imports without L** (pandas): guard the calls, decided by `imports_ok` / refuse.
   *Recommend: guard the calls.*
3. **VCCA honesty**: add the PoC-run argument check for every app / static taint only.
   *Recommend: the runtime check.*
4. **VCCA through `**kwargs`**: rewrite the dict literal feeding them when built in the same
   function / refuse. *Recommend: rewrite, same-function literals only.*
5. **VCNIEP at module level** (route registration): refuse and open an issue / a new "dead route"
   form judged by L not reached plus a 404. *Recommend: refuse now.*
6. **VCNP on compiled code** (pyarrow): refuse / dummy `fq_call`. *Recommend: refuse.*
7. **`library_reach` NOT reached for VCNIEP and CNP**: decisive for every app / only provided apps.
   *Recommend: every app, once the paper10 rerun shows no regression.*

## Gotchas / do not repeat

- Do not mutate M, also for real transitive apps: M is the dependency, not the product (#108).
- A mutant that rewrites one of several call sites is not not_affected: all or nothing per app.
- The #107 datasets are private, not for publication yet.
- Do not edit `handoff/2026-11-05-transitive-m-as-dependency.md` or
  `handoff/2026-11-05-m-as-dependency-pyyaml-test.md` (owned by the #108 session).
- After code changes: `make test-slow` on fresh images (AGENTS.md); the v0-2-0 images are shared.

## Relevant wiki pages and files

- `wiki/decisions/2026-11-05-vspec-cases.md` (on #101), `wiki/concepts/mutations.md`,
  `wiki/concepts/mutation-cnp.md`, `mutation-vcnp.md`, `mutation-vcniep.md`, `mutation-vcca.md`
- `handoff/2026-11-05-transitive-m-as-dependency.md` (#108, read only)
- `src/vexds/verify/gate.py`, `verify/spec.py`, `build/mutate.py`, `build/run.py`,
  `verify/probes/registry.py`
- #101, #107, #108
