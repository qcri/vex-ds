---
title: Real apps get not_affected mutants, all or nothing over their files
type: decision
status: draft
sources: [../../src/vexds/build/mutate.py, ../../src/vexds/verify/spec.py, ../../src/vexds/verify/gate.py, ../../src/vexds/verify/probes/registry.py, ../../src/vexds/build/run.py, ../../tests/unit/test_realapp_mutants.py]
updated: 2026-11-10
updated_by: claude (session vex-ds-v4-f5, for Jawed)
---

Issue #109: Jawed's design in the issue body, agreed by Cathrine in her 11-08 comment. Every choice below is the
handoff's recommended option (handoff/archive/2026-11-08-realapp-mutants.md, "Decisions to take"). Results on two
apps and the synthetic seeds checked: [[2026-11-10-realapp-mutants-check]].

**Problem.** A real app (#107: realworld-direct, realworld-transitive) gave only an affected sample and its
obfuscations. The mutation forms rewrote `app.py`, but a real app's `app.py` is deployment glue and its calls to L
(direct) or M (transitive) are in its own package (`titiler/xarray/reader.py`; dtale's `dtale/views.py` and
`dtale/cli/loaders/parquet_loader.py`). The gate refused any app-side mutant of a provided app ("rewrote app.py
only"), and V_stat and VCNP's call count read `app.py` only.

**Decision.** The same forms and rules as SYNTH's apps: rewrite the app's call sites, never M, and change L only
for VCNP and CNP.

- **All or nothing.** `build/mutate.py` `apply_mutation_files` runs the form on every app file that calls the
  location (`verify/spec.py` `app_sink_sites`: fq_call, or a `reach_via` wrapper for a transitive app). If one
  file cannot be rewritten (a module-level call, a taint shape the form does not reach), the mutant is refused and
  that file is named.
- **V_spec over every file** (`v_spec_mutant_files`). Every file that still calls the location meets the form's
  postcondition, with at least one call in all. For CNP with the import guarded, a file that imports the module
  without calling it must guard that import too. This replaces the "rewrote app.py only" refusal. VCNP counts the
  app's calls over all files (`verify/vcnp.py` `check_installed`). V_stat runs on a clean copy of the mutant's files.
  The affected parents are unchanged: direct on all files, transitive on `app.py`.
- **CNP**:
  1. When other installed packages need L, CNP is refused, with the `pip check` line as the reason. This was
     already the behaviour (`sandbox/docker.py` `ensure_uninstalled_image`). Uninstalling those packages too would
     make it another app; ignoring `pip check` would leave a broken image.
  2. When M imports without L (pandas without pyarrow), **only the calls are guarded**:
     `try: <stmt> except ImportError: raise NotImplementedError("feature disabled")`
     (`_apply_guard_calls_on_import_error`). Guarding `import pandas` would guard every line that uses `pd`.
     `build/run.py` `cnp_calls_only` decides it in the image without L (`docker.imports_ok`). V_spec reads the mode
     from the mutant's calls (`spec.cnp_call_only`): call-only when some call sits in that guard and none under
     the import guard's `if <M> is not None:`, so the container needs no flag. An app's own optional imports
     (dtale's `try: from pandas._testing import ...`) do not count. The call-only check then requires every call
     guarded, and names any call the mutation missed. The runner and `verify/feature_off.py` `raise_lines` accept
     that raise wherever it stands.
- **VCNP on compiled code** (pyarrow) is refused. A Python dummy of `read_table` would remove an entry point, not
  the code, so the label would be wrong. The refusal is a `skip:` reason in the seed's `mutation.yaml`; there is no
  code check. A real seed lists `vulnerable_functions` from the fix diff (titiler-multidim: the three
  `ReferenceFileSystem` methods fsspec 2026.6.0 moves to `jinja2.sandbox`).
- **VCNIEP and VCCA close the seed's sink sites only.** On a provided app they are honest only if every request
  route to L (or M) goes through those sites: the dead guard or the constant leaves any other route open, and
  V_dyn cannot see it, because the PoC takes the guarded route. So the seed's `skip:` names any other route, and
  the two forms are not tried there. On #107's apps: openml.org (`pd.read_feather` in the same upload handler),
  cirrocumulus (`GET /api/schema`'s `pq.ParquetFile`) and featurebyte (`pa.ipc.open_stream` on an uploaded
  observation set) all reach pyarrow's deserializer another way, so they keep CNP only. A code-level check of
  the other routes is a follow-up. CNP is not affected: it removes L for every route.
- **VCNIEP at module level** (titiler-eopf's route registration) is refused for now. This was already the
  behaviour of the dead guard; the refusal names the file.
- **VCCA through `**kwargs`** is rewritten only when the call unpacks a dict literal bound once, and never changed,
  in the same function (`spec._star_dict_literal`; titiler-multidim's `reference_args = {"fo": src_path, ...}`). Its
  tainted entries take the parent's benign values by key: a parameter of that name, else that key of the recorded
  `**kwargs` dict. Anything else is refused as before ("maps to no single recorded parameter").
- **VCCA honesty: a runtime check for every app.** Static taint cannot see input that enters inside a framework
  (`flask.request`). The PoC run of a VCCA mutant now records the sink's arguments (`poc_sink_args`, recorded).
  The benign run's `sink_args_constant` is decisive for VCCA: each call the PoC run recorded must equal one the
  harmless run recorded, by qualname and by each argument's name and the sha256 of its whole repr (the stored
  repr is cut at 2000 characters). For an HTTP app only the calls made after the request starts are compared
  (`request_started_at`), so values the app makes at startup, such as ply's temp `outputdir`, do not count. The
  runner records the first 50 calls of each name and counts the rest with the time of the last; a call dropped
  during either run's request makes the reading unmeasured. An unmeasured reading rejects. Known limits, both
  false refusals and never a wrong admission: startup calls count toward the cap of 50, so an app that calls the
  sink 50 times at startup records none of the request's; and a per-process value made at the first request (a
  temp dir created in the handler) still differs between the two runs.
- **`library_reach` not reached** (`library_not_reached`) is decisive for VCNIEP and CNP mutants, of every app, and
  is taken on no other program. It decides only when the seed declares a `library_reach_file` and is not under
  probes.yaml's `library_reach` exceptions; otherwise it is recorded. Condition: the paper10 rerun shows no
  regression. Checked on the seeds actually run ([[2026-11-10-realapp-mutants-check]]): main `07507d9` and the
  branch (`8ce3bde`) admit the same forms on pyyaml, utcp-cli and utcp-cli-transitive; ply (`bd8986e`) and
  pyjwt-transitive (#109 at `bba6866`) admit all four forms. The probe now decides on 13 synthetic seeds, so the
  full check is the synthetic freeze run on `e837df6` (#124 merged with main `0c008f7`), which builds all of
  paper10 and paper10-direct.
- **Every refusal is recorded per app with its reason.** This is the build's existing `skipped` field in
  `metrics.json`, plus a seed `skip:` reason for a form refused by design. Each mutant's entry also names the files
  it rewrote (`files`) and, for CNP, `cnp_mode`.

**Not changed.** M is never mutated. SYNTH's apps (`app.py`, or M's file in the old layout) take the old paths. The
new probes appear only on the mutants they decide, so every other verdict's probe list is as before.

## See also
- [[2026-11-05-vspec-cases]] - the affected parent's V_spec (C, T), which this extends to the mutants
- [[2026-11-09-v2-provided-apps]] - provided apps as v2 seeds; "no mutants yet (#109)" is lifted here
- [[2026-10-21-feature-off-expected-error]] - the feature-off raise the guards use
- [[mutation-cnp]], [[mutation-vcca]], [[mutation-vcniep]], [[mutation-vcnp]]
