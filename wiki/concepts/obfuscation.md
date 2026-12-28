---
title: Obfuscation (held-out twins): what the obfuscators guarantee and when a twin is emitted
type: concept
status: stable
sources: [../../src/vexds/build/obfuscate.py, ../../src/vexds/build/run.py, ../../tests/unit/test_obfuscate.py]
updated: 2026-12-28
updated_by: claude (claude/obf-real-app-files, #203: a provided app's call-site files are obfuscated too)
---

Every admitted parent (the affected synth and each admitted not_affected mutant)
gets one held-out twin per obfuscator, written to `<parent>.obf-<obfuscator>/` in
its store: `D_obf/` when admitted, `D_rej/` when V rejects it or when it is refused
([[2026-11-25-separate-stores]]; `build/run.py` `_emit_obfs`). A twin renames identifiers only, so it should keep
its parent's label; V re-runs it with the parent's PoC to confirm. RQ3 reads the
twins (`evaluate/metrics/rq3*.py`). Since P11 (2026-11-17) the obfuscators rename
by binding, every rewrite passes a rename-back check, and a twin that fails the
check or whose app does not start is not emitted: it is not a sample. Since
2026-11-26 (Jawed) it is kept in D_rej as kind `obf_refused` (2026-11-25 to 26: a
separate `refused` store).

**A provided (real) app** (#203, C3 audit M3, 2026-12-27): besides `app.py`, each of the app's
own files that calls the location (or, transitive, a `reach_via` wrapper) is obfuscated
with it (`run.obf_app_files`), each with its own rename-back check; a refusal in any file
refuses the twin. The rewrites are staged in the workdir for V and the fixed run, put back
after (also when a write fails part way), archived with the twin, and listed under `files`
in metrics.json. A real app's `app.py` is often only launch glue, so before this its twins
left the code the label is about unchanged. `rename_locals` keeps the receiver of the
library call (`fq_call`) and of each `reach_via` wrapper (`converter.convert` called on a
local `converter`), or V_spec would no longer find the call. `sample.json`'s source hash still
covers `app.py` only, so a twin whose `app.py` did not change has its parent's hash.
A synthesized program's twins are unchanged.

## The two obfuscators

| id | renames | kept as is |
|---|---|---|
| `alias_imports` | each module X with a plain top-level `import X`: its plain `import X` statements become `import X as X_<h>`, and every Name that resolves to the module-level X | dotted `import X.y`, `from X... import`, attribute members, keyword labels, a function's own X; X when something else binds it at module level, a `global X` exists, or a walrus in a comprehension targets X (`[(X := ...) for ...]` binds the enclosing scope, which libcst misplaces) |
| `rename_locals` | simple `name = ...` targets that bind a function local, as bindings: every Name resolving to (that function, name), i.e. the uses and the local's other assignments in that function | function and lambda parameters, and a local that is also a parameter of its function (`def f(v): v = ...` is one binding); def/class names, imports, attribute members, keyword labels, module-level names, the sink receiver (`preserve`), names in a `global`/`nonlocal` statement, a name also bound by def/class/import in that function, a walrus target in a comprehension, every local of a function that calls `eval`/`exec`/`locals`/`vars`/`globals` |

### Parameters are not renamed

`rename_locals` renamed parameters until 2026-11-17. Renaming a parameter breaks
every caller that passes it by keyword: `def f(value)` became `def f(value_<h>)`
while `f(value=1)` stayed, a `TypeError`. Frameworks call handlers that way
(Flask calls `hello(name=...)` with the URL variable), and the rename-back check
cannot see it (the call's keyword label is not a reference to the parameter).
Copilot raised it on PR #142; Jawed chose option (a), never rename parameters
(2026-11-17). Measured offline on the 107 stored rename_locals twins in nat-smoke
before the change: none broke, and with parameters left alone every twin still
differs from its parent (0 lost); the mean number of names renamed per synthetic
twin goes from 5.79 to 4.75.

The alias is `name_<first 6 hex of sha256(salt|name)>`, with salt = the parent's
sample id: a twin is reproducible from its parent.

## Guarantees and what gives them

1. **Rename by binding.** Names resolve with libcst's `ScopeProvider`
   (`obfuscate._Index`); only Name nodes resolving to a renamed binding change.
   The earlier passes renamed by spelling and broke real twins
   (`signal.signal(...)` -> `signal_11663f.signal_11663f(...)`,
   `from server.extensions import ...` -> `from server_214341.extensions ...`).
2. **Rename-back check** (`check_rename_back`, run inside `apply_obfuscator`):
   map each new name back to its original in the twin's AST (Name ids; parameter
   names for rename_locals; `import X as X_<h>` -> `import X` for alias_imports)
   and require `ast.dump` equal to the parent's. A rename that touched any other
   position (an attribute member, a keyword label, an import-from module, a def
   name), or an alias that already occurs in the parent, fails with
   `ObfuscationRefused` and a one-line reason.
3. **Not guaranteed statically:** a name looked up by spelling at run time
   (`getattr(mod, "x")`, another module's `from app import x`). The visible
   cases (`eval` and friends) are skipped; V_dyn's runnable reading catches a twin
   that no longer starts (below).

## Build rule (`_emit_obfs`)

- A rewrite the check refuses is not verified. metrics.json gets
  `{"parent", "obfuscator", "refused": "rename-back: line N differs ..."}`, and the
  rewrite goes to `D_rej/<parent>.obf-<id>/` (`run._refuse_variant`): `code/`,
  `rejection.json` (`obf_refused`, cause `reversal_failed`, the reason as `detail`), a
  program row with `store = D_rej`, `rej_kind = obf_refused`; no sample.json, no samples
  row. A refusal that made no code (`new_source` None) produced no program and is in
  metrics.json only.
- A twin whose verdict says the app did not run (`v.v_dyn.runnable` false) is not
  a sample either: its verdict says nothing about the label, and its parent was
  admitted, so it did run. metrics.json gets `{"parent", "obfuscator", "refused":
  "not runnable", "detail", "verify_s"}`; it goes to `D_rej/` as above, cause
  `not_runnable`, with its verdict row. (Until 2026-11-25 neither left a folder or a DB row.)
- A verdict with `infra_error` set (the Docker run failed or printed no verdict;
  `verify/gate.py` also sets `runnable` false then) says nothing about the twin:
  `run.verify_twin` runs the same twin once more. If it errors again, metrics.json
  gets `{"parent", "obfuscator", "refused": "infrastructure error", "detail",
  "verify_s"}` instead of "not runnable", and nothing is written.
- A runnable twin whose label differs stays as before: `under_investigation`,
  `label_preserved: false`, the RQ3 record; its folder is in `D_rej/`, kind
  `obf_rejected`, cause the failed roles (e.g. `v_dyn`).
- Counts skip refused entries (`run.emitted_obfs`): per-seed `held_out`,
  `held_out_preserved` and disagreements, aggregate `obf_attempted`, `Y_obf`,
  `N_total_samples`; `held_out_refused` / `obf_refused` count them (`report paper` counts
  them from D_rej instead, so a refusal is not counted twice). `vexds run`
  (cli `_emit_obfuscations`) puts refused and not-runnable twins in `D_rej/` too,
  without metrics, and retries a twin once on an infrastructure error the same way.

## What P11 fixed in the data (nat-smoke, 2026-11)

Offline check over the 189 twins in nat-smoke's four datasets: the old code
reproduces every stored twin; the new code gives the same bytes on 179; the
check refuses exactly 6 old outputs and accepts every new one. (Re-run after
parameters stopped being renamed: same bytes on 126; the 53 further differences
are rename_locals twins whose only change is that parameters keep their name;
no new output equals its parent, 0/107 rename_locals, 0/82 alias_imports.)

| seed | twin | old outcome |
|---|---|---|
| plagiarism-detection-c6aa6fa | synth, mut-vcniep_dead_guard, mut-cnp_uninstall_from_image, mut-vcnp_dummy_function `.obf-alias_imports` | crash at start (`signal_<h>.signal_<h>`), stored under_investigation |
| openml.org-0961cb8 (transitive) | synth.obf-rename_locals | crash at start (`from server_<h>.extensions`), stored under_investigation |
| openml.org-0961cb8 (transitive) | synth.obf-alias_imports | `datetime_<h>.datetime_<h>.now()` in a user-seeding function the PoC run never reached: admitted affected, a latent broken program |

The other 4 differences are plagiarism-detection's `.obf-rename_locals` twins:
the old pass also renamed a `for p in ...` and a `for _ in ...` in functions
where `p` / `_` were not collected (they were locals elsewhere). Both outputs
are correct programs; the new one renames only the collected bindings.
Rebuilding plagiarism-detection and openml.org with `--reuse-app` replaces all ten
(and a rebuild of the other seeds would give their rename_locals twins without
parameter renames).

## See also
- [[vdyn-flow]] - the runnable probe the build rule reads ([O] in its diagram)
- [[mutations]] - the parents the twins are made from
