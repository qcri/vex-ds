---
title: VCNP mutation (vulnerable_code_not_present): the functions the fix changes become dummies in the installed library, names and app unchanged
type: concept
status: draft
sources: [../decisions/2026-11-17-vcnp-check-only-fix.md, ../decisions/2026-10-25-vcnp-vulnerable-functions.md, ../sources/2026-10-21-vcnp-target-test.md, ../../handoff/2026-10-12-mutation-transforms.md, ../../datasets/paper10-direct/ply-cve-2025-56005/synth/code/app.py, ../../src/vexds/build/mutate.py, ../../datasets/paper10-direct/spec/seeds/]
updated: 2026-12-03
updated_by: claude (vex-ds-v4-0b)
---

**Question:** is the vulnerable code in the installed package? The VCNP mutant changes only the
**installed copy** of the library in its image: the functions the CVE's fix changes become dummies
that raise; their names, the app, the pinned version and the manifest stay the same. Part of
[[mutations]].

**Status (2026-10-25): built and wired, in PR #57.** Target: the seed's `vulnerable_functions`
([[2026-10-25-vcnp-vulnerable-functions]], Jawed, option (b) of #62); since 2026-11-18 an empty list
refuses VCNP, with no fallback to fq_call's own def (below). The dummy is
in place, with no rename (2026-10-22, next section), and its body is the feature-off raise shared
with the dead guard and CNP ([[2026-10-21-feature-off-expected-error]]).
- **Form:** `dummy_function` is `status: built`. Direct seeds only for now.

## Current: the functions the fix changes (Jawed, 2026-10-25)
The seed lists them (`cve.location.vulnerable_functions`, file inside site-packages + qualname); each
body becomes the raise, so the bug is gone through every entry point. pyyaml: the three
`FullConstructor` constructors 5.4 makes unreachable; utcp-cli: `_substitute_utcp_args`; monai:
`pickle_operations`. Without an upstream fix the seed names the def holding the dangerous line (snorkel:
`BaseLabeler.load`; terminal-controller: `run_command`, below fq_call; Mohannad, #57);
a flaw in a setting (jinja2: banks, ai-prompter, giskard-agents) gets no VCNP sample. Record `{fq_call, dummies: [{file, function, door}]}`;
V_spec checks every dummy, that the app still calls fq_call, and that the manifest still declares L
(`spec.manifest_mentions`, as for CNP; #180, 2026-12-03). A harmless request need not reach
dummies deeper than the app's call, but must then raise nothing. Details, the per-seed table and
what is open: [[2026-10-25-vcnp-vulnerable-functions]].

**A fix that only adds a check (Jawed, 2026-11-17, P10, #136):** the vulnerable functions are the
library functions where the harmful operation runs ([[mutations]] rule 4, reworded). Usually that
is what the fix changes; when the fix only adds a check in front of it, in another function, it is
the function the check protects. pyjwt 2.13.0 only adds an http(s) scheme check to
`PyJWKClient.__init__`; the harmful `urlopen(self.uri)` stays in `fetch_data`. With `__init__` as
the dummy, `fetch_data` -> `urlopen` stayed installed but unreachable, which reads as VCNIEP (NAT
3.0.0 said VCNIEP on all 6 pyjwt pairs). Both pyjwt seeds now name `PyJWKClient.fetch_data`, a
dummy deeper than the app's call (not the door): [[2026-11-17-vcnp-check-only-fix]].

**No fallback to fq_call's def (P7, #133 / #136; #138 review, 2026-11-18).** VCNP needs
`vulnerable_functions`: an empty list refuses `dummy_function` ("needs vulnerable_functions: the
functions the fix changes, or for a CVE with no upstream fix the def that holds the dangerous line",
in metrics.json; `mutate._apply_dummy_function`, and `vcnp_dummy.dummy_targets` refuses an empty
list too). History: #138's first version (2026-11-17) kept the fallback to fq_call's own def for a
seed with no `library.fixed_version` and refused it only with one. Mohannad's #138 review asked to
drop it, and Jawed decided so (2026-11-18): no seed that builds VCNP used it. snorkel and
terminal-controller (direct and transitive) list their def (`BaseLabeler.load`, `run_command`); the
seeds with an empty list skip VCNP in their mutation.yaml (banks, the 4 pyarrow real-world seeds:
cirrocumulus, dtale, featurebyte, openml.org) or have no admitted parent (numexpr-cve-2023-39631,
pyyaml-cve-2017-18342); and a seed with no fixed version can still have a known fix
(templated_dictionary, linuxfabrik-lib). The test fixtures in `tests/fixtures/seeds/` that build VCNP
(the pyyaml ones: HTTP, CLI, transitive) list `yaml/__init__.py: load`, what the fallback stubbed
(with `upstream_fix: "5.4"`, below);
ply's and banks's legacy fixtures declare VCNP but no test builds it.

Why the fallback was wrong: 8 synthetic seeds had a VCNP sample built on it; checked by hand against
their release diffs, 3 stubbed a function the fix does not change, so the fixed code stayed installed:

| Seed | Stub on the fallback | What the fix changes (now in the seed) |
|---|---|---|
| owlmixin 1.2.0 -> 2.0.0 | `load_yaml` | `owlmixin/util.py`: `load_yaml`, `load_yamlf` |
| copier 9.9.0 -> 9.9.1 | `run_copy` | `copier/_main.py`: `Worker._render_file`, `Worker._render_folder`, `Worker._render_symlink` (below) |
| templated_dictionary 1.2 -> upstream `bcd90f0daf` | `TemplatedDictionary.__init__` | `templated_dictionary/__init__.py`: `TemplatedDictionary.__render_string` |

copier's fix only adds a `ForbiddenPathError` check in `Worker._render_template`'s loop, in front of
the writes, which happen in `_render_file`, `_render_folder` and `_render_symlink` (only
`_render_template` calls them). For a fix that adds a check before the harmful operation in another
function, the vulnerable functions are the ones the check protects (the rule pyjwt's `fetch_data`
follows, #144; #138 review, 2026-11-18); #138's first version listed `_render_template` itself.

The other 5 (dulwich, flask-reuploaded, linuxfabrik-lib, redshift-connector, transmute-core) list
fq_call's def explicitly: it is what their fix changes. templated_dictionary and linuxfabrik-lib keep
no `fixed_version` (#120 review: the fix is not on PyPI / 5.0.0 drops the string form the app calls),
so the 2026-11-17 rule would not have caught them; with no fallback, every list is required.

**The list's source is recorded: `library.upstream_fix` (#138 review, 2026-11-18).** Until then
where a list came from was only in the seed's YAML comments. Mohannad suggested a field in the #138
review and Jawed decided it (2026-11-18): the release or commit whose diff names the functions
(copier `9.9.1`, owlmixin `2.0.0`, pyyaml `5.4`, linuxfabrik-lib `5.0.0`, templated_dictionary
`commit bcd90f0daf`), or `none` with no upstream fix (snorkel, terminal-controller: the def that
holds the dangerous line). A non-empty list without it fails to load. `fixed_version` could not
serve: it is a release the fixed image builds from, and templated_dictionary and linuxfabrik-lib
have none. Field details: [[2026-10-25-vcnp-vulnerable-functions]], "What the seed says".

## Transitive seeds (2026-10-29)

Until 2026-10-29 VCNP was built for direct seeds only, and every transitive build skipped it
silently (`apply_mutation_transitive` refused `dummy_function`; the loop read the installed
library for direct seeds only; and the gate's V_spec counted calls to fq_call in app.py, which in a
transitive seed calls the wrapper M). It is now the same mutation for both topologies:

```
 app.py (P) -- reach_via --> M (wrapper) -- fq_call --> L (installed library)
 unchanged                   unchanged                  vulnerable functions -> dummies
```

- V_spec: the dummies are in L, and **M** still calls fq_call (`spec_source`).
- V_stat: expects the path, as for a direct seed (the call is still reached).
- V_dyn: the attack reaches a dummy's raise; the harmless run raises nothing but it.

The transitive seeds take their direct twin's `vulnerable_functions` (same library version): pyjwt,
snorkel, terminal-controller, utcp-cli, and monai with its corrected sink (`pickle_operations`). The
jinja2 seeds (banks, ai-prompter, giskard) have no VCNP, as on the direct side. pyyaml is left
out until its fixture uses the CVE's FullLoader path (its M calls `yaml.load(..., Loader=yaml.Loader)`).
First end-to-end result: the pyyaml transitive fixture, with a `--benign`-aware PoC, admitted its
parent and 3/3 mutants (VCNP, VCNIEP, VCCA), 4/4 obfuscations.

## The dummy in place, no rename (Jawed, 2026-10-22; target replaced 2026-10-25)
fq_call's def in the installed library **keeps its name**; only its body becomes the feature-off raise
(`raise NotImplementedError("feature disabled")`; for a class, its `__init__`). Nothing else changes:
the app is the parent's, byte for byte, and every caller, the app and the library's own (`full_load`
-> `load`), reaches the dummy. The version and the manifest stay. Code: `vcnp_dummy.dummy_in_place`,
record `in_place_record` (`new` = `old`, `new_fq_call` = `fq_call`; since 2026-10-25
`vcnp_record`, `{fq_call, dummies}`).
- **V_spec:** the library check only: the def is still defined and is a dummy, and the app still calls
  fq_call (`verify.vcnp._in_place_applied`). The app-side "fq_call absent" check does not apply.
- **V_stat:** expects the alert: the app is unchanged, so every analyzer of the app (CodeQL too) still
  finds the call; the change is in the library, which V_stat does not read.
- **V_dyn:** the feature-off probes, as for the dead guard and CNP; the raise is found in the library
  through `harness.json` (`vcnp`).
- **Why no rename:** a renamed call (`yaml.full_load_v2`) is a name the pinned release does not have, a
  mark a tool could learn (Cathrine, #57 review, point 3); and a renamed method that implemented an
  abstract one left its class uninstantiable (utcp-cli's `call_tool`). The tools get the modified
  library (Jawed): that is where a VCNP sample's evidence is.
- **What it assumes:** the seed's fq_call is the vulnerable code (the seed's hypothesis). Where the bug
  lives in several functions (pyyaml's `load_all` and the constructor, #57 review, point 2), that is a
  question for the seed's fq_call, asked back to Cathrine. Answered 2026-10-25: the seed names the
  functions the fix changes ([[2026-10-25-vcnp-vulnerable-functions]]).

## Replaced 2026-10-22: the renamed dummy on fq_call (Jawed, 2026-10-21)
1. **Target: the seed's `fq_call`**, resolved in the installed library (`resolve_fq_call`: import
   `cve.location.module`, follow fq_call's last one or two parts, unwrap decorators). An inherited
   method resolves to the base class's def (snorkel `LabelModel.load` -> `BaseLabeler.load`). When
   fq_call is a class (pyjwt `PyJWKClient`), the dummy goes on its `__init__` and the class is renamed.
   No fix diff is needed, so the seeds with no fix (snorkel, terminal-controller) are covered.
2. **The def's body becomes the feature-off raise**, `raise NotImplementedError("feature disabled")`
   (`verify/feature_off.py`), the same line as the dead guard's and CNP's `else:`. It is neutral: no
   class or message names the mutation. (Until 2026-10-21: a local `VexdsVcnpRemoved(<base>)` raised
   with `VEXDS-VCNP: vulnerable code removed`.)
3. **The def is renamed** to a neutral name, `<name>_v2` (`verify/vcnp.py` `RENAME_SUFFIX`; option b,
   so the app does not announce the label; the old -> new mapping is recorded in the sample). The
   library's own references follow: same-file calls (scope-aware: a parameter or local that shadows
   the name is kept), `self.`/`cls.`/`<Class>.` for a method, `__all__`, and `from <module> import
   <name>` in the package's other files (pyjwt's `jwt/__init__.py` re-export; monai's 5 internal calls).
   The old name no longer exists in the library.
4. **The app is rewritten to call the new name** (`rename_app_calls`), through V_spec's own call
   matcher, so the rewrite and the check cannot disagree. One call per paper app
   (`yaml.full_load(` -> `yaml.full_load_v2(`).
5. **V_spec: the library first, then the app** (`renamed_dummy_applied`): old name gone, new def
   present, its body a dummy; then no call to fq_call left in the app and at least one call to the new
   name. The app-only check that already exists ("absence of fq_call") then passes too.
6. **What it means, and what it does not.** Where fq_call holds the dangerous line (snorkel, monai) the
   vulnerable code is removed. Where fq_call is a door to code below it (pyyaml, utcp-cli,
   terminal-controller, pyjwt) or the flaw is a jinja2 setting (banks, ai-prompter, giskard-agents),
   the dummy closes the door the app uses; the code below stays in the library. The app's feature is
   gone: every request to it errors (run 1 and 2 of the target test). So the feature-off probes
   decide, as for the dead guard and CNP:
   - `feature_off_reached` (PoC run): the dummy's raise line ran;
   - `feature_off_handled` (harmless run): it ran, and every unhandled error was raised at it.

   `benign_handled` and `benign_answer` are recorded only.
7. Result on the 4 seeds with a parent (target test, run 2): **all admitted**, PoC stopped, dummy
   reached.

### Fixed after Cathrine's #57 review (2026-10-22, point 7)
- (a) `self.<name>` / `cls.<name>` is renamed only in the target's class and its subclasses in the
  same file; another class's own method of the same name is kept.
- (b) Another file's import is matched by its full module, relative ones resolved (`from . import
  full_load`), and `<module>.full_load` through a module object is renamed; the image check imports
  every changed module (an optional dependency that is missing is tolerated).
- (c) An fq_call bound by assignment (`full_load = _impl`) is refused: the rename would miss the name
  the app calls.
- (d) `library.json` records each file's sha256 (checked when read back); replay installs the files
  where its own image has the package, not at the build image's site-packages path.
- Open: utcp-cli's `call_tool` implements an abstract method of `CommunicationProtocol`; renamed,
  the class cannot be instantiated (Jawed to choose: refuse, or keep the old name raising).
- Open with Cathrine (points 2 and 3): fq_call is not the vulnerable code on the "door" seeds
  (asked back as a question); the `_v2` name (Jawed: tools get the modified library; random names or
  no history per tool).

### How it runs in the build (PR #57, 2026-10-22)
1. **Read the installed library.** `build/run.py` `vcnp_installed` calls `sandbox/docker.py`
   `read_installed`: in the seed's image, it resolves fq_call and copies the `.py` files of its
   top-level package.
2. **Mutate.** `apply_mutation(..., installed=...)` -> `_apply_dummy_function`. The result is the
   rewritten app plus `MutationResult.library_files` (path inside site-packages -> source) and
   `MutationResult.vcnp`, the record `verify.vcnp.VCNP_KEYS`: file, old, new, dummy, fq_call,
   new_fq_call.
3. **Build the mutant image.** `patched_sandbox` -> `ensure_patched_image`: the seed's image, the
   files copied over the installed ones, `import <module>` as a smoke test. A rewrite that breaks
   the import skips the mutant, with the reason.
4. **Verify.** `verify(..., vcnp=...)` writes the record into `harness.json` (`vcnp`). In the
   container:
   - V_spec checks the installed file, then the app, then that the manifest still declares L
     (`verify.vcnp.check_installed`; the manifest is `progstore.build_manifest`'s, #180);
   - V_dyn passes `VEXDS_FEATURE_OFF_DEFS` (file + dummy function) to the runner, which finds the raise
     in that library function. It is named, not searched for, because a body that only raises
     `NotImplementedError` is common in real libraries.
5. **Archive.** The program dir keeps `library/<path>` and `library.json`, for the mutant and for
   each obfuscated copy (`progstore.write_library`). `vexds replay` (`assemble_context`) copies those
   files over the installed library and passes the record.

The 2026-10-18 design below ("Current" until 2026-10-21) is kept: its target rule (the functions
the fix changes) is replaced, the rest stands.

**Status (2026-10-18, replaced 2026-10-21):** the **dummy function** below was the current design, **a test** (Jawed,
2026-10-18, from his supervisor's idea). It replaces the 2026-10-15 test decision (the upstream fix
applied as a patch, else an LLM fix read by hand), which is kept under "History: the patch flow".
**Built, as components (unit-tested; not wired into a build yet):** the transformer
(`build/vcnp_dummy.py`), the V_spec check and the dummy's shape (`verify/vcnp.py`), the two
probes (`verify/probes/vcnp.py`, catalogue entries, registry roles), and the runner's dummy
finder (`verify/dyn.py`). Not built: the mutant's image (the library file rewritten in
site-packages) and the build wiring, which follow #46 step 4 (`vexds build` reading v2). The seed
side, `forms:` in v2 `mutation.yaml`, is on `claude/v2-mutation-forms` (stacked on #45). Everything after "History" is earlier design, kept for its findings (what the
fixes change, what the verifier reads).

## Why this is VCNP and not `fixed` (decided 2026-10-12, Jawed)
`fixed` is a statement about a **version**: the product ships a release that contains the fix. The
mutant still ships an affected version (the manifest and `pip list` say `ply==3.11`), so a
version-based scanner says affected; only a tool that looks at the installed code sees that the
vulnerable code is absent. That is CISA's "included, but the vulnerable code is not present"
("configured or built to exclude it"). Red Hat's CSAF VEX for the ply CVE uses
`vulnerable_code_not_present` for 31 products (their reasons are not stated; not verified).

A **backport** (applying the fix's diff to the affected version) is not counted: only removal is.
*Superseded 2026-10-14 afternoon (Jawed with Cathrine, #16): a backport counts. See "The patch flow" below.*

## Replaced 2026-10-21: the dummy on the fix's functions (a test, Jawed 2026-10-18)
The vulnerable functions are replaced by dummies in the mutant's image. The request still travels
the same path up to them, and the code is gone. That is the line with VCNIEP: there the call is
never reached; here it is reached and the code is not there.

```
 VCNIEP (dead guard):  request -> app --X              the call is never reached
 VCNP   (dummy):       request -> app -> fq_call -> [dummy] raises "VEXDS-VCNP: ..."
                                                     reached, but the code is not there
```

1. **Target: every function the CVE's upstream fix changes.** Read from the advisory-named fix:
   the fix commit, else the PR, else the diff between the affected release and the advisory-named
   fixed release (`gather_fix`). Functions the fix only **adds** are ignored. When the fix changes
   module-level lines instead of a function, the targets are the functions those lines register or
   call (pyyaml 5.4 removes FullConstructor's `python/object/new` and `python/object/apply`
   registrations: targets `construct_python_object_new`, `construct_python_object_apply`). The
   function the fix changes can be an outer one, not the one that calls the dangerous primitive
   (pyjwt's fix adds a scheme check to `PyJWKClient`, not to the inner `urlopen` call): it is the
   fix that names the vulnerable code. *(Replaced for check-only fixes on 2026-11-17: the target is
   the function the check protects, pyjwt's `fetch_data`; [[2026-11-17-vcnp-check-only-fix]].)*
2. **No upstream fix: no VCNP sample for now** (ply, snorkel, terminal-controller), with that reason
   recorded.
3. **The dummy:** the same name and signature; its body is a local class
   `VexdsVcnpRemoved(<base>)` and the raise of it, with the message
   `VEXDS-VCNP: vulnerable code removed`. The class name is what the runner's trace records for an
   unhandled error (it records type names only), and the message is what an app that echoes
   errors shows. The exception type: one the real function already raises
   for bad input (read from its code); else the library's base error class; else `RuntimeError`
   (monai `algo_from_pickle` already raises `ValueError`; a yaml constructor raises
   `ConstructorError`). The library's own error type lets the app's existing `try/except` handle
   it, as it would a bad input. **The base must be a builtin or a name the library file binds at
   top level** (`ConstructorError` in `yaml/constructor.py`), so the dummy needs no import; the
   transformer refuses anything else (2026-10-18, when it was built).
4. **Where the targets live: the seed's v2 `mutation.yaml`** (Jawed, 2026-10-18), written once from
   the fix diff and checked by a person; the build needs no network. Example:
   ```yaml
   forms:                                # v2 mutation.yaml (#46 step 3, claude/v2-mutation-forms)
     vulnerable_code_not_present:
       form: dummy_function
       dummy_targets:                    # from the utcp-cli 1.1.2 fix
         - file: utcp_cli/cli_communication_protocol.py
           function: CliCommunicationProtocol._substitute_utcp_args
           raises: RuntimeError
   ```
   So building VCNP follows #46 steps 3 and 4 (the per-justification block in v2 `mutation.yaml`;
   `vexds build` reading v2).
5. **Two VCNP-only probes**, decisive for VCNP mutants and recorded for every other program, the
   same pattern as CNP's `component_absent` (`registry.JUSTIFICATION_BENIGN_ROLES`):
   - `vcnp_dummy_reached` (the **PoC run**): the coverage trace shows a dummy executed. The
     runner finds the dummies by their shape, so no target list goes into the container. The PoC
     run, not the harmless one: a harmless input may never reach the target (pyyaml's `a: 1` never
     reaches `construct_python_object_new`), while the exploit's path must.
   - `vcnp_handled` (the **harmless run**): the app handled the request, and every unhandled error,
     if any, is the dummy's `VEXDS-VCNP` error. HTTP: an answer, any status. CLI: the process ends
     within the time limit; a non-zero exit is accepted only when it comes from the dummy's error.
   - For VCNP mutants, #42's `benign_handled` and `benign_answer` are **recorded only**; nothing
     changes for other mutants. "Same answer as the parent" is recorded, not required: a dummy on
     the harmless path answers with an error.
6. **V_spec:** in the installed library file, each target function's body is the dummy (AST).
7. **`mutation_profiles.yaml`:** the form `strip` is renamed `dummy_function` (still planned until
   it is wired), `needs: [per_mutant_image, dummy_targets]`.

**`fq_call` stays present as a name.** The app is the parent's app, unchanged, and still calls
`fq_call`; a tool that reads only the app and the manifest still says affected. When the fix
changes `fq_call` itself (pyjwt: `PyJWKClient`; monai: the fix deletes `pickle_operations`), the
app's call reaches the dummy directly.

**Per seed (targets to read from each fix when the seed's `mutation.yaml` is written):**

| Seed | Upstream fix | Target(s) | Note |
|---|---|---|---|
| pyyaml | 5.4 | `construct_python_module`, `construct_python_object`, `construct_python_object_new` (corrected 2026-10-21: `apply` is already UnsafeConstructor-only in 5.3.1) | after #34 (parent on `yaml.full_load`) |
| utcp-cli | 1.1.2 | `CliCommunicationProtocol._substitute_utcp_args` | after #34 (sink in the library) |
| pyjwt | 2.13.0 | `PyJWKClient.__init__` (read 2026-10-21; `fetch_data`'s change in the same commit is another advisory). **2026-11-17: `PyJWKClient.fetch_data`**, the call the fix's check protects ([[2026-11-17-vcnp-check-only-fix]]) | pyjwt stays in the paper set (Jawed, 2026-10-20), its parent waits on the file-read witness (#53) |
| monai | 1.5.1 | `pickle_operations`, the app's own call (#34: the sink moved there on 2026-10-19) | the fix deletes the function, so the dummy replaces the call the app makes; the fixed run reads "not measured" on 1.5.1 |
| banks, giskard-agents | 2.4.2, 0.3.4 | the function(s) that build the Jinja environment | to read from each fix |
| ai-prompter | 0.4.0, accepted as its fix (Jawed, 2026-10-18): no advisory names one, but 0.4.0 stops the PoC (#34 check) | the function(s) that build the Jinja environment | to read from the fix; for VCNP only: the seed's `fixed_version` stays null (advisory-named rule of the fixed run, #42) |
| ply, snorkel, terminal-controller | none | none | no VCNP for now |

**Options not chosen (kept for the review of the test):**
- **The upstream fix applied as a patch** (the 2026-10-15 test, "History: the patch flow"): keeps
  harmless inputs working where the fix does, but needs a check-only-fix rule and, without a fix,
  an LLM fix.
- **An LLM-written fix, read by hand**, for seeds with no fix.
- **A dummy that returns the parent's recorded harmless answer:** the harmless check would then
  pass by construction (circular), and only simple return values can be written as a constant.
- **The innermost function on the PoC path** as the target (the one that calls the dangerous
  primitive): found without a fix, but it can miss the vulnerable code when the fix changes an
  outer function (pyjwt).
- **A dummy that raises our own exception class:** the clearest marker, but an app that catches
  only the library's errors drops the connection without an answer.
- **A marker file written by the dummy** instead of the coverage trace: puts a file write in the
  shipped library.
- **The strip** (history below).

## History: the patch flow (2026-10-14 to 10-15, replaced by the dummy function on 2026-10-18)

### The patch flow (2026-10-14; superseded the hand-written strip of D9a/D9b)
Agreed in person (Jawed, Cathrine; written down on #16, comment 6164564549). **VCNP is a patch inside the
installed library, version unchanged; IMAE is a check in the app.** The location decides.
1. Take the CVE's fix: the commit, else the PR, else the diff between releases (`gather_fix`, #29).
2. An LLM checks that the patch really fixes this CVE's vulnerable code; if not, the LLM writes the fix.
3. Apply it to the installed library, in a second image for the mutant (D8; the image steps are in
   "How the strip is made" in the history below).
4. Check in that image: the library imports; the benign request gets the parent's answer; the PoC has
   no effect.
5. The sample records where the fix came from (upstream or LLM), with model and prompt.

### Decision for now, 2026-10-15 (replaced 2026-10-18)
Jawed decides VCNP himself for now, as a **test**, to be reviewed on its first results (one
upstream-fix seed and one LLM-fix seed). The options not chosen are kept below, so the choice can be
changed.
1. **When the CVE has an upstream fix, use it.** The fix commit, else the PR, else the diff between
   the affected release and the advisory-named fixed release (`gather_fix`), applied to the
   **affected** version in the mutant's image. The mutant does not install the fixed release: a
   different version in the manifest is `fixed`, not VCNP (decided 2026-10-12, above). Seeds:
   banks, giskard-agents, ai-prompter, pyjwt, utcp-cli; pyyaml and monai after #34.
2. **This includes a fix that only adds a check** (pyjwt's scheme check, utcp-cli's quoting): the
   upstream fix is applied, whatever it changes (Q1 below, answered "VCNP" for the test).
3. **When there is no upstream fix, an LLM writes one, and Jawed reads each patch by hand** before
   it is used (ply, snorkel, terminal-controller). The sample records the model, the prompt and
   that the patch was read by hand. This answers Q3 with option (c) without the second payload.

**`fq_call` stays present (2026-10-15 reading, for the patch flow).** No upstream fix of the paper seeds removes the function the app calls:
each changes the code under it (pyyaml: three `FullConstructor` registrations under `yaml.load`;
banks, giskard-agents, ai-prompter: the sandboxed environment inside the render call; pyjwt: a
scheme check inside `PyJWKClient`; utcp-cli: quoting inside the call; monai: `pickle_operations`).
So the VCNP mutant's app is the parent's app, unchanged, and still calls `fq_call`. That is the
point: a tool that reads only the app and the manifest still says affected. V_spec therefore checks
that the patch is applied to the installed files (hash), not that `fq_call` is absent.

**Options not chosen in the 2026-10-15 test:**
- Q1, a fix that only adds a check: **no VCNP sample** (the vulnerable code is still there, only
  guarded; and a check is IMAE's form, but IMAE is a check in the app).
- Q3, accepting an LLM-written fix: (a) **the PoC only** no longer fires (cheap, but misses a fix
  that blocks only the PoC's payload, e.g. ply refusing `*.pkl` while `pickle.load` stays reachable
  with another file name); (b) **the PoC plus a second, different payload** for the same weakness;
  (c) (b) plus a person reading each patch.
- The strip (history below), for fixes that only delete code.

**Answered (Jawed, 2026-10-14):** Cathrine's Q2: the patch flow covers deletion-only fixes (one
mechanism; the strip engine is not built). Q4: seeds with no upstream fix (ply, snorkel,
terminal-controller) get an LLM-written fix, recorded as such.
**Asked of Mohannad on #16 (2026-10-14); decided for now by Jawed as a test (2026-10-15, above):**
Q1, a library fix that only adds a check (pyjwt, utcp-cli): VCNP (any library patch) or no sample.
*Answered for the dummy function by Jawed, 2026-11-17 (P10, #136): VCNP, with the dummy on the
function the check protects (pyjwt: `fetch_data`), not on the function holding the check
([[2026-11-17-vcnp-check-only-fix]]; to confirm with Mohannad and Cathrine).*
Q3, how to check an LLM-written fix: an LLM that saw the PoC can write a
fix that blocks only that payload, so: the PoC only, the PoC plus a second payload for the same
weakness, or that plus a person reading each LLM fix. No recommendation from us.

**What stays from the strip design (history below):** the second image (D8), the app unchanged, V_stat over app + library, the
benign answer = the parent's plus a smoke test, the sample keeps the diff and hashes (D9c).
**What changes:** the content of the patch (the fix, not a strip spec); V_spec checks that the patch
is applied (file hash), not that names are absent; coverage goes from 1 paper seed (ply) to up to 8
(banks, giskard-agents, ai-prompter upstream; ply, snorkel, terminal-controller by LLM; pyyaml and
monai after #34). Built after Q1/Q3; meanwhile the VCCA probe (built) and the CNP image.

## History: the strip design (2026-10-12 to 10-14 morning, superseded)

### The transformation (T1: strip the definition and every reference)
Cathrine's technique ([[literal-vcnp-stripped-library]]): remove the vulnerable function(s) **and**
every statement that refers to them; removing the definitions alone breaks the import. Applied as one
layer on the per-CVE image; then three checks in that image: the library imports, a benign request
works, the PoC stops.

ply 3.11 (`ply/yacc.py`), the paper seed where it works:
```diff
-    def read_pickle(self, filename):
-        ...
-        in_f = open(filename, 'rb')
-        tabversion = pickle.load(in_f)          # the vulnerable unpickling
-        ...
-        return signature
 ...
         lr = LRTable()
-        if picklefile:
-            read_signature = lr.read_pickle(picklefile)
-        else:
-            read_signature = lr.read_table(tabmodule)
+        read_signature = lr.read_table(tabmodule)
```
`yacc()` falls back to building its tables from the grammar; the uploaded pickle is never loaded.
(The dispatch branch is rewritten, not deleted, or `read_signature` is unbound.)

### What to strip: not `fq_call`
`fq_call` names the function the app calls; the vulnerable code sits below it (ply: `yacc.yacc` ->
`LRTable.read_pickle`; pyyaml: `yaml.load` -> three `FullConstructor` registrations; monai:
`pickle_operations`). Stripping `fq_call` removes the feature the app uses. Two automatic sources
(agreed 2026-10-12, to explore):
1. **The PoC's call stack** (dynamic): when the PoC fires, the library function that calls the
   dangerous primitive (`pickle.load`, `os.system`, `eval`) on the PoC's path, starting from `fq_call`:
   `do_POST -> yacc.yacc -> LRTable.read_pickle -> pickle.load` gives `read_pickle`.
2. **What the fix removes** (static): if the CVE's fix deletes code, that is the target (monai 1.5.1
   deletes `pickle_operations`; pyyaml 5.4 deletes three registrations). If the fix only adds or
   replaces code, there is nothing to strip.
The stack first, the fix diff as a cross-check; the chosen target is recorded in the sample.

### Evidence the verifier checks
- the manifest and `pip list` show an affected version;
- the stripped names are absent from the installed files (AST of `site-packages/<lib>`);
- the library imports, a benign request gets a normal answer, the PoC has no effect.
The sample must carry the stripped library (or the strip diff): a tool that reads only the app and the
manifest cannot see the change, which is the point.

### Paper seeds (read from the real releases, not run)
| Seed | Result | Why |
|---|---|---|
| ply | ✓ | `read_pickle` is a separate unit; no fixed release exists |
| pyyaml | ◐ | the fix's removal half (three `FullConstructor` registrations) stops the CVE's FullLoader path; today's parent uses `yaml.Loader` + `python/object/apply`, which still fires, so the parent must be rebuilt on FullLoader first |
| monai | ◐ | strip `pickle_operations` (what 1.5.1 deletes); today's app calls `algo_from_pickle`, which belongs to CVE-2026-100846: the seed's sink must move to `pickle_operations` (#34) |
| snorkel | ✗ | the vulnerable code is `LabelModel.load`, the public method the app calls; no fix |
| terminal-controller | ✗ | the vulnerable code is `execute_command`, the tool the app calls; no fix |
| banks, giskard-agents, ai-prompter | ✗ | the vulnerable unit is the unsandboxed `jinja2.Environment` every render uses; deleting it breaks import; the fix replaces it (a backport) |
| pyjwt | ✗ | the 2.13.0 fix adds a scheme check; nothing to remove |
| utcp-cli | ✗ | the 1.1.2 fix adds quoting; nothing to remove (and the parent never calls the library) |

### Techniques tried before choosing T1 (2026-10-12)
T2 remove only the registration: equals the fix (pyyaml) or leaves the code present, which is VCNIEP
(ply, terminal-controller). T3 delete a submodule: breaks `import` in every library checked. T4 an
optional extra not installed: no library keeps the vulnerable code in an extra. T5 a build variant or
flag: none (libyaml's C extension has no constructor code; monai's `USE_META_DICT` is a runtime flag).
T6 an in-range release without the code: only utcp-cli 1.0.0-1.0.2, with a different API. Table 2 on
[[mutations]]; the per-library evidence (file:line, fix commits) is in the mutation-transforms handoff.

### To do
- [ ] Strip-target search from the PoC's call stack (V_dyn trace at effect time; links to the F5
      "targeted function on the stack" note on `claude/code-pass`).
- [ ] Cross-check against the fix diff when a fixed release exists.
- [ ] The strip layer: T1 as a script run in the image (`defs + refs`), then the three checks.
- [ ] Ship the strip diff with the sample; decide how V_spec / V_stat read the library.
- [ ] Docker-verify ply first (fires on the parent, stops on the mutant, benign works).
- [ ] pyyaml and monai after #34.

### How the strip is made, end to end (D9, 2026-10-14)
VCNP has one form now, the strip (the swap is retired; T2-T6 were dropped 2026-10-12). The app is the
parent's, byte for byte: SYNTH writes only the parent, and the mutant still calls `fq_call`
(`yacc.yacc(picklefile=...)`). Only the installed library changes.

```
1. PARENT (as today): SYNTH app.py + poc.py -> admitted -> benign run -> fixed run
2. MODIFIED LIBRARY: a container of the per-CVE image runs `python -m vexds.build.strip` with the
   seed's `strip:` block:
   reads the INSTALLED file (site-packages/ply/yacc.py), applies the spec as an AST edit,
   writes the new file + the diff + sha256 before/after to a mounted folder
3. MUTANT IMAGE: FROM <per-CVE image>; COPY the new file over the installed one;
   RUN import the library + check the spec's names are absent. Tag = per-CVE tag + spec hash (cached)
4. VERIFY (app unchanged) inside a container of THAT image:
   V_spec: reads the installed file -> the spec's names absent, version unchanged
   V_stat: CodeQL over the app AND the installed library -> no path to the removed code
   V_dyn : exploit run -> no effect; benign run -> the parent's answer; library reach -> the sink ran
5. STORE in mut-vcnp_strip/: code/app.py (the parent's), library/<file> (modified),
   library/strip.diff, library/strip-spec.yaml; sample.json `library_patch` {spec, file,
   sha256 before/after, image tag}; shared/requirements.lock still pins the vulnerable version
```
The verifier is told by the mutation result's `library_patch`: `gate.verify` runs in the mutant image
(the "other image" machinery of `gate.fixed_run`), and V_spec / V_stat get the patched file's path.
`harness.json` keeps the patch so `vexds replay` rebuilds the image.

**Decided (Jawed, 2026-10-14):**
- D8: built on `claude/code-pass`.
- **V_spec reads the modified library**, not the app (today's VCNP branch, `verify/spec.py:687-713`,
  reads the app and expects the call or its `picklefile=` gone, so it would reject a correct strip
  mutant).
- **V_stat (b): CodeQL over the app and the installed library.** An app-level analyser (or an SBOM
  tool) still sees `yacc.yacc(picklefile=...)` and says affected; that is why these samples matter.
- **Functionality is tested per seed:** the benign answer must equal the parent's (decisive for
  strip mutants, since the app is unchanged), plus a small library smoke test from the spec (ply:
  build a parser for a tiny grammar and parse one line); the result is recorded per seed.

**Where the spec lives (D9b, Jawed 2026-10-14): in the seed's own mutation file** (v2 `mutation.yaml`,
one of the four seed files; v1 the `mutations:` list), not in `mutation_profiles.yaml` (that file is per
CWE profile and says which forms apply; what to remove is per library version and CVE) and not in a
separate `resources/strip/` file (reuse across seeds sharing a CVE, e.g. paper10 and paper10-direct, is
not worth a second place to look; the block is repeated):
```yaml
- id: vcnp_strip
  target_justification: vulnerable_code_not_present
  form: strip
  strip:
    file: ply/yacc.py                      # inside site-packages
    remove_defs: [LRTable.read_pickle]     # the function that calls pickle.load
    replace:
      - in: yacc                           # inside the yacc() function
        old: |
          if picklefile:
              read_signature = lr.read_pickle(picklefile)
          else:
              read_signature = lr.read_table(tabmodule)
        new: |
          read_signature = lr.read_table(tabmodule)
    must_be_absent: [read_pickle, pickle.load]
    smoke: build a parser for a tiny grammar and parse one line
```
ply then builds its tables from the grammar (its normal path without a pickle); the app still passes
`picklefile=` and keeps working.

**Generic engine, per-CVE content.** The edit is always the same three operations (delete these defs,
rewrite these branches, check these names are gone), so one program (`build/strip.py`) applies any
spec. What is specific is which defs and branches.

**Who writes the spec (D9a, Jawed 2026-10-14): by hand now** (ply first, which also fixes the format).
**Later, recommended: the harvester's LLM proposes it** (to propose to Cathrine on #16): it already
fetches each CVE's fix (#29) and has a model; it reads the fix diff and proposes a `strip` block or
says "not strippable" (the fix replaces code: banks, giskard-agents, ai-prompter, PyJWT, utcp-cli).
The proposal is kept only if running it passes (library imports, exploit no effect, benign answer =
the parent's, smoke test), with provenance `by: llm, verified: true`, as the verified recipe of
decision 20. Expect mostly honest "not strippable": of the 10 paper seeds only ply is today.
Another automatic route considered: library functions run by the exploit but not by the benign run
(coverage) ∩ the fix diff; not reliable for ply, whose benign request also passes `picklefile=`.

Still to confirm (recommended): D9c the sample keeps **the spec, the diff and the hash** (as in step
5) · D9d **ply now**, PyYAML once its parent uses FullLoader (#34), monai if re-keyed · the order:
**the VCCA probe first** (it feeds VCCA and IMAE on 7 seeds), then the strip (1 seed).

## See also
- [[mutations]] - shared rules and the summary tables
- [[mutation-cnp]] - the other image-level justification
- [[literal-vcnp-stripped-library]] - Cathrine's PyYAML experiment
