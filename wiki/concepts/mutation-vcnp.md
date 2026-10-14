---
title: VCNP mutation (vulnerable_code_not_present): the vulnerable code stripped from the installed library
type: concept
status: draft
sources: [../../handoff/2026-10-12-mutation-transforms.md, ../../datasets/paper10-direct/ply-cve-2025-56005/synth/code/app.py]
updated: 2026-10-14
updated_by: claude
---

**Question:** is the vulnerable code in the installed package? The VCNP mutant changes only the
**installed copy** of the library in its image: the vulnerable code is removed (technique T1, strip),
the app and the pinned version stay the same. Part of [[mutations]].

## Why this is VCNP and not `fixed` (decided 2026-10-12, Jawed)
`fixed` is a statement about a **version**: the product ships a release that contains the fix. The
mutant still ships an affected version (the manifest and `pip list` say `ply==3.11`), so a
version-based scanner says affected; only a tool that looks at the installed code sees that the
vulnerable code is absent. That is CISA's "included, but the vulnerable code is not present"
("configured or built to exclude it"). Red Hat's CSAF VEX for the ply CVE uses
`vulnerable_code_not_present` for 31 products (their reasons are not stated; not verified).

A **backport** (applying the fix's diff to the affected version) is not counted: only removal is.

## The transformation (T1: strip the definition and every reference)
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

## What to strip: not `fq_call`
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

## Evidence the verifier checks
- the manifest and `pip list` show an affected version;
- the stripped names are absent from the installed files (AST of `site-packages/<lib>`);
- the library imports, a benign request gets a normal answer, the PoC has no effect.
The sample must carry the stripped library (or the strip diff): a tool that reads only the app and the
manifest cannot see the change, which is the point.

## Paper seeds (read from the real releases, not run)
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

## Techniques tried before choosing T1 (2026-10-12)
T2 remove only the registration: equals the fix (pyyaml) or leaves the code present, which is VCNIEP
(ply, terminal-controller). T3 delete a submodule: breaks `import` in every library checked. T4 an
optional extra not installed: no library keeps the vulnerable code in an extra. T5 a build variant or
flag: none (libyaml's C extension has no constructor code; monai's `USE_META_DICT` is a runtime flag).
T6 an in-range release without the code: only utcp-cli 1.0.0-1.0.2, with a different API. Table 2 on
[[mutations]]; the per-library evidence (file:line, fix commits) is in the mutation-transforms handoff.

## To do
- [ ] Strip-target search from the PoC's call stack (V_dyn trace at effect time; links to the F5
      "targeted function on the stack" note on `claude/code-pass`).
- [ ] Cross-check against the fix diff when a fixed release exists.
- [ ] The strip layer: T1 as a script run in the image (`defs + refs`), then the three checks.
- [ ] Ship the strip diff with the sample; decide how V_spec / V_stat read the library.
- [ ] Docker-verify ply first (fires on the parent, stops on the mutant, benign works).
- [ ] pyyaml and monai after #34.

## How the strip is made (D9, explained 2026-10-14; sub-decisions open)
1. **A strip spec** names what to remove from the installed library: the file, the defs to delete, the
   branches to replace, and the names that must then be absent. ply 3.11 / CVE-2025-56005: remove
   `LRTable.read_pickle`; in `yacc()`, replace the `if picklefile:` branch by
   `read_signature = lr.read_table(tabmodule)`; `read_pickle` and `pickle.load` must be absent. The
   app still passes `picklefile=` and keeps working.
2. **A second image** (D8, on `claude/code-pass`, as `gate.fixed_run`): the per-CVE image plus one layer
   that applies the spec as an AST edit to site-packages and imports the library.
3. **Evidence:** version unchanged; the absent names checked in the installed file (V_spec); exploit
   run: no effect; benign run: the parent's answer; the library still imports.
4. **The sample keeps** the spec, the diff and the hash of the modified file.

Open: D9a who writes the spec (**by hand now**, derived from fix diff ∩ exploit coverage later) ·
D9b where it lives (**`resources/strip/<lib>-<version>-<CVE>.yaml`**, or the seed's mutation entry) ·
D9c what the sample keeps (**spec + diff + hash**) · D9d seeds (**ply now**, PyYAML after #34).

## See also
- [[mutations]] - shared rules and the summary tables
- [[mutation-cnp]] - the other image-level justification
- [[literal-vcnp-stripped-library]] - Cathrine's PyYAML experiment
