---
title: VCNP mutation (vulnerable_code_not_present): the CVE's fix applied to the installed library
type: concept
status: draft
sources: [../../handoff/2026-10-12-mutation-transforms.md, ../../datasets/paper10-direct/ply-cve-2025-56005/synth/code/app.py]
updated: 2026-10-15
updated_by: claude
---

**Question:** is the vulnerable code in the installed package? The VCNP mutant changes only the
**installed copy** of the library in its image: the CVE's fix is applied to it (or an LLM-written fix
when there is none), the app and the pinned version stay the same. Part of [[mutations]].

**Status (2026-10-15):** the patch flow below is the current design. Its two open questions are
**decided for now, as a test** (Jawed, 2026-10-15): see "Decision for now". Nothing is built.
Everything after "History" is the earlier strip design, kept for its findings (what the fixes
change, what the verifier reads).

## Why this is VCNP and not `fixed` (decided 2026-10-12, Jawed)
`fixed` is a statement about a **version**: the product ships a release that contains the fix. The
mutant still ships an affected version (the manifest and `pip list` say `ply==3.11`), so a
version-based scanner says affected; only a tool that looks at the installed code sees that the
vulnerable code is absent. That is CISA's "included, but the vulnerable code is not present"
("configured or built to exclude it"). Red Hat's CSAF VEX for the ply CVE uses
`vulnerable_code_not_present` for 31 products (their reasons are not stated; not verified).

A **backport** (applying the fix's diff to the affected version) is not counted: only removal is.
*Superseded 2026-10-14 afternoon (Jawed with Cathrine, #16): a backport counts. See "The patch flow" below.*

## The patch flow (current, 2026-10-14; supersedes the hand-written strip of D9a/D9b)
Agreed in person (Jawed, Cathrine; written down on #16, comment 6164564549). **VCNP is a patch inside the
installed library, version unchanged; IMAE is a check in the app.** The location decides.
1. Take the CVE's fix: the commit, else the PR, else the diff between releases (`gather_fix`, #29).
2. An LLM checks that the patch really fixes this CVE's vulnerable code; if not, the LLM writes the fix.
3. Apply it to the installed library, in a second image for the mutant (D8; the image steps are in
   "How the strip is made" in the history below).
4. Check in that image: the library imports; the benign request gets the parent's answer; the PoC has
   no effect.
5. The sample records where the fix came from (upstream or LLM), with model and prompt.

## Decision for now: a test (Jawed, 2026-10-15)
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

**`fq_call` stays present.** No upstream fix of the paper seeds removes the function the app calls:
each changes the code under it (pyyaml: three `FullConstructor` registrations under `yaml.load`;
banks, giskard-agents, ai-prompter: the sandboxed environment inside the render call; pyjwt: a
scheme check inside `PyJWKClient`; utcp-cli: quoting inside the call; monai: `pickle_operations`).
So the VCNP mutant's app is the parent's app, unchanged, and still calls `fq_call`. That is the
point: a tool that reads only the app and the manifest still says affected. V_spec therefore checks
that the patch is applied to the installed files (hash), not that `fq_call` is absent.

**Options not chosen (kept for the review of the test):**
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
