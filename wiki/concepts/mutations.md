---
title: Mutations: how a not_affected sample is made for each VEX justification
type: concept
status: draft
sources: [../../handoff/2026-10-12-mutation-transforms.md, ../../src/vexds/build/mutate.py, ../../src/vexds/verify/spec.py, ../../datasets/paper10-direct/, ../../src/vexds/build/strip_comments.py, ../../src/vexds/build/run.py]
updated: 2026-11-19
updated_by: claude (vex-ds-v4-53)
---

A mutation turns an **affected** program (the SYNTH parent, which the PoC exploits) into a
**not_affected** one that is a faithful instance of one CISA justification. This page holds the rules
shared by all five, the order of the work, and the two summary tables. Each justification has its own
page: [[mutation-cnp]], [[mutation-vcnp]], [[mutation-vcniep]], [[mutation-vcca]], [[mutation-imae]].
The meaning of each justification is Cathrine's definitions page,
[[2026-10-11-justification-definitions]] (on `claude/mutation-profiles`), agreed on issue #16.

## Current state (2026-10-22, PR #57 after Cathrine's review)
| Mutation | Status | Page |
|---|---|---|
| CNP | **Built**: uninstalled from the mutant's image (separate env for our tools), manifest kept, every import from the uninstalled package guarded (`utcp_cli.*`, not only the sink's module) and every statement using it, a whole compound statement when its header uses it; the absent path raises the feature-off error (2026-10-21, was `_UNSET`); evidence `component_absent` + `feature_off_*` | [[mutation-cnp]] |
| VCNP | **Built (PR #57):** in the installed library, the functions the CVE's fix changes (the seed's `vulnerable_functions`; none refuses VCNP, no fallback to fq_call's def since 2026-11-18) keep their names and their bodies become the feature-off raise; the app is the parent's, unchanged; version and manifest unchanged; V_spec checks the library; decided by `feature_off_*`, a harmless request need not reach dummies deeper than the app's call (Jawed 2026-10-25, option (b) of #62; no rename since 2026-10-22). Direct seeds only for now | [[mutation-vcnp]] |
| VCNIEP | Dead guard **built**; its `else:` raises the feature-off error, checked by where it was raised (2026-10-21, [[2026-10-21-feature-off-expected-error]]); a sink in a compound statement's header guards the whole statement, and a site left outside a guard refuses the mutant (2026-10-22). Dead function deferred | [[mutation-vcniep]] |
| VCCA | **Built**: the constant is the value the parent's harmless request delivered to the sink (probe `benign_sink_args`), and the sink must still run; file-path sinks get the harmless run's file shipped with the app (D6). Since 2026-10-22: taint anywhere in a keyword value is replaced, a dict/list/tuple of constants passes V_spec, and a mutant identical to its parent is refused | [[mutation-vcca]] |
| IMAE | **Open on #16**: a one-value allowlist overlaps VCCA. Nothing built | [[mutation-imae]] |

Deferred (Jawed, 2026-10-22): the `paper10` transitive seeds still use the old sinks (monai on
`algo_from_pickle`, another GHSA; pyyaml on `yaml.load`); they are updated with the transitive work.

Open on #16, for Mohannad: what IMAE's check is. VCNP is decided by Jawed, as a test: the dummy
function (2026-10-18), with the options not chosen kept on [[mutation-vcnp]]; of the two VCNP questions
asked on #16, how to accept an LLM-written fix no longer arises; a fix that only adds a check is
answered by rule 4 since 2026-11-17 ([[2026-11-17-vcnp-check-only-fix]]). The discussion: #16 (replies from 2026-10-12, starting
https://github.com/qcri/vex-ds/issues/16#issuecomment-6121510231). Tables 0 and 1 below show the
current plan; Table 2 and the strip notes are history.

## Rules for every mutation

1. **The parent must test its CVE first.** A mutant of a parent that does not exercise its CVE tests
   nothing, whatever its label. 4 of the 10 paper parents fail this today (pyyaml, pyjwt, monai,
   utcp-cli; issue #34 and the mutation-transforms handoff, section "The affected samples
   themselves"). The fixed-version check (#34) is a gate before any mutant is built.
2. **The mutant must still work.** A not_affected mutant must answer a normal (benign) request without
   error; today V_dyn only checks that the app started and the effect did not happen, so a mutant that
   crashes at the mutated line is admitted (7 of 10 dead-guard mutants and 8 of 10 swap mutants in
   `paper10-direct` crash). For IMAE the mutant must also give the parent's answer on the benign
   request. The benign run added in #33 becomes decisive for not_affected.
3. **One label per sample, in CISA's order.** Every form that applies to a seed becomes its own
   sample; a sample's label is the first "no" in the order CNP -> VCNP -> VCNIEP -> VCCA -> IMAE
   (CISA, VEX Status Justifications 2022, §3.1; Mohannad on #16). A constant that keeps the
   vulnerable code from running is VCNIEP, not VCCA.
4. **"The vulnerable code" is the library functions where the harmful operation runs**, recorded
   per seed, not the API name (`yaml.safe_load` calls `yaml.load` internally; Mohannad on #16).
   Usually that is what the fix changes. When the fix only adds a check in front of it, in another
   function, it is the function the check protects (pyjwt: the fix's check is in `__init__`, the
   harmful `urlopen` is in `fetch_data`). Reworded by Jawed on 2026-11-17 (P10, #136; was "the part
   the CVE's fix changes"): [[2026-11-17-vcnp-check-only-fix]].
5. **Refuse rather than fake.** A form that cannot be applied soundly to a seed is skipped with its
   reason recorded; it never falls back to an unsound change.
6. **A synthetic parent is mutated without SYNTH's comments (P12; Jawed, 2026-11-17).** SYNTH sometimes
   writes comments that state the vulnerability (terminal-controller:
   `# Pass attacker-controlled input directly to execute_command (shell execution)`). A mutation
   rewrites only the sink and the obfuscators keep comments, so the VCCA and VCNIEP mutants and their
   twins kept a comment their construction contradicts (25 programs in 5 synthetic-direct seeds:
   copier, linuxfabrik-lib, pyjwt, snorkel, terminal-controller; `nat-smoke/investigation/comment-scan/`),
   and on the parent it hints `affected`. One NAT run quoted such a comment for a wrong label (the
   terminal-controller VCCA alias_imports twin). The rule:
   - **When:** once the parent is admitted (verified affected, fixed run clean), before it is archived,
     mutated and obfuscated (`build/run.py`, `strip_synthetic_parent`). SYNTH's retries and the PoC
     prompt still see the commented app; nothing upstream changes.
   - **Why the verdict carries over:** no verifier reads comments (V_dyn runs the code, V_stat is
     CodeQL/Semgrep, V_spec reads calls and imports from the syntax tree). Two safeguards: line numbers
     are kept (a full-line comment becomes an empty line, a trailing comment goes with the whitespace
     before it), because the verdict's evidence names lines; and the **tree check**,
     `ast.dump(ast.parse(stripped)) == ast.dump(ast.parse(original))`, without which the seed is refused
     like a fixed-run rejection (`rejected_by: comment_strip` in metrics, the parent kept under
     `rejected/`, no samples). Both rejections archive a transitive parent's whole promoted closure
     (`run.reject_by_fixed_run`): `code/` = `synth/code/` (app + helper modules), `deps/` = a copy of
     `shared/deps/` (the packaged M), so a `--reuse-app` parent loses neither (PR #140 review).
   - **What:** the tokenizer finds the comments (`build/strip_comments.py`), so `#` in strings
     stays; a shebang on line 1 and a PEP 263 encoding line on line 1 or 2 stay.
   - **Docstrings go too** (Mohannad's #140 review, 2026-11-19): after the comment strip, 3 of the 22
     nat-smoke parents still named the vulnerability in a docstring of M (pyjwt-transitive
     "attacker-controlled, enabling SSRF (CWE-918)", terminal-controller-transitive "with no
     sanitization", monai-transitive "raw bytes into monai's pickle_operations"). A module, class or
     function docstring's lines become empty lines; `pass` takes its first line when it was the body's
     only statement, code after its `;` moves to that line. Counted apart (`docstrings_stripped` in
     metrics). The tree check then compares with the original's tree minus its docstrings (`pass`
     where a body was its docstring alone). A docstring is runtime data a library can read (ply's
     `yacc` builds its grammar from `p_*` docstrings, click shows one as help), which neither the tree
     check nor a search for `__doc__` sees. So a parent that lost a docstring is **re-verified**
     (`run.reverify_stripped_parent`): `verify` with the benign baseline, then the fixed run, over the
     stripped program, in the image over the stripped M; the new verdict becomes the parent's. Not
     admitted, or an error: the unstripped files are restored and the seed is refused
     (`rejected_by: comment_strip`, `parent_reverify` in metrics). Comments alone need no
     re-verification (the tree is identical).
   - **Scope:** synthetic apps only, direct and transitive, SYNTH-written or re-staged with `--reuse-app`:
     the app's own files (a closure's `synth/code/`) and a transitive seed's wrapper M under
     `shared/deps/<dist>/` (reported as `shared/deps/<dist>/...` in `comments_stripped`). M is SYNTH's
     code too, and NAT's image installs it (`evaluate/generators/nat3/images.py`, `build_context`) and
     NAT reads installed packages (it read stale `.pyc` files in #135); Mohannad's #140 review,
     2026-11-18. In nat-smoke only pyjwt-transitive's M has comments (4; its docstring naming the
     SSRF now goes too, see above). The parent itself was verified in an image with M as SYNTH wrote it (same
     tree, other bytes); when the strip changed M, the sandbox moves to the app image over the
     stripped M (`run.install_stripped_m`, the image `_write_closure_manifests` builds anyway), so the
     mutants, the twins and the CNP/VCNP images made from it run the bytes of the archived M, which
     the replay and NAT images install. Not a staged app (a
     real project, #109, or a hand-written fixture): its comments are its own. Not the PoC
     (`shared/poc.py`), which no evaluated tool sees (NAT's input is the program's `code/` dir plus its
     manifest, and `poc.py` is on its denylist, `evaluate/generators/nat/layout.py`).
   - The 2026-11-17 offline check over the 22 synthetic parents in `nat-smoke/synthetic-{direct,transitive}`:
     7 change (banks 1 comment, copier 6, dulwich 1, linuxfabrik-lib 1, pyjwt 4, snorkel 1,
     terminal-controller 1), all synthetic-direct; every tree check passes, no line count changes.
     With docstrings (2026-11-19, offline, read-only): no synthetic-direct
     parent has one; the M of 5 transitive seeds has one each (monai, pyjwt, pyyaml, snorkel,
     terminal-controller), so those 5 would be re-verified; every tree check passes, and no hint word
     of the three seeds above is left. No program imports ply, click, typer, docopt or fire or reads
     `__doc__` (click and typer are only in two locks: flask-reuploaded, terminal-controller).

## Order of the work (Mohannad's, accepted 2026-10-12)
1. Fix the transformers to the forms on the five pages.
2. Make the benign-response check decisive for not_affected (rule 2).
3. Pass the fixed-version gate (#34): rebuild pyyaml, utcp-cli and monai (seeds fixed 2026-10-18/19; utcp-cli and monai also need a verified sink recipe, #54); pyjwt after the file-read witness (#53). Trial rebuilds: [[2026-10-20-34-trial-rebuilds]].
4. Relabel and add the library-level forms (VCNP patch, CNP image).

## Who does what
- **Cathrine (profile file):** the CWE -> profile mapping in `resources/mutation_profiles.yaml`,
  updated to Table 0; her profiles PR goes first and the transformers are built on main after it
  (agreed on #16, 2026-10-13).
- **Benign values (VCCA constant, IMAE allowlist):** taken at build time from the parent's benign
  request, not from seed fields (agreed on #16, 2026-10-13).
- **Us (mutator, images, verifier):** the transformers, the per-mutant images (CNP, VCNP), the
  checks in V_spec / V_dyn, the VCNP patch flow.
- `build/mutate.py`'s registry and the profile file are Cathrine's until her profiles PR merges.

## Table 0: the mutation per profile (forms chosen 2026-10-12)

| Profile | Paper seeds | CNP | VCNP | VCNIEP | VCCA | IMAE |
|---|---|---|---|---|---|---|
| `sanitizable_input` | terminal-controller, utcp-cli, pyjwt | uninstall from the image, keep in the manifest | the CVE's fix in the installed library (a fix that only adds a check: since 2026-11-17 the function the check protects, rule 4) | dead guard or dead function | constant from the benign request | open (#16): an allowlist overlaps VCCA |
| `unsafe_parser` | banks, giskard-agents, ai-prompter, monai, ply, snorkel, pyyaml | uninstall from the image, keep in the manifest | the CVE's fix in the installed library, or an LLM-written fix | dead guard or dead function | constant from the benign request, or a shipped file | none for now |

- **CNP:** the library stays in `requirements.txt` and the lock, is removed from the image; the app
  guards its import ([[mutation-cnp]]).
- **VCNP:** the CVE's fix (checked by an LLM), or an LLM-written fix when there is none, applied to
  the installed library, version unchanged ([[mutation-vcnp]]).
- **VCNIEP:** the call sits under `if False:` (names bound in `else`), or in a function nothing calls
  ([[mutation-vcniep]]).
- **VCCA:** the value of the parent's benign request, as a literal; a shipped file when the sink takes a
  path ([[mutation-vcca]]).
- **IMAE:** open: the plan was a check before the call allowing only the parent's benign value,
  which overlaps VCCA ([[mutation-imae]]).

## Table 1: which form works for which paper seed
✓ expected to work · ◐ after the parent is fixed (#34) · ✗ not possible (reason on the page) ·
? not assessed. Nothing below has been built or run: "expected" comes from reading the apps and the
library releases (2026-10-12), see each page. **By rule 1, every mutant of pyyaml, pyjwt, monai and
utcp-cli waits for its parent fix (#34);** the cells say whether the form works once the parent tests
its CVE (◐ marks where the fix itself is what makes the form possible).

| Seed (CWE) | CNP | VCNP (dummy) | VCNIEP dead guard | VCNIEP dead function | VCCA | IMAE (open) |
|---|---|---|---|---|---|---|
| pyyaml (502) | ✓ | ◐ dummy from the 5.4 fix; parent on FullLoader (#34) | ✓ | ✓ | ✓ constant | ✗ (YAML pre-check: to test) |
| ply (502) | ✓ | ✗ no upstream fix (for now) | ✓ | ✓ | ✓ shipped file | ✗ |
| monai (502) | ✓ | ◐ dummy of `pickle_operations` (the app's own call; the fix deletes it) | ✓ | ✓ | ✓ constant (a dict, no longer a file path) | ✗ |
| snorkel (502) | ✓ | ✗ no upstream fix (for now) | ✓ | ✓ | ✓ shipped file | ✗ |
| banks (1336) | ✓ | ✓ dummy from the fix | ✓ | ✓ | ✓ constant | ✗ |
| giskard-agents (1336) | ✓ | ✓ dummy from the fix | ✓ | ✓ | ✓ constant | ✗ |
| ai-prompter (1336) | ✓ | ✓ dummy from 0.4.0 (accepted as its fix, 2026-10-18) | ✓ | ✓ | ✓ constant | ✗ |
| pyjwt (918) | ✓ | ◐ dummy from the fix; parent waits on the file-read witness (#53) | ✓ | ✓ | ✓ constant (local URL) | ✓ URL allowlist |
| terminal-controller (78) | ✓ | ✗ no upstream fix (for now) | ✓ | ✓ | ✓ constant | ✓ command allowlist |
| utcp-cli (78) | ◐ parent must call the library | ◐ dummy from the fix; parent must call the library (#34) | ✓ | ✓ | ✓ constant | ◐ quoting outside the string |

Per seed this gives 4 to 6 not_affected samples once the parents are fixed, against 3 today (of
which most crash).

## Table 2 (history, 2026-10-12): the VCNP techniques tried before the patch flow
Does the app still run, and does the PoC stop? ✓ runs · ◐ starts, feature broken · ✗ does not start
· — does not apply. Read from the real releases, not run; details on [[mutation-vcnp]].

| Seed | T1 strip | T2 registration | T3 submodule | T4 extra | T5 variant | T6 old version |
|---|---|---|---|---|---|---|
| ply | ✓ PoC stops | ✓ PoC stops (dead code = VCNIEP) | — | — | — | ✓ same code, not in range |
| pyyaml | ✓ PoC fires* | ✓ PoC fires* | ✗ | — | ✓ no effect | ◐ different API |
| monai | ✓ PoC fires (other function) | ✓ no effect | ✗ | ✓ no effect | ✓ flag = VCNIEP | ✗ no `auto3dseg` |
| snorkel | ◐ `load` gone | — | ✗ | — | — | ✓ same weakness |
| banks | ✗ import fails | — | ✗ | ✓ no effect | ✓ no effect | ✓ all vulnerable |
| giskard-agents | ✗ / ◐ | — | ✗ | — | — | ✓ all vulnerable |
| ai-prompter | ◐ every render fails | — | — | ✓ no effect | — | ◐ different API |
| pyjwt | ◐ / ✗ | ✗ app import fails | ✗ | ✓ no effect | — | ✗ not in range |
| terminal-controller | ✗ app import fails | ✓ PoC fires (MCP only) | — | — | — | ✓ same code |
| utcp-cli | ✓ PoC fires (library unused) | ✓ same | ✗ | — | — | ✓ today; a corrected app breaks |

\* stops the CVE's own path (FullLoader), not today's parent (`yaml.Loader`).

## Forms considered and dropped (2026-10-12)
- **Safe-API swap** (today's `_apply_remove`, labelled VCNP): a true drop-in for the app's call exists
  for 2 of 10 seeds only (pyyaml, ply); the other 8 produced `json.load(tmp_path)`,
  `asyncio.run(shlex.quote(body))`, `SandboxedEnvironment()` in place of a render. Dropped, so #38's
  "relabel the swap as VCNIEP" becomes "retire the swap".
- **Module never imported** (VCNIEP): replaced by the dead function, which gives the same evidence
  without multi-file apps.
- **CNP removing the library from the manifest:** a manifest-based SBOM would then never list it and no
  VEX statement would be needed; see [[mutation-cnp]].
- ~~**VCNP backport** (the fix diff applied to the affected version): not counted as VCNP.~~
  Reversed 2026-10-14: a backport is the VCNP form now (the patch flow).

## Open decisions (asked 2026-10-13, not yet answered)
Recommendation in **bold**; Jawed decides. Each moves to its form's page once answered.
**D1-D3 deferred (Jawed, 2026-10-14):** only the dead guard is built for now; the dead function stays a
good idea but needs a new V_spec check (see [[mutation-vcniep]]), to revisit only if needed. When it
is picked up, the recommendations hold (Jawed agreed): (a), the "no caller" check, all 10 seeds.

**Answered 2026-10-14 (Jawed):** D4 = a marked value for now (`_UNSET = object()`, a name that is not
obvious), with the build-time refusal kept as the recommendation for later; D5 = (b), a probe at the
sink in the parent's benign run; D6 = a benign file shipped with the mutant (its content captured by
the same probe); D7 = one value; D8 = (a), the CNP/VCNP images are built on `claude/code-pass` with `gate.fixed_run`'s second-image machinery. D9 (the strip, [[mutation-vcnp]]): D9a by hand now, the harvester's LLM later; D9b in the seed's own mutation file; V_spec reads the modified library; V_stat (b) CodeQL over app + installed library; functionality tested per seed. Still to confirm: D9c, D9d, the order.

| # | Form | Question | Options | Recommended |
|---|---|---|---|---|
| D1 | VCNIEP dead function (**deferred 2026-10-14**) | What replaces the sink's line on the route? | (a) `name = None`, as the dead guard · (b) turn the whole route off ("feature disabled") | **(a)**: same 5 seeds fail as with the dead guard; they need (b) later |
| D2 | VCNIEP dead function (**deferred 2026-10-14**) | How V_spec proves it (today's check wants an `if False:`) | a new check: the sink appears only in functions nothing in the app calls by name | **build it now**, in `verify/spec.py`, with the transformer |
| D3 | VCNIEP dead function (**deferred 2026-10-14**) | Which seeds get it | add `vcniep_dead_function` to the mutations of the 10 `paper10-direct` seeds | **all 10** (every form is its own sample) |
| D4 | VCNIEP (both forms) (**decided: marked value**) | ai-prompter, giskard, pyjwt catch their own errors and answer "Error: ...", so they pass `benign_handled` | (a) `benign_answer` decisive for VCNIEP (= the parent's) · (b) reject an answer carrying a Python error the parent's does not (`name '...' is not defined`, `has no attribute`) | **(b)**: a disabled feature rightly answers differently, so (a) would reject correct mutants |
| D5 | VCCA (**decided: (b)**) | How the benign value reaching the sink is captured | (a) read it from the PoC's benign request · (b) record the sink's argument during the parent's benign run (next to the library-reach probe) | **(b)**: the app may transform the input (base64, JSON) before the call |
| D6 | VCCA (**decided: benign file**) | Sinks that take a file path (ply, monai, snorkel) | ship a benign file built at build time · skip VCCA for them | **skip for now**; the 7 other seeds first |
| D7 | IMAE (**decided: one value**) | Is a one-value allowlist (from the single benign request) enough? | (a) one value · (b) the PoC sends 2-3 benign requests | **(a) for now**: exact for pyjwt, terminal-controller, utcp-cli |
| D8 | CNP, VCNP (**decided: (a)**) | Which branch builds the per-mutant image (like the fixed run) | (a) `claude/code-pass` (where `gate.fixed_run` is) · (b) this branch | **(a)**, after main is merged into the code pass |
| D9 | VCNP strip | Who says what to remove | (a) a hand-written strip spec per seed (file + defs), ply first · (b) derived from the fix diff and the PoC call stack | **(a) for now**: only ply works today; (b) later |

**2026-10-14 afternoon: D9 superseded by the patch flow** ([[mutation-vcnp]] "The patch flow"): a backport counts as VCNP; VCNP = a patch in the installed library, IMAE = a check in the app. Open for Mohannad (#16): check-only library fixes, and how to check an LLM-written fix.

Still open from 2026-10-12 (backport: answered, yes): · YAML "SafeLoader check, then load" as
IMAE (to test) · who does the CWE-94 -> 1336 switch (banks, giskard-agents, ai-prompter).

## Decisions so far and recommendations for later (2026-10-12 to 10-14)
Built (on `claude/mutation-transforms`, local until pushed):
- VCNIEP dead guard: names bound in an `else` to a common sentinel, `_UNSET = object()` (option a + D4).
  5 of 10 paper mutants answer a benign request; 5 use the value on the next line. **Replaced
  2026-10-21: the `else:` raises the feature-off error ([[2026-10-21-feature-off-expected-error]]);
  the recommendations below on option (b), the build-time refusal and the sentinel check are moot.**

Decided, not built:
- VCCA: the constant is the value that reached the sink in the parent's benign run, recorded by a probe
  (D5); path sinks get the captured file content shipped with the mutant (D6).
- IMAE: a check before the call on the tainted argument, one allowed value from the same probe (D7);
  none for `unsafe_parser`.
- VCNP: the strip, one form; spec in the seed's mutation file, by hand (ply first); a second image
  built on the code pass; V_spec and V_stat (CodeQL) read the modified library; functionality tested
  per seed. CNP: uninstall from the image, same machinery (D8).
- Retired: the safe-API swap and `drop_component` (asked on #41, Cathrine agreed 2026-10-13);
  removed with their code on 2026-10-26, with the planned `dead_function` and `shipped_file`.

Recommended for later (each also on its page):
- **VCNIEP option (b)**: guard the lines that depend on the guarded value too, neutral value by use,
  refuse otherwise (fixes the 5 remaining seeds) ([[mutation-vcniep]]).
- **Refuse at build time** a dead-guard mutant whose sentinel is used as an object afterwards (D4
  recommendation; then no marker is needed at all).
- **Dead function** (form 2), deferred: needs a "no caller" V_spec check; recommendations D1-D3 hold.
- **Wire the sentinel into the benign run** on `claude/code-pass`: `benign_handled` fails on
  `mutate.SENTINEL_ERRORS` in the benign answer that the parent's does not have.
- **Strip specs proposed by the harvester's LLM**, kept only when running them passes (propose to
  Cathrine on #16); automatic derivation from coverage ∩ fix diff considered, not reliable for ply.
- **IMAE with 2-3 benign values** if one value proves weak; test YAML "SafeLoader check, then load".
- Still open questions: a backport as VCNP; who does the CWE-94 -> 1336 switch.

## See also
- [[vdyn-flow]] - how V_dyn runs the PoC and the benign request
- [[2026-10-05-mutation-profiles]] - CWE -> profile -> transformer (Cathrine)
- [[literal-vcnp-stripped-library]] - Cathrine's PyYAML strip experiment
