---
title: What each VEX justification means for a Python program, and what counts as evidence
type: decision
status: stable
sources: [../sources/2026-10-26-cisa-vex-status-justifications.md, ../raw/2026-10-05-vcnp-strip-experiment/results.json, ../../src/vexds/resources/mutation_profiles.yaml]
updated: 2026-10-26
updated_by: claude
---

**Decision.** VEX-DS reads the five `not_affected` justifications as CISA defines them (Minimum
Requirements for VEX, 2023, section 2.7.1.1.3): each one answers one question about the product,
with its own kind of evidence. Agreed on issue #16 on 2026-10-11 (Jawed's table, Cathrine's reply,
Jawed's follow-up), after Cathrine shared the reading with the team.

**Why.** The justifications form a ladder: each concedes more than the one before. Tying each to
one question and one kind of evidence makes a label checkable, and keeps the dataset's labels
defensible against the standard's own wording.

| Justification | CISA (short) | The question | Python example (PyYAML, CVE-2020-14343) | Evidence |
|---|---|---|---|---|
| `component_not_present` (CNP) | the vulnerable subcomponent is not included | is the package installed at all? | `pyyaml` stays in the manifest (`requirements.txt`, the lock) but is not installed in the image; the app guards its import | the image (`pip list`) against the manifest |
| `vulnerable_code_not_present` (VCNP) | included, but the vulnerable code is not present; typically configured or built to exclude it | is the vulnerable code in the installed package? | the vulnerable constructor is stripped from the installed library, as when an extra or submodule is not built; the app is unchanged | the files in `site-packages` |
| `vulnerable_code_not_in_execute_path` (VCNIEP) | the code cannot be executed because of how the product uses it; typically included but not called | can the app ever reach it? | `yaml.load` sits behind a dead guard (`if False:`, names bound in `else`), or in a function nothing calls | call graph, reachability |
| `vulnerable_code_cannot_be_controlled_by_adversary` (VCCA) | present and used, but an attacker cannot control it | does attacker data reach it? | `yaml.load` only gets constants, or a file shipped with the app | data flow from the inputs to the call |
| `inline_mitigations_already_exist` (IMAE) | built-in protections prevent exploitation; they cannot be subverted by the attacker or disabled by the user | is the data neutralised first? | `sanitizable_input`: a sound sanitizer on every path before the call (`xi_cwe.yaml`). `unsafe_parser`: **none** for now | the sanitizer on every path, and its soundness |

## CISA's wording (#8)

Quoted from CISA's *Vulnerability Exploitability eXchange (VEX) – Status Justifications* (June
2022), sections 3.3 to 3.7 ([[2026-10-26-cisa-vex-status-justifications]]); the table above
abbreviates them. Next to each: how VEX-DS builds it today
([rules page](../suggestions/mutation-rules.md)).

| Justification | CISA's definition, verbatim | VEX-DS's mutation | Where it departs |
|---|---|---|---|
| `component_not_present` | "This status justification may be used when the product is not affected by the vulnerability because the component is not included in the product." | `uninstall_from_image`: the library leaves the mutant's image (`pip uninstall`, `pip check`), stays in the manifest; the app guards every use | none in the image; the manifest still lists it on purpose, as CISA's "automation may incorrectly flag a component" example |
| `vulnerable_code_not_present` | "This status justification may be used when the product software is not affected because the code underlying the vulnerability is not present in the product. Unlike the “Component_not_present'' status justification, the component in question is present, but the specific code causing the vulnerability is not present in the component." | `dummy_function`: the functions the CVE's fix changes become dummies in the installed library ([[2026-10-25-vcnp-vulnerable-functions]]) | the function's name stays (a dummy, not a deletion), so the app still imports; a flaw in a setting (jinja2) gets no VCNP |
| `vulnerable_code_not_in_execute_path` | "This status justification may be used when the vulnerable code can never be executed in the context of the application. This situation can occur when third-party libraries are included but where the application only uses a fraction of the library functions directly or indirectly. A single path of execution should not be assumed since the attacker may be able to divert the path of execution." | `dead_guard`: every statement holding the sink call under `if False:`, the `else:` raising the feature-off error | the guard's shape is visible (rule 9); a value alias next to a direct call is not guarded yet (bug, rules page) |
| `vulnerable_code_cannot_be_controlled_by_adversary` | "This status justification may be used when the vulnerable code cannot be controlled by an attacker to exploit the vulnerability without exploiting at least one other vulnerability. The vulnerable component is present and the component contains the vulnerable code. However, due to some other circumstances, the vulnerability in question cannot be exploited by an attacker." | `constant_arg`: the attacker-controlled arguments take the values the parent's harmless request delivered (a file-path sink gets that file, shipped) | taint that is not a function parameter is missed (bug, rules page) |
| `inline_mitigations_already_exist` | "This status justification may be used when the product includes built-in protections that prevent exploitation of the vulnerability. These built-in protections cannot be subverted by the attacker and cannot be configured or disabled by the user. These mitigations completely prevent exploitation based on known attack vectors." | not built; open | whether a sound check exists for each profile is open on #68. Hypothesis: a sanitizer exists for `sanitizable_input` when the attacker's text is one part of a command, path, query or HTML; none for `unsafe_parser` (its attack is a legal feature of the input's own language), unless a rejecting check proves sound |

CISA on the last two (3.7.3): "when the code cannot be controlled by the adversary, the assertion is
that there is nothing that the attacker can do to influence the execution of the code to trigger the
vulnerability. Alternatively, when mitigations already exist, the adversary may influence the
execution of the code to trigger the vulnerability, but some other control blocks malicious
execution." So VCCA replaces the input with constants, and IMAE lets it through a check.

## What changed from before

- **The safe-API swap is retired, not relabelled.** "The app calls `yaml.safe_load`" leaves the
  vulnerable code installed, so it was never VCNP; and a true drop-in for the app's call exists for
  only 2 of the 10 paper seeds, so it is not kept as VCNIEP either (#38, #16, 2026-10-12). VCNIEP is
  the dead guard or the dead function.
- **CNP keeps the library in the manifest.** It is removed from the image only: a manifest-based
  SBOM still lists it, which is why a VEX statement is needed. Removing it from the manifest too
  (today's transformer) is retired.
- **VCNP means the code is absent from the installed package.** In Python this needs the library
  itself changed: a wheel ships all its source. See [[literal-vcnp-stripped-library]] for the
  PyYAML experiment.
- **IMAE for `unsafe_parser` is none.** A validator that rejects dangerous tags (YAML
  `!!python/...`) can be bypassed (the explicit `!<tag:yaml.org,2002:python/...>` form, `%TAG`
  directives), so it is not "cannot be subverted". The only sound YAML check is parsing with the
  safe loader first, which is VCNIEP. Jawed is looking for a bypass-proof check; until one
  exists, none.

## Not implemented yet

`mutation_profiles.yaml` marks the swap and today's CNP transformer `retired` (PR #41, 2026-10-14):
they are refused with the reason, so the dataset has no VCNP and no CNP samples until the strip and
image transformers exist (Jawed, on `claude/mutation-transforms`). How each form is built, per
justification, is on that branch's mutation pages (`wiki/concepts/mutations.md` and one page per
justification). Removing the old labels everywhere also touches:

- V_spec's postconditions per justification (`verify/spec.py`: VCNP is "call absent", VCNIEP is
  "every call under a false guard"), and the witness rule per justification (`build/writer.py`);
- the independent re-labelers and their tables (`relabel/direct.py`, `relabel/independence.py`,
  `relabel/validity_table.py`, `relabel/pysa_report.py`), and so the label-validity numbers;
- the `vcnp_*` mutation entries in the 25 seed files;
- the paper's tables, through the 3-seed rebuild.

When the fix replaces code inside a function (banks, giskard-agents, ai-prompter), removing the
vulnerable code is applying the fix, which is the `fixed` status, not VCNP. monai can be stripped
once its seed's sink is re-keyed to the function the fix changes (`pickle_operations`).

## See also
- [[2026-10-05-mutation-profiles]]
- [[literal-vcnp-stripped-library]]
