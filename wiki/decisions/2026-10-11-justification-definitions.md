---
title: What each VEX justification means for a Python program, and what counts as evidence
type: decision
status: stable
sources: [../raw/2026-10-05-vcnp-strip-experiment/results.json, ../../src/vexds/resources/mutation_profiles.yaml]
updated: 2026-10-11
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
| `component_not_present` (CNP) | the vulnerable subcomponent is not included | is the package installed at all? | `pyyaml` is in neither the manifest nor the environment; the app guards its import | the manifest, `pip list` |
| `vulnerable_code_not_present` (VCNP) | included, but the vulnerable code is not present; typically configured or built to exclude it | is the vulnerable code in the installed package? | the vulnerable constructor is stripped from the installed library, as when an extra or submodule is not built; the app is unchanged | the files in `site-packages` |
| `vulnerable_code_not_in_execute_path` (VCNIEP) | the code cannot be executed because of how the product uses it; typically included but not called | can the app ever reach it? | the app calls `yaml.safe_load` instead; or `yaml.load` sits behind a dead guard, or in a module never imported | call graph, reachability |
| `vulnerable_code_cannot_be_controlled_by_adversary` (VCCA) | present and used, but an attacker cannot control it | does attacker data reach it? | `yaml.load` only gets constants, or a file shipped with the app | data flow from the inputs to the call |
| `inline_mitigations_already_exist` (IMAE) | built-in protections prevent exploitation; they cannot be subverted by the attacker or disabled by the user | is the data neutralised first? | `sanitizable_input`: a sound sanitizer on every path before the call (`xi_cwe.yaml`). `unsafe_parser`: **none** for now | the sanitizer on every path, and its soundness |

## What changed from before

- **The safe-API swap is VCNIEP, not VCNP.** "The app calls `yaml.safe_load`" leaves the
  vulnerable code installed; the app just never calls it, which is CISA's "includes the vulnerable
  code but does not call or otherwise use it".
- **VCNP means the code is absent from the installed package.** In Python this needs the library
  itself changed: a wheel ships all its source. See [[literal-vcnp-stripped-library]] for the
  PyYAML experiment.
- **IMAE for `unsafe_parser` is none.** A validator that rejects dangerous tags (YAML
  `!!python/...`) can be bypassed (the explicit `!<tag:yaml.org,2002:python/...>` form, `%TAG`
  directives), so it is not "cannot be subverted". The only sound YAML check is parsing with the
  safe loader first, which is VCNIEP. Jawed is looking for a bypass-proof check; until one
  exists, none.

## Not implemented yet

The code still labels the safe-API swap `vulnerable_code_not_present`, and there is no transformer
that strips code from a library. Relabelling touches more than `mutation_profiles.yaml`:

- V_spec's postconditions per justification (`verify/spec.py`: VCNP is "call absent", VCNIEP is
  "every call under a false guard"), and the witness rule per justification (`build/writer.py`);
- the independent re-labelers and their tables (`relabel/direct.py`, `relabel/independence.py`,
  `relabel/validity_table.py`, `relabel/pysa_report.py`), and so the label-validity numbers;
- the `vcnp_*` mutation entries in the 25 seed files;
- the paper's tables, through the 3-seed rebuild.

Until a strip transformer exists, a relabelled dataset has no VCNP samples. For fixes made inside a
function (monai, giskard-agents, banks), removing the vulnerable code is applying the fix, which
is the `fixed` status, not VCNP.

## See also
- [[2026-10-05-mutation-profiles]]
- [[literal-vcnp-stripped-library]]
