---
title: Mutation profiles replace the category in the mutation registry (stage 1)
type: decision
status: stable
sources: [../../src/vexds/resources/mutation_profiles.yaml, ../../src/vexds/spec/profiles.py, ../../src/vexds/build/mutate.py, ../../tests/unit/test_mutation_profiles.py]
updated: 2026-10-26
updated_by: claude
---

**Decision.** Which `not_affected` samples can be made for a CVE is read from
`resources/mutation_profiles.yaml`: a CWE maps to a named **profile**, and a profile gives each of
the five justifications its forms, or `none` with the reason. Issue #16; proposed by Cathrine
(2026-10-01) after Mohannad's comment, file format by Jawed (2026-10-05), adopted as P15 of the
alignment review.

**Why.** `taint_style` / `deserialization` was a level the pipeline did not need: what matters is
which mutations are sound for a CWE. A per-CWE list would look ad hoc, so CWEs are grouped under a
profile named after the property that decides it.

| Profile | Property | `none` for |
|---|---|---|
| `sanitizable_input` | the fix sanitizes or escapes the input, so an inline mitigation exists | nothing |
| `unsafe_parser` | the only fix is a safer parser | `inline_mitigations_already_exist`: no sound input filter exists (a tag or template filter can be bypassed) |

## Stage 1 (done, `claude/mutation-profiles`)

- `spec/profiles.py` loads the file and refuses an inconsistent one (a profile that does not give
  all five justifications, an unknown transformer, `none` without a reason, a CWE both generic and
  mapped).
- `build/mutate.py` `_lookup_transform` dispatches by the profile of the seed's CWEs. CWE-20 is
  generic: ignored when a specific CWE is present. CWEs that give two profiles are refused.
- At stage 1, **no behaviour change**, by test: each of the 25 seed files got the transformers its
  `category` gave. `category` is still in the seed and is used only where the CWEs give no
  profile. The category-keyed `_REGISTRY` is still exported (schema v2 reads it), derived from the
  profiles. The forms below (PR #41) change that on purpose.

## Stage 2 (in progress)

Remove `category` from the seed models, the seed files, `build/run.py` metrics,
`verify/boundary.py` (`CATEGORY_BY_CWE`), the RQ1 report's grouping, schema v2 and the harvester;
delete `resources/cwe_categories.yaml`. Guard: SYNTH's prompts do not change.

- **Schema v2: done** (`claude/v2-profile`, 2026-10-14). `seed.yaml` has no `category`; its
  profile comes from `advisory.cwe`, or from `mutation_profile` where the CWEs do not decide one
  (a `per_seed` CWE, or CWE-20 alone). A value the CWEs contradict is refused. An undecided
  profile leaves the seed valid but not buildable, and `vexds seed validate` names it. The default
  justifications are the profile's built forms. Paper-10 v2 drafts: 9 of 10 valid (was 5); 3 of
  them wait for a profile (pyjwt CWE-918, pyyaml CWE-20, terminal-controller CWE-77).
- Still to do: the current seed format (`Seed.category`) and the rest of the list above.

## Mapping agreed on #16 (2026-10-11)

Mohannad's mapping, checked against the Potential Mitigations of each MITRE CWE page:
CWE-1336 (template injection) is `unsafe_parser`; CWE-915 is `sanitizable_input`; CWE-23 and
CWE-35 join CWE-22; CWE-79 and CWE-90 are added. For CWE-77, -91, -94 and -918 the CWE alone does
not decide: they are `per_seed`, and a seed names its profile in the new `mutation_profile` field
(#8). Until `category` leaves the seed format, a seed that names none falls back to the profile its
category stands for, so no built sample changes yet: no seed declares an IMAE mutation, and the
three CWE-94 seeds had no sanitizer in `xi_cwe.yaml` anyway. What each justification means is
[[2026-10-11-justification-definitions]].

## Forms per justification (2026-10-13)

Jawed's target table (#16) gives some justifications more than one way to make the sample, and
retires two of today's transformers. The file now lists each **form** with the justification it
makes samples for and a status, and a profile gives each justification its forms in order of
preference:

| Justification | Forms (preferred first) | Status today |
|---|---|---|
| CNP | `uninstall_from_image`, `drop_component` | planned; retired |
| VCNP | `strip`, `swap_safe_callable` | planned; retired |
| VCNIEP | `dead_guard`, `dead_function` | built; planned |
| VCCA | `constant_arg` (+ `shipped_file` for `unsafe_parser`) | built; planned |
| IMAE | `check_before_call`, `insert_sanitizer` (`none` for `unsafe_parser`) | planned; built |

**Since 2026-10-26** (Jawed): one form per justification. `uninstall_from_image` (CNP),
`dummy_function` (VCNP, the old `strip`), `dead_guard` (VCNIEP) and `constant_arg` (VCCA, which ships
a path sink's file itself) are built; IMAE keeps `check_before_call` (planned) and `insert_sanitizer`
(built), open on #68. The retired `drop_component` and `swap_safe_callable`, and the planned
`dead_function` and `shipped_file` nobody will build, are removed from `mutation_profiles.yaml` with
their code; the table above is their history.

- Only a **built** form is applied. A **planned** form has no function yet. A **retired** form is
  refused with its reason (`why`) and names what replaces it (`replaced_by`); there is no fallback
  (Jawed on PR #41, agreed by Cathrine 2026-10-14). The swap was never VCNP (the vulnerable code
  stays installed), and dropping the library from the manifest is not CNP.
- **So the dataset has no VCNP and no CNP samples** until `strip` and `uninstall_from_image` are
  built (Jawed, on `claude/mutation-transforms`). The seeds' `vcnp_*` and CNP mutations are
  skipped with the reason. The retired functions stay in `build/mutate.py` until the new ones
  replace them; tests of their plumbing use the `retired_forms_built` fixture.
- The dispatch uses the form a seed's mutation names (`MutationSpec.form`, optional), else the
  first built form. A misspelt `form` or `mutation_profile`, or a form of another justification,
  fails when the seed loads.
- The file is refused when a form is listed under a justification it does not make, twice in a
  cell, or with `replaced_by` while not retired, and when `none` has no reason.
- banks, giskard-agents and ai-prompter (CWE-94 in their advisories, `per_seed`) set
  `mutation_profile: unsafe_parser`, as Table 0 has them; no built sample changes (none declares an
  IMAE mutation).

## Open

- Whether the three template-injection CVEs move to CWE-1336, which gives `unsafe_parser` without
  the seed field (#16, #10).
- How the RQ1 tables group samples once `category` is gone.

## See also
- [[literal-vcnp-stripped-library]]
