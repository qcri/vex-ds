---
title: Mutation profiles replace the category in the mutation registry (stage 1)
type: decision
status: stable
sources: [../../src/vexds/resources/mutation_profiles.yaml, ../../src/vexds/spec/profiles.py, ../../src/vexds/build/mutate.py, ../../tests/unit/test_mutation_profiles.py]
updated: 2026-10-13
updated_by: claude
---

**Decision.** Which `not_affected` samples can be made for a CVE is read from
`resources/mutation_profiles.yaml`: a CWE maps to a named **profile**, and a profile gives each of
the five justifications a transformer, or `none` with the reason. Issue #16; proposed by Cathrine
(2026-10-01) after Mohannad's comment, file format by Jawed (2026-10-05), adopted as P15 of the
alignment review.

**Why.** `taint_style` / `deserialization` was a level the pipeline did not need: what matters is
which mutations are sound for a CWE. A per-CWE list would look ad hoc, so CWEs are grouped under a
profile named after the property that decides it.

| Profile | Property | No transformer for |
|---|---|---|
| `sanitizable_input` | the fix sanitizes or escapes the input, so an inline mitigation exists | none |
| `unsafe_parser` | the only fix is a safer parser | `inline_mitigations_already_exist` (it would be the same sample as `vulnerable_code_not_present`) |

## Stage 1 (done, `claude/mutation-profiles`)

- `spec/profiles.py` loads the file and refuses an inconsistent one (a profile that does not give
  all five justifications, an unknown transformer, `none` without a reason, a CWE both generic and
  mapped).
- `build/mutate.py` `_lookup_transform` dispatches by the profile of the seed's CWEs. CWE-20 is
  generic: ignored when a specific CWE is present. CWEs that give two profiles are refused.
- **No behaviour change**, by test: each of the 25 seed files gets the transformers its `category`
  gave. `category` is still in the seed and is used only where the CWEs give no profile. The
  category-keyed `_REGISTRY` is still exported (schema v2 reads it), derived from the profiles.

## Stage 2 (not done)

Remove `category` from the seed models, the seed files, `build/run.py` metrics,
`verify/boundary.py` (`CATEGORY_BY_CWE`), the RQ1 report's grouping, schema v2 and the harvester;
delete `resources/cwe_categories.yaml`. Waits for `claude/synth-targets` and the #13 split of
`build/mutate.py`. Guard: SYNTH's prompts do not change.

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
retires two of today's transformers. The file now lists each **form** with a status, and a profile
gives each justification its forms in order of preference:

| Justification | Forms (preferred first) | Status today |
|---|---|---|
| CNP | `uninstall_from_image`, `drop_component` | planned; retiring |
| VCNP | `strip`, `swap_safe_callable` | planned; retiring |
| VCNIEP | `dead_guard`, `dead_function` | built; planned |
| VCCA | `constant_arg` (+ `shipped_file` for `unsafe_parser`) | built; planned |
| IMAE | `check_before_call`, `insert_sanitizer` (`none` for `unsafe_parser`) | planned; built |

- A **planned** form has no function yet. A **retiring** form names what replaces it
  (`replaced_by`) and is used only until one of those is built; then asking for it fails with
  "retired".
- The dispatch uses the form a seed's mutation names (`MutationSpec.form`, optional), else the first
  form in use. So the defaults are today's transformers and no built sample changes; the existing
  test that each seed file gets what its `category` gave still holds.
- When a transformer from the target table is built, its form becomes `built` with its `fn`, and
  the retiring one it replaces stops being chosen. That is the behaviour change, in the PR that
  builds it.

- CWE-94 is kept under `sanitizable_input`, where `cwe_categories.yaml` had it. Whether template
  injection (CWE-1336: banks, giskard, ai-prompter in their advisories) belongs there is open on #16.
- How the RQ1 tables group samples once `category` is gone.

## See also
- [[literal-vcnp-stripped-library]]
