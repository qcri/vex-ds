---
title: A literal vulnerable_code_not_present for Python (the vulnerable code removed from the installed library)
type: suggestion
status: draft
sources: [../raw/2026-10-05-vcnp-strip-experiment/probe.py, ../raw/2026-10-05-vcnp-strip-experiment/results.json, ../../src/vexds/build/mutate.py, ../../datasets/paper10-direct/pyyaml-cve-2020-14343/]
updated: 2026-10-05
updated_by: claude
---

Not decided. Proposal from Cathrine (2026-10-05), with a first experiment on PyYAML. It also
records a finding about the paper's PyYAML sample that stands on its own.

## The question

CISA's text for `vulnerable_code_not_present` is: the component "is included in [the product]
but the vulnerable code is not present. Typically, this case occurs when source code is configured
or built in a way that excludes the vulnerable code" (Minimum Requirements for VEX, 2023, section
2.7.1.1.3.2). Today the VCNP mutation changes the **app**: it swaps the vulnerable call for the
seed's safe alternative (`yaml.load` -> `yaml.safe_load`). The library on disk still contains the
vulnerable code, so by CISA's wording that sample is closer to
`vulnerable_code_not_in_execute_path`.

A literal VCNP sample keeps the app and the manifest unchanged and removes the vulnerable code from
the installed library.

## Experiment (PyYAML, CVE-2020-14343)

Script and raw output: `wiki/raw/2026-10-05-vcnp-strip-experiment/`. Each row is one variant of the
installed library, run in the per-CVE container (no network, non-root). Two exploits are fired at
each: the one the paper sample uses, and the CVE's own.

| Library | Paper sample: `yaml.load(x, Loader=yaml.Loader)` + `python/object/apply` | The CVE: `yaml.full_load(x)` + `python/object/new` | `safe_load` / `dump` still work |
|---|---|---|---|
| 5.3.1, as installed | fires | fires | yes |
| 6.0.1 (fixed) | **fires** | does not fire | yes |
| 5.3.1, the two functions in the fix commit's hunks removed | import fails | import fails | **no** (`AttributeError` at import) |
| 5.3.1, those functions and every top-level statement that names them removed | **fires** | does not fire | yes |
| 5.3.1, only `construct_python_object_new` and its registration removed | **fires** | does not fire | yes |

5.4 and 5.4.1, the first fixed releases, do not build on Python 3.11 (their sdist fails), so 6.0.1
stands in for "fixed".

## What it shows

1. **A literal VCNP is feasible.** With the vulnerable constructor and its registration removed,
   the library imports, its safe functions work, and the CVE's exploit stops firing, with the app
   and the pin `pyyaml==5.3.1` unchanged.
2. **Removing function definitions alone breaks the library.** Module-level code refers to them.
   The transformer has to remove the references too, and prove the library still imports.
3. **The functions named in a fix commit's hunks are not the vulnerable code.** PyYAML's fix moves
   three constructor registrations from `FullConstructor` to `UnsafeConstructor`; the function
   names the harvester extracts (`construct_python_object_new`, `set_python_instance_state`) are
   only where the hunks sit. Choosing what to strip needs the patch itself, not the names.
4. **The paper's PyYAML sample does not exercise CVE-2020-14343.** Its app calls
   `yaml.load(body, Loader=yaml.Loader)` and its PoC uses `python/object/apply`. That is the
   documented unsafe loader: it fires on the fixed 6.0.1 and on every stripped variant. The CVE is
   about `FullLoader` (`full_load`, or `load` with no Loader) accepting `python/object/new`. So
   the sample is labelled affected by a CVE whose fix does not change its behaviour. This is the
   case the fixed-version check (P6 of the alignment review) is meant to catch, and it holds
   whatever is decided about this proposal.

## If adopted

- A new transformer (say `strip_vulnerable_code`) that edits the library in the image, not the
  app; a profile cell would name it for `vulnerable_code_not_present`
  (`resources/mutation_profiles.yaml`).
- Today's `swap_safe_callable` samples would be relabelled. By CISA's text they are
  `vulnerable_code_not_in_execute_path`; the dead-guard mutation gives that label too, so the two
  would be two shapes of one justification. This changes the paper's tables.
- The sample must carry the modified library (or a patch of it): a VEX generator that reads only
  the app's source and manifest cannot see the change. V_spec and V_stat, which look for the call
  in the app, would have to read the library as well.
- Per seed, a human or a checked LLM step picks what to strip, from the fix patch.

## Open questions

- Is a stripped library a realistic product? The closest real cases are vendored copies with a
  module removed, distribution patches, and optional extras that are not installed.
- Does it apply beyond PyYAML? For monai (a flag) and the three seeds fixed inside the same
  function, "the vulnerable code" is a few lines, and removing them is applying the fix: that is
  the `fixed` status, not a `not_affected` justification.

## See also
- [[2026-09-29-seed-harvester]]
