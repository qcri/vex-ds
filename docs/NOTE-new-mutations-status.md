# What was built — IMAE, CNP, and the VCNP fix

**Branch:** `jkhelif/v3-imae-cnp-mutations` · 5 commits · 146 offline tests pass.
**Known problems are NOT in this file.** They are in
[`NOTE-mutation-limitations.md`](NOTE-mutation-limitations.md) — read it before
generating a dataset.

---

## Status in one table

| mutation | before | now | ships? |
|---|---|---|---|
| VCNP | 7 of 9 mutants silently broken | **fixed** | yes |
| VCNIEP | working | unchanged | yes |
| VCCNBCA | working | unchanged | yes |
| **IMAE** | not implemented | **implemented** | yes, but yields 1 sample |
| **CNP** | not implemented | **implemented** | **no — see below** |

All five work in **both** transitive and direct mode.

---

## 1. VCNP bug fixed

The callable-swap branch never emitted the import for the callable it swapped in.
The mutant raised `NameError`, the app's `except Exception` swallowed it, and
V_dyn recorded `runnable=True, side_effect=False` — so the sample was **admitted
because it crashed**.

| dataset | before | after |
|---|---|---|
| `rq1_llm_synth_v3` (transitive) | 7 of 9 broken | **0 of 9** |
| `rq1_run5` (direct) | 4 of 6 broken | **0 of 6** |

## 2. IMAE — `inline_mitigations_already_exist`

Wraps each **tainted** argument of the sink in a curated sanitizer, leaving the
sink call in place:

```python
execute_command(cmd)   →   import shlex
                           execute_command(shlex.quote(cmd))
```

V_spec is a **path check**, not a presence check: a sanitizer applied to an
unrelated variable fails.

**It applies to 1 of 10 seeds, and that is correct.** It refuses whenever the
CWE's mitigation *is* the seed's declared `safe_alternatives` — those samples
would be VCNP under a different name. Refusals: 8 collapse, 1 taint-not-reachable.

→ **Consequence: not enough samples to score.** Enough to claim the justification
is constructible.

## 3. CNP — `component_not_present`

Rewrites the module into the optional-dependency shape **and** drops the library
from the manifest. Refuses if no manifest is given.

```python
try:
    from banks import Prompt
except ImportError:
    Prompt = None
...
    if Prompt is not None:
        rendered = Prompt(t).text()
    else:
        rendered = None
```

V_spec checks three things: the manifest no longer declares L, the import is
guarded, and no sink call is unguarded.

Verified on **all 10 real v3 fixtures**: V_spec ok, the module imports with the
component genuinely absent, and the entry function runs.

→ **Do not ship CNP samples yet.** V_dyn cannot see the component's absence —
`run_rq1` shares one sandbox per seed and the Dockerfile still pins the library,
so the `try` succeeds and the guard passes for the wrong reason. Needs a
per-mutant image build.

---

## A bug worth remembering

The first CNP version guarded only the statement holding the sink. On the `banks`
shape that produced:

```python
if Prompt is not None:
    rendered = Prompt(template_str).text()
return rendered          # UnboundLocalError when Prompt is None
```

— which would crash, be swallowed by the app's `except Exception`, and be
admitted as `runnable=True, side_effect=False`. **The same defect as the VCNP
import bug, in a new transform.** Fixed by binding every assigned name on the
`else` branch (tuple targets included); two regression tests cover it.

The synthetic test never caught it, because it used `return Prompt(...)`
directly. The real fixtures did. Worth repeating for the next transform:
**run it against the real seeds before trusting it.**

## Also changed

- **V_stat**: `component_not_present` added to `presence_only_justifications`.
  The CNP mutant keeps the sink call in the AST, so bandit alerts by design;
  without this every CNP mutant failed V_stat for the wrong reason.
- **Shared taint set**: `_tainted_names` moved to `verify.py` so Mut and V_spec
  cannot drift about what carries taint.
- **`_ensure_module_import`**: one reusable helper, now used by both VCNP and IMAE.
- **`MutationResult.file_overrides`**: generalizes the wrapper file, because CNP
  also rewrites the manifest.

## Nothing generates new samples yet

Every seed's `mutations:` block still lists only the three original ids.
Deliberate — the branch changes no existing dataset. Add entries to opt in.
