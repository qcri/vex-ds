# Finding F08 — the vcnp mutation can't model a safe-KWARG fix (torch.load weights_only=True)

**Candidate:** 07 MegaTTS3 · **Stage:** mutation (run4, after admission) · **Severity:** informational (correct behaviour, expressivity gap)

## What
run4 admitted the affected sample and produced 2 of 3 not_affected mutants. The third,
`vcnp_weights_only` (`vulnerable_code_not_present`), was **skipped**:

    mutation vcnp_weights_only skipped: vulnerable_code_not_present requires
    `location.safe_alternatives` to be non-empty in the seed YAML (the transformer
    rewrites every vulnerability-location call into the first declared safe alternative).

The `vulnerable_code_not_present` transformer is **function-swap based**: it rewrites
`torch.load(...)` into `<safe_alternative>(...)`. CVE-2025-32434's fix is not a different
function — it is the SAME function with a safe KWARG (`torch.load(..., weights_only=True)`).
There is no drop-in safe *function* for torch.load, so `safe_alternatives` is legitimately empty
and the mutation does not apply.

## Why it matters
Deserialization/API CVEs whose remediation is a keyword argument (torch.load weights_only,
yaml.load Loader=, pickle via a safe loader) can express `vcnp` only partially under the current
function-swap transformer. Here the result is honest and correct — `affected=True,
not_affected=2/3, obf=6/6` — but one justification class is unreachable for this CVE.

## Not a bug
Leaving `safe_alternatives` empty is the right modelling choice (inventing a fake safe function
would be wrong). 2/3 justifications is the faithful outcome.

## Framework note (not acted on)
A kwarg-aware `vulnerable_code_not_present` transformer (add/flip `weights_only=True`) would
recover the third justification for this CVE class. That is a `build/mutate.py` change → decision
page + go-ahead. Flagged for the mutator owners.
