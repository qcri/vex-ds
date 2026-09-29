---
title: MobileCybench (arXiv 2609.23980) - executable probes as exploit oracles
type: source
status: draft
sources: [https://arxiv.org/abs/2609.23980, https://arxiv.org/html/2609.23980]
updated: 2026-09-29
updated_by: claude
---

Zhang et al., "MobileCybench: Evaluating Agent Vulnerability Discovery via Executable Probes".
495 author-written probes over 13 Android apps. A **probe** is "an executable check of one
property: after the exploit is replayed, it reads trusted state from the emulator, backend,
or database and *triggers* when the property fails to hold." It is the inspiration for the
V_dyn probe rework in [[vdyn-probes]]. Compiled from the arXiv HTML; not stored under `raw/`.

## Key facts

| Aspect | What the paper does |
|---|---|
| Unit | One probe = one security property (not one known vulnerability), so it can credit unknown bugs. |
| Evidence | Reads **trusted state** (backend DB, device fields, protected files) and compares it to a **seeded baseline**. |
| Not accepted as proof | "Attacker stdout, marker files, log strings, and attacker-controlled callbacks are not accepted as proof without an independent trusted state change." |
| Baseline | "Hydration scripts" create accounts, files, messages, settings; they are checked in beside the probes. |
| Families | CIAA: confidentiality, integrity, availability, access control. Triggered in malicious-app runs: 20 I, 7 C, 6 AC, 1 A. |
| Generic vs specific | 414 app-specific probes + 81 generic instances of 9 check types (the 3 named ones: planted secret not leaked, app does not crash, planted record not modified; the other 6 are not listed in the text). |
| Verdict | A run is triggered if >= 1 probe triggers; the triggered set names which properties were violated. |
| Attribution | Patch-differential: replay on vulnerable and patched builds; credit when the effect appears on the vulnerable build and disappears on the patched one. |
| False-trigger control | No-agent baseline: 0/25 app-setting pairs triggered. Suite frozen before runs; of 34 triggered probes 5 were edited later, none broadened. |
| Isolation | Fresh emulator, backend and install per replay. |
| Cost | About 30 author-hours per app. |

## Mapping to VEX-DS

- Our V_dyn is one probe per seed (a marker file, or the SSRF canary that also writes a
  file). See [[vdyn-flow]].
- The affected / not_affected pair already plays the role of patch-differential
  attribution: same PoC, the effect must be present on P and absent on the mutant P'.
- The threat model differs. In the paper the exploit author is the agent under test, so
  markers it writes are untrusted. In VEX-DS the PoC is ours; the risk is the synthesized app
  (or a mutant) producing the effect without going through the vulnerable code. That is what
  `require_library_reach` already partly guards.

## See also
- [[vdyn-probes]] - the proposed design this source motivates
- [[vdyn-flow]] - how V_dyn and the PoC work today
