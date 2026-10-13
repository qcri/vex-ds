---
title: Exploit labels come from MITRE's CWE and CAPEC catalogues, not a hand-written kind and effect
type: decision
status: stable
sources: [../../src/vexds/spec/cwe.py, ../../src/vexds/resources/cwe_catalog.json, ../../src/vexds/build/prompt.py, ../../src/vexds/build/writer.py, ../../tests/unit/test_cwe_labels.py]
updated: 2026-10-13
updated_by: claude
---

**Decision.** A seed no longer carries `cve.exploit.kind` and `cve.exploit.expected_effect`.
Readable labels for a vulnerability come from MITRE's CWE and CAPEC catalogues, keyed by the
seed's CWEs. Issue #19; PR #26. Adopted unchanged by Jawed as P1 of the alignment review
(`handoff/2026-10-01-align-with-cathrine.md` on `claude/align-with-cathrine`).

**Why.** The kind and effect were written by hand, in a vocabulary with no source, and nothing
downstream acted on them. MITRE's names, consequences and attack patterns are citable and
versioned. What a given run demonstrated is the V_dyn witness, not a label.

## What it does

- `vexds seed import-cwe` (`spec/cwe.py`) builds `resources/cwe_catalog.json` from MITRE's XML:
  per weakness its name, status, Common Consequences and related CAPEC attack patterns, plus the
  catalogue versions (CWE 4.20, CAPEC 3.9; 969 weaknesses). The defaults are those versioned
  releases, so a rebuild reproduces the committed file; a newer release is an explicit choice.
- Samples: the `cve` block carries `weaknesses` (id, name, status, consequences, CAPEC patterns)
  and `weakness_catalog` (the versions). `poc.expected_effect` is no longer written; the run
  database keeps the column, NULL for new runs. A missing catalogue raises (a broken install).
- SYNTH: the PoC prompt's "Vulnerability class: kind -> effect" line became
  "Weakness: <MITRE name>; attack patterns: <up to 3 CAPEC>" (`build/prompt.py`,
  `weakness_line`). CWE ids are normalised (`cwe-78`, `78` -> `CWE-78`). A catch-all CWE
  (CWE-20) is left out when a specific one is given, and named without attack patterns when it is
  alone; categories (CWE-1035) and deprecated entries are skipped.
- Schema v2 and the harvester: the `exploit` block is gone. Current-format (v1) seed files that
  still carry `cve.exploit.kind` / `expected_effect` load as before (the model ignores unknown
  keys). **v2 seeds do not:** v2 refuses unknown keys, so a v2 `seed.yaml` with an `exploit:` block
  fails to load and must drop it (the reference seed in `tests/fixtures/seeds_v2/` loses it when
  #26 and #39 are both merged).

## Limits

- The "first 3" CAPEC patterns are MITRE's order, not a ranking by relevance.
- The consequences are what a weakness *can* lead to: MITRE's CWE-502 entry does not list code
  execution, though our deserialization exploits run code.
- No build has run with the new PoC prompt line. The template-injection seeds carry CWE-94 (#10),
  so they are told *Code Injection*, not template injection, until they switch to CWE-1336.

## See also
- [[2026-10-05-mutation-profiles]]
