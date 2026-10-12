---
title: Mutations: how a not_affected sample is made for each VEX justification
type: concept
status: draft
sources: [../../handoff/2026-10-12-mutation-transforms.md, ../../src/vexds/build/mutate.py, ../../src/vexds/verify/spec.py, ../../datasets/paper10-direct/]
updated: 2026-10-12
updated_by: claude
---

A mutation turns an **affected** program (the SYNTH parent, which the PoC exploits) into a
**not_affected** one that is a faithful instance of one CISA justification. This page holds the rules
shared by all five, the order of the work, and the two summary tables. Each justification has its own
page: [[mutation-cnp]], [[mutation-vcnp]], [[mutation-vcniep]], [[mutation-vcca]], [[mutation-imae]].
The meaning of each justification is Cathrine's definitions page,
[[2026-10-11-justification-definitions]] (on `claude/mutation-profiles`), agreed on issue #16.

Status: **design agreed with Jawed on 2026-10-12, nothing built yet.** The chosen forms replace
today's transformers (`build/mutate.py` `_apply_*`); the discussion is on #16 (six replies posted
2026-10-12, starting https://github.com/qcri/vex-ds/issues/16#issuecomment-6121510231).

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
4. **"The vulnerable code" is the part the CVE's fix changes**, recorded per seed, not the API name
   (`yaml.safe_load` calls `yaml.load` internally; Mohannad on #16).
5. **Refuse rather than fake.** A form that cannot be applied soundly to a seed is skipped with its
   reason recorded; it never falls back to an unsound change.

## Order of the work (Mohannad's, accepted 2026-10-12)
1. Fix the transformers to the forms on the five pages.
2. Make the benign-response check decisive for not_affected (rule 2).
3. Pass the fixed-version gate (#34): rebuild pyyaml, pyjwt, utcp-cli; re-key monai or change its sink.
4. Relabel and add the library-level forms (VCNP strip, CNP image).

## Who does what
- **Cathrine (harvester, profile file):** the LLM-written seed fields `vcca_constant` and
  `imae_allowlist`; the CWE -> profile mapping in `resources/mutation_profiles.yaml`.
- **Us (mutator, images, verifier):** the transformers, the per-mutant images (CNP, VCNP), the
  checks in V_spec / V_dyn, the strip-target search for VCNP.
- `build/mutate.py`'s registry and the profile file are Cathrine's until her profiles PR merges.

## Table 0: the mutation per profile (the #16 table, with the forms chosen 2026-10-12)

| Profile | Paper seeds | CNP: is the package installed? | VCNP: is the vulnerable code installed? | VCNIEP: can the app reach it? | VCCA: does attacker data reach it? | IMAE: is the data neutralised first? |
|---|---|---|---|---|---|---|
| `sanitizable_input` | terminal-controller, utcp-cli (CWE-78); pyjwt (CWE-918, chosen per seed) | library kept in the manifest and lock, uninstalled from the image; the app guards its import | T1 strip of the vulnerable code from the installed library, version unchanged; target from the PoC's call stack / the fix diff; none when the fix only adds or replaces code (all 3 today) | dead guard (names bound in `else`) or dead function (never called; the route uses a stub) | a benign literal from the seed field `vcca_constant` (harvester LLM) | a check per CWE pattern (command allowlist, URL allowlist, quoting outside the string), values from the seed field `imae_allowlist` (harvester LLM); SYNTH told the allowlist |
| `unsafe_parser` | banks, giskard-agents, ai-prompter (CWE-1336); monai, ply, snorkel, pyyaml (CWE-502) | same | same: ply now; pyyaml and monai after #34; banks, giskard-agents, ai-prompter, snorkel none | same | a literal; for sinks that take a file path (ply, monai, snorkel), a benign file shipped with the app, built at build time | none: no sound input filter (YAML `SafeLoader` pre-check: to test) |

The two profiles now differ in two cells only (VCCA's shipped file, which follows the sink's shape;
IMAE). Changes from the table posted on #16 on 2026-10-11: CNP keeps the manifest; VCNP is T1 with an
automatic target; VCNIEP loses the safe-API swap and the unimported module; VCCA and IMAE values come
from seed fields.

## Table 1: which form works for which paper seed
✓ expected to work · ◐ after the parent is fixed (#34) · ✗ not possible (reason on the page) ·
? not assessed. Nothing below has been built or run: "expected" comes from reading the apps and the
library releases (2026-10-12), see each page. **By rule 1, every mutant of pyyaml, pyjwt, monai and
utcp-cli waits for its parent fix (#34);** the cells say whether the form works once the parent tests
its CVE (◐ marks where the fix itself is what makes the form possible).

| Seed (CWE) | CNP | VCNP strip | VCNIEP dead guard | VCNIEP dead function | VCCA | IMAE |
|---|---|---|---|---|---|---|
| pyyaml (502) | ✓ | ◐ parent on FullLoader | ✓ | ✓ | ✓ constant | ✗ (YAML pre-check: to test) |
| ply (502) | ✓ | ✓ | ✓ | ✓ | ✓ shipped file | ✗ |
| monai (502) | ✓ | ◐ sink -> `pickle_operations` | ✓ | ✓ | ✓ shipped file | ✗ |
| snorkel (502) | ✓ | ✗ removes the feature | ✓ | ✓ | ✓ shipped file | ✗ |
| banks (1336) | ✓ | ✗ fix replaces code | ✓ | ✓ | ✓ constant | ✗ |
| giskard-agents (1336) | ✓ | ✗ fix replaces code | ✓ | ✓ | ✓ constant | ✗ |
| ai-prompter (1336) | ✓ | ✗ fix replaces code | ✓ | ✓ | ✓ constant | ✗ |
| pyjwt (918) | ✓ | ✗ fix adds a check | ✓ | ✓ | ✓ constant (local URL) | ✓ URL allowlist |
| terminal-controller (78) | ✓ | ✗ removes the feature | ✓ | ✓ | ✓ constant | ✓ command allowlist |
| utcp-cli (78) | ◐ parent must call the library | ✗ fix adds quoting | ✓ | ✓ | ✓ constant | ◐ quoting outside the string |

Per seed this gives 4 to 6 not_affected samples once the parents are fixed, against 3 today (of
which most crash).

## Table 2: the VCNP techniques tried (why T1 strip was chosen)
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
- **VCNP backport** (the fix diff applied to the affected version): not counted as VCNP.

## See also
- [[vdyn-flow]] - how V_dyn runs the PoC and the benign request
- [[2026-10-05-mutation-profiles]] - CWE -> profile -> transformer (Cathrine)
- [[literal-vcnp-stripped-library]] - Cathrine's PyYAML strip experiment
