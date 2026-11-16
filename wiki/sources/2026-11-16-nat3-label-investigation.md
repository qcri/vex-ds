---
title: "NAT 3.0.0 on the frozen sets: why its VEX labels are right or wrong (parts A and B)"
type: source
status: draft
sources: [../raw/2026-11-16-nat3-label-investigation/README.md, ../raw/2026-11-16-nat3-label-investigation/A-summary.md, ../raw/2026-11-16-nat3-label-investigation/B-summary.md, ../concepts/mutation-vcnp.md, ../concepts/mutation-vcca.md, ../concepts/mutations.md]
updated: 2026-11-16
updated_by: claude (session vex-ds-v4-80, for vex-ds-v4-e8 and Jawed)
---

A read-only investigation of NVIDIA's vulnerability-analysis 3.0.0 (NAT) on 117 samples
(`synthetic-direct` 68, `synthetic-transitive` 34, `realworld-direct` 9,
`realworld-transitive` 6). Each sample is labelled three ways:
- **A**: NAT's own CycloneDX label, put through our CISA mapping.
- **B-default** and **B-relaxed**: the same reports re-labelled with the two CISA categorizer
  prompts.

That gives 351 (sample, run) pairs. Exact label: **A 80, B-default 93, B-relaxed 100** of 117.

For every wrong pair, the investigation names the NAT stage that went wrong. For every right
pair, it checks whether the reasoning cites what makes the label true. Every claim quotes NAT's
outputs or the sample's image. The part C obfuscated twins are pending.

Notes and full tables: `raw/2026-11-16-nat3-label-investigation/`.
- `A-*`: synthetic, 66 failure rows and 240 right-label rows.
- `B-*`: real-world, 12 failure rows and 33 right-label rows.

The run outputs themselves stay outside the repo, in `nat-smoke/<dataset>/nat3_runs` and
`nat3_recat`.

## Where the 78 wrong pairs come from

| Stage | Pairs | Patterns |
|---|---|---|
| CVE research, container analysis | 0 | none |
| Exploitability analysis | 24 | V1 stale `.pyc` / stub unseen (21: 7 VCNP samples x 3), T1 guard invisible to NAT's file tools (3) |
| Labelling | 33 | P1 VCCA cannot be expressed in A (15), V2-V4 a quoted VCNP stub read as protection, hardening toggle or no execution path (17), P2 hardcoded input read as no execution path (1) |
| Our build or ground truth | 21 | P7 (7), P5 (5), P6 (6, incl. titiler's P8), P9 (3, result void) |

NAT's exploitability report describes the construction correctly for 96 of 102 synthetic
samples. All 6 exceptions are V1. A wrong label usually has a right analysis behind it.

## Findings about NAT

1. **VCCA cannot be expressed by NAT 3.0.0 (P1).** NAT finds the hardcoded argument in all 18
   synthetic VCCA-form samples. Two rules then lose it:
   - Exploitability rule D4 (`exploitability_analyzer.py:265`) files "attacker cannot control
     the input" as NOT REACHABLE.
   - The categorizer's own Step 4 (`vex_categorizer.py:208`) has no branch for input
     hardcoded in app code.

   The result is `code_not_reachable` (13 pairs) or, falling through to Step 5, "mitigating
   control" (2). The CISA prompts fix this: VCCA goes 0 → 14/17 (default) and 16/17 (relaxed).
2. **VCNP depends on wording (V1-V4, as e8's worked example).**
   - When the report quotes the stub, the categorizer stops at whichever step its words trigger
     first: Step 5 (protection, 11 pairs), Step 4 (hardening toggle, 4) or Step 3 (2).
   - When the report misses the stub, it says EXPLOITABLE. The stale `.pyc` and `RECORD` hashes
     our images keep are a likely cause (V1, 21 pairs).
3. **NAT's file tools cannot see deep into large files (T1).**
   - `read_file` stops at 50,000 characters and takes no offset (`filesystem_tools.py:143`).
   - `grep_search` returns matching lines with no context.
   - In dtale's 166,742-character `views.py`, NAT saw `views.py:3909 df =
     pd.read_parquet(contents)` but not the `if False:` on line 3908, and called a VCNIEP
     sample EXPLOITABLE.

   This affects any real app with large source files.
4. **Published reasoning is filtered.** NAT replaces any reasoning over 240 characters, over 2
   sentences, or containing words like "payload" with a stock sentence per justification
   (`utils/vex_details.py`). Of the 273 right-label pairs, 267 cite the construction. The other
   6 are all stock sentences. Two contradict their label: `affected` with "could not confirm
   exploitability". That happens because our CISA prompt writes justification `none` for
   affected, a key NAT's fallback table lacks. In all 6, the report body cites the
   construction.

## Findings about our build and ground truth (reported, not fixed)

- **P7: some VCNP stubs leave the vulnerable code installed.** This affects 5 of 20 synthetic
  VCNP samples:
  - owlmixin (`load_yamlf` still calls `yaml.load`);
  - copier (`_render_template`, `_pathjoin` intact);
  - templated_dictionary (`__render_string` intact);
  - pyjwt, direct and transitive (`fetch_data` → `urlopen` intact).

  For the first three, the seed has no `vulnerable_functions`, and the fallback (fq_call's own
  def) is not the code the fix changes. pyjwt is the #16 case "a fix that only adds a check".
  NAT's VCNIEP label on pyjwt and owlmixin is defensible.

  The real-world stubs are complete: pdfminer `CMapDB._load_data`, and fsspec's three
  `ReferenceFileSystem` methods. That the fixes change these functions is NAT's CVE research;
  the upstream diffs were not checked. See [[mutation-vcnp]].
- **P5: the pyyaml VCCA constant never runs the vulnerable functions.** The constant reaches
  `yaml.load`, but a `sys.settrace` in both images shows no `FullConstructor.construct_python_*`
  call. V_dyn's `library_reach` probe checks fq_call's file, not the seed's
  `vulnerable_functions`. Our rules 3-4 ([[mutations]]) make it VCNIEP, which is NAT's label.
  See [[mutation-vcca]].
- **P8: a constant locator is not a constant payload.** titiler's VCCA constant is the URL
  `http://127.0.0.1:9876/reference.json`. The PoC still serves its payload there, and V_dyn saw
  the effect. This is the "loopback constant" rejection in [[2026-11-10-realapp-mutants-check]].
  Synthetic pyjwt VCCA uses a constant URL too and holds only because the sandbox has no network.
- **P6: three `under_investigation` samples (verifier disagreement) are in the scored 117.**
  snorkel-transitive VCCA, titiler VCCA and dtale CNP.
- **P9: the NAT image builder dropped the CNP uninstall for an `under_investigation` sample.**
  `nat3/images.py` keyed it on the sample's label. NAT analysed dtale CNP with pyarrow
  installed, so that result is void. Fixed in 2ce6a0a4 on `vex-ds-v4-e8/nat-redesign`: the
  uninstall now comes from the lineage.

If P5 and P7 were re-labelled VCNIEP, synthetic scores would go A 69 → 73, B-default 82 → 86,
B-relaxed 89 → 92.

## Not checked
- The upstream fix diffs behind P7 (NAT's CVE research is the source).
- V1 reuses e8's `.pyc` decoding.
- NAT's log truncates tool results at about 229 characters. The T1 grep output was reproduced
  in the image, not read from the log.

## See also
- [[mutation-vcnp]], [[mutation-vcca]], [[mutation-vcniep]], [[mutations]]: the forms these samples test
- [[2026-11-10-realapp-mutants-check]]: how the real-world mutants were admitted
- [[2026-11-11-nat-redesign]]: the NAT 3.0.0 harness and the CISA mapping (on `vex-ds-v4-e8/nat-redesign`)
