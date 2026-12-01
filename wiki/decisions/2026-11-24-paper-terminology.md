---
title: Paper terminology, one name per thing
type: decision
status: stable
sources: [../../src/vexds/spec/v2.py, ../../src/vexds/build/writer.py, ../../src/vexds/build/run.py, ../../src/vexds/verify/stat.py]
updated: 2026-11-24
updated_by: claude (for Jawed)
---

The paper had several names for one thing, and one name for several things.
For example, "source" meant the parent sample, the taint source and the advisory.
"Oracle", "role" and "witness" each had two meanings. Jawed chose one name for each
of the ten worst collisions, listed below. **The paper has not been edited yet.**
All ten will go in one pass. If you write a section of the paper, please use these
names from now on, and keep the code names in `code` font where you quote a field.
Decision 5 is still provisional.

## Quick reference

| Say | Not | Code / data name |
|---|---|---|
| consumer (real-world / synthesized) | application, app, driver, supplied consumer | `app.py`, `--reuse-app`, seed `app:` block |
| (obfuscated) variant | twin, held-out sample | "twin" in the code; folder `<parent>.obf-<id>`, `provenance.held_out: true`, `provenance.obfuscation.parent_sample_id` |
| parent | source (for lineage) | `parent_sample_id` |
| label ν = ⟨σ, j⟩ | label including the witness | `status`, `justification` |
| target label / label / emitted status | proposed / imposed / admitted / construction label | none |
| witness w | evidence (for the proof) | `witness` |
| verification record | evidence, cross-check record | `evidence` |
| effect channel, "effect observed" | witness (for an effect detector) | `v_dyn.witness` |
| role (V_dyn, V_stat, V_spec) | oracle (for the property) | `V_dyn` etc. in `provenance` |
| oracle (the tool behind a role) | none | sandbox + probes, CodeQL + Pysa, libcst |
| direction (of a probe) | role (of a probe) | `ROLE_DECIDES_*` |
| api_c, F_c, H_c | c.api, sink, entry point | `sink.fq_call`, `sink.vulnerable_functions`, `sink.harmful_calls` |
| intermediate package M | wrapper, wrapper package, intermediate function | `synth.reach_via` |
| sample, variant, candidate, rejected candidate | canonical sample, rejected sample | one table, `held_out`, `under_investigation` |
| rejection set D_rej, role disagreement | D_disagree, disagreement set, oracle disagreement | `provenance.disagreement`, `admission.verdict: "disagreement"` |

## The ten decisions

1. **Consumer** is the program under test. The consumer depends on L and calls api_c.
   The PoC is a separate script that sends input to it. In VEX terms, the consumer is the
   product and L is the component. A real project is a "real-world consumer"; a generated
   one is a "synthesized consumer". For transitive seeds, the term is "consumer module" plus
   package M. "Application", "app" and "driver" are dropped from the prose. `app.py`,
   `--reuse-app` and the App A-D aliases stay as names.

2. **Obfuscated variant** is the name at first use, then **variant**. A variant is P_o in D_OBF.
   "Twin" does not appear in the paper except for one sentence in the schema part, which says
   the code calls variants twins. A variant's `sample_id` is a fresh `vexds-YYYYMMDD-<hex>` like every
   record; `<parent>.obf-<id>` is its folder name (`store/progstore.py`), and the record points to its parent
   through `provenance.obfuscation.parent_sample_id`. The harvester term
   "transitive twin" (impl.tex, harvester table) is a different concept and stays.

3. **Parent** names the derived-from relation along the whole lineage. P_s is the parent of
   its mutants, and every admitted sample is the parent of its variants. This matches
   `parent_sample_id`. "Source" keeps only three meanings: taint source, advisory source and
   source code. In RQ3, the flip rate is computed over "parents" (it used to say "sources").

4. **Label ν = ⟨σ, j⟩**, with the witness as a separate component, so a sample is
   ⟨P, ν, w, Meta(P)⟩. The label has three qualifiers:
   - **target label**: what the stage aims for, before V;
   - **label**: the label after admission;
   - **emitted status / justification**: what a VEX tool outputs, used in the evaluation only.

   "Impose" survives only as a verb for the method. The RQ3 caption becomes "per label".

5. **Witness** means w only, the proof of the label:
   - for affected, the effect V_dyn observes;
   - for not_affected, the V_spec property;
   - for CNP, the V_spec property plus V_dyn's import check.

   The `evidence` field of `sample.json` holds all three roles' readings for audit. Its name
   in the paper is the **verification record**. The effect detectors (`v_dyn.witness` in the
   code) are **effect channels**. "Evidence" stays as plain English, as in
   "machine-checkable evidence". *Provisional:* the argument for why the witness rests on
   one role while all three roles must pass is still being checked.

6. **Role** means one of V_dyn, V_stat or V_spec, i.e. the property checked. **Oracle**
   means the tool behind a role, and the paper uses it only where the tool matters. Captions
   name the role, for example "V_dyn rejected it", not "an oracle disagreed". For a probe,
   the word is **direction**, not "role". The code's `ROLE_DECIDES_*` names stay unchanged.

7. **Three levels of vulnerable code.** All three symbols share one style; the subscript c
   reads "of CVE c".

   | Symbol | Meaning | Seed field | pyjwt example |
   |---|---|---|---|
   | api_c | the API of L that the consumer calls | `sink.fq_call` (`Head.name`) | `jwt.PyJWKClient` |
   | F_c | the functions of L that the fix changes ("vulnerable functions"; VCNP's dummies) | `sink.vulnerable_functions` | `PyJWKClient.fetch_data` |
   | H_c | the calls inside F_c where the harm happens ("harmful calls") | `sink.harmful_calls` | `urlopen` |
   | M | intermediate package (transitive only) | `synth.reach_via` | none |

   "Vulnerable code" means the code of F_c. "Entry point" means only the program's entry.
   "Sink" stays only in the harvester's own terms (raw sink, sink recipe). The prompt table's
   "how to call the sink" becomes "how to call api_c". The LaTeX macro `\capi` will replace
   `c.\mathit{api}`.

8. **Intermediate package M** is the name at first use, then just "M". The definition reads:
   "In a transitive consumer, L is not a direct dependency: the consumer reaches api_c only
   through an intermediate package M, a direct dependency that imports L. M is generated
   for a synthesized consumer, and is an existing package (e.g. pdfplumber) for a
   real-world one." M.f is the function of M that the consumer calls. "Wrapper" and
   "intermediate function" are dropped.

9. **One table.** D, D_OBF and D_rej are the paper's formal view over a single table, split
   by the `held_out` flag and by status. The terms are:
   - **sample**: an admitted member of D (P_s or P_m);
   - **variant**: an admitted member of D_OBF;
   - **candidate**: anything before V;
   - **rejected candidate**: a candidate V rejected. Never call it a "sample".

   "Canonical" is dropped. The schema part says once: "The released dataset is one table.
   Every sample, variant and rejected candidate is one record in it; a variant is marked
   `held_out`, because the evaluation holds variants out of the default scoring (they serve
   the robustness question), and a rejected candidate carries the status
   under_investigation."

10. **Rejection set D_rej** replaces D_disagree. V rejects a candidate when any role fails.
    D_rej keeps every rejected mutant and variant as ⟨P, ν, δ⟩, where δ is the per-role
    verdicts. A **role disagreement** is the mixed case inside D_rej, where some roles confirm
    the target label and others reject it. The pyyaml VCCA mutant of the 2026-11-22 rebuild
    is one: V_spec and V_stat said yes, V_dyn said no, so it has
    `provenance.disagreement: ["V_dyn"]` and `admission.oracle_agreement: ["V_stat", "V_spec"]`.
    The old name was wrong when all three roles reject: nobody disagrees, but the candidate
    is still rejected. These are **not** in D_rej:
    - rejected SYNTH attempts (SYNTH regenerates them, and they are reported as attempts);
    - variants refused before V;
    - CodeQL and Pysa disagreeing inside V_stat (Pysa is the fallback and either engine
      suffices; `engines_agree` is only recorded, `src/vexds/verify/stat.py:324`).

    In RQ1, the "disagreement rate" becomes the **rejection rate r_rej**, with a breakdown by
    rejecting role. The data field names (`provenance.disagreement`, `admission.verdict:
    "disagreement"`) are kept, and the appendix maps δ to them.

## What follows from this

- **Paper:** one pass over all ten. Nothing changes in the meanings, only the names.
- **Code (small PR, not opened yet):** the captions that `vexds report paper` generates.
  "five canonical samples" goes, "an oracle disagreed; the sample stays under_investigation"
  becomes a role-named sentence, and the Sankey band "disagreement (n)" becomes
  "rejected (n)". The figures and tables are then regenerated.
- **Open check:** the paper's rate is |D_rej| / (|D| + |D_rej|), but the command divides by
  every written record, variants included (`src/vexds/build/run.py:1848`). Both must use
  the same denominator.

## See also
- [[2026-11-17-paper-report]] - the command that writes the captions to change
- [[2026-10-11-justification-definitions]] - the justifications j behind ν
- [[2026-11-10-witness-check]] - what the witness records today
- [[2026-10-25-vcnp-vulnerable-functions]] - F_c as VCNP's dummies
- [[mutation-vcnp]]
