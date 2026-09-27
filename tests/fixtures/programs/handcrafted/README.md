# Handcrafted end-to-end example

This directory contains the inputs required to run the full pipeline
without invoking the LLM-driven Synth stage. It exists so that a
reader cloning the repository can reproduce a labeled sample set
without an API key.

## Files

- `app.py` — a reference program that uses PyYAML 5.3.1's default
  `yaml.load` to parse attacker-controlled HTTP input. Stands in for
  the output of `Synth` for the example.
- `poc.body` — the canonical PoC payload (the YAML body whose
  deserialization triggers the side-effect that V_dyn observes).

## What the example demonstrates

Running `make example` from the repository root drives the
verification, mutation, and obfuscation stages of the pipeline using
these inputs:

  1. **V** on the reference program emits an `affected` sample with a
     positive execution trace (the side-effect is observed when the PoC
     is fired against the program running inside the per-CVE venv).
  2. **Mut** applies each $T_\Delta$ transformation registered for the
     seed's category (`deserialization`), producing three
     `not_affected` samples, one per VEX justification:
     - `vulnerable_code_not_present`
     - `vulnerable_code_not_in_execute_path`
     - `vulnerable_code_cannot_be_controlled_by_adversary`
  3. **Obf** applies each registered obfuscator (`rename_locals`,
     `alias_imports`) to every admitted sample, producing held-out
     variants whose ground-truth label is inherited from the parent
     by construction.

The resulting samples are written to `examples/output/` as JSON files
conforming to the paper §4 sample schema.

## What this example does NOT demonstrate

- The Synth stage itself (LLM call). To exercise that, set
  `OPENAI_API_KEY` and run `make smoke` instead.
- Cross-CVE generalization. The seed used here is PyYAML
  CVE-2020-14343; a second seed for a different CWE / category is
  out of scope for this example.
