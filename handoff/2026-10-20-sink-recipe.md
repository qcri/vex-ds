---
topic: the harvester writes a verified sink_recipe, and SYNTH's app prompt uses it (#54)
status: in-progress
owner: claude (with Cathrine)
created: 2026-10-20
branch: claude/sink-recipe
---

## Goal
Issue #54: SYNTH is told only the sink's name and guesses the call; utcp-cli and monai admitted
0 of 15 in Jawed's #34 trial rebuilds (2026-10-20). The harvester (with `--resolve`) has a model
write the sink's call form from the library's real source, checks it by running it in the Docker
sandbox on the affected version with a harmless INPUT (the library function must execute), and
writes it to `synth.yaml` `sink_recipe` with provenance (`by: llm`, `verified: true`) only if the
check passes. Cathrine takes steps 1-2 (write + check); Jawed the trial rebuilds of utcp-cli and
monai.

## Current state (2026-10-20)
Design agreed with Cathrine (2026-10-20): both a `--recipe` harvest switch and a `vexds seed
recipe <seed>` command (prints the YAML; does not rewrite hand-written seeds); opt-in, since it
needs Docker and an LLM key. Implemented in `harvest/recipe.py` (source probe, check probe,
model call with two retries), wired into `facts.py`, both writers and the CLI (`df09dcf`).
19 unit tests (`tests/unit/test_recipe.py`): the check's cases on a fake package (direct, async,
class method, re-implemented call, error before and after the sink, reach function not run),
the source probe, the retry loop with a stub model, both writers end to end into
`verified_recipe()`. Offline 1234 passed.

## Next steps
1. `make test-slow` on fresh images; re-harvest the 10 paper CVEs main vs branch without
   `--recipe` (nothing may change).
2. A live run (needs the judge key): `vexds seed recipe` on Jawed's re-keyed utcp-cli
   (`CliCommunicationProtocol.call_tool`) and monai (`pickle_operations`) seeds from
   `claude/mutation-transforms`; hand him the recipes for his rebuilds (#54).
3. PR, after Cathrine's OK on the live results.

## Gotchas / do not repeat
- Clash check before each step: `spec/v2.py` is also on `claude/v2-mutation-forms`, `test_harvest.py`
  on `claude/mutation-transforms` (both Jawed's, 2026-10-20).

## Relevant wiki pages and files
- wiki/decisions/2026-09-30-synth-targets.md (decision 20), wiki/decisions/2026-09-29-seed-harvester.md
- src/vexds/harvest/resolve.py, facts.py, emit_v2.py, emit_legacy.py; src/vexds/build/prompt.py; src/vexds/spec/v2.py
