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

## Current state
Claimed; design next (read the resolve sandbox, decision 20, `verified_recipe`).

## Next steps
1. Design: prompt, sandbox check, what is written, what is recorded on failure. Show Cathrine.
2. Implement, unit tests, `make test-slow`; re-harvest the 10 paper CVEs main vs branch.
3. Recipes for utcp-cli and monai; hand to Jawed for the rebuilds.

## Gotchas / do not repeat
- Clash check before each step: `spec/v2.py` is also on `claude/v2-mutation-forms`, `test_harvest.py`
  on `claude/mutation-transforms` (both Jawed's, 2026-10-20).

## Relevant wiki pages and files
- wiki/decisions/2026-09-30-synth-targets.md (decision 20), wiki/decisions/2026-09-29-seed-harvester.md
- src/vexds/harvest/resolve.py, facts.py, emit_v2.py, emit_legacy.py; src/vexds/build/prompt.py; src/vexds/spec/v2.py
