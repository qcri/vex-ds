---
topic: the harvester writes a verified sink_recipe, and SYNTH's app prompt uses it (#54)
status: done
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

Live runs (`wiki/raw/2026-10-20-sink-recipe-live/`): run 1 found two parser bugs (a code block
before the JSON; the harmless INPUT as plain text), fixed in `3b997a1`; run 2 found the model
guessing import paths, fixed in `a43ffa0` (the sink's import line and its module's imports in the
prompt). Run 3 (prompt v3): utcp-cli and monai both verified on attempt 1. 27 recipe tests,
offline 1242 passed.

`make test-slow` on fresh images: 1272 passed, 1 skipped. PR #56 opened 2026-10-20 (Jawed
reviewing); both recipes posted on #54 for his rebuilds.

## Closed 2026-10-25
#56 merged (2044e34) after Jawed's approval; his follow-up comments are on `claude/recipe-followups`.
What remains is his: rerun `vexds seed recipe` on monai (`--reach pickle.loads`), utcp-cli and
terminal-controller, switch the #57 seeds to the generated recipes (`by: llm`), and keep `by: human` where
a run does not verify. The check and its history: `wiki/decisions/2026-09-29-seed-harvester.md`,
`wiki/sources/2026-10-25-recipe-generation.md`.

## Next steps
- Jawed's review of #56 and his rebuilds of utcp-cli and monai with the recipes.
- After merge: recipes for the other seeds (`vexds seed recipe` over paper10-direct), as #54 step 4.

## Gotchas / do not repeat
- The model is the judge's (`VEXDS_RECON_MODEL`); the run needs the main checkout's `.env` in the
  environment (`set -a; . <repo>/.env; set +a`), since `judge._load_env` reads `.env` at the code's
  repo root and a worktree has none.
- Clash check before each step: `spec/v2.py` is also on `claude/v2-mutation-forms`, `test_harvest.py`
  on `claude/mutation-transforms` (both Jawed's, 2026-10-20).

## Relevant wiki pages and files
- wiki/decisions/2026-09-30-synth-targets.md (decision 20), wiki/decisions/2026-09-29-seed-harvester.md
- src/vexds/harvest/resolve.py, facts.py, emit_v2.py, emit_legacy.py; src/vexds/build/prompt.py; src/vexds/spec/v2.py
