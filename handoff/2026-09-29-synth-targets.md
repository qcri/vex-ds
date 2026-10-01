---
topic: one seed-driven synthesizer with app and PoC as separate targets
status: in-progress
owner: claude (synth-targets session, 2026-09-30)
created: 2026-09-29
branch: claude/synth-targets
---

> **Design points 1 and 2 of 5**: (1) a single prompt **builder**, assembled from the seed and
> never carried as prose inside it; (2) **app** and **PoC** as two independently requestable
> synth tasks. They are one handoff because they are the same refactor of the same two files —
> splitting them would put two claimed handoffs on `build/synth.py`, which AGENTS.md forbids.
> The five: 0 fixture-poc-double-launch · 1+2 this · 3 poc-form · 4 vdyn-probes.

## Goal
Collapse `build/synth.py` and `build/synth_transitive.py` into one synthesizer whose prompt is
**assembled from seed fields, never carried as prose inside the seed**, and make **app** and
**PoC** two independently requestable targets (`vexds synth --target app|poc|both`).

Design and open questions: `wiki/suggestions/synth-targets.md`. **Review first, then a
decision page** (`wiki/decisions/`) before any code, per AGENTS.md.

## Current state (what is done, what is verified)
- Nothing changed. Design drafted and reviewed against the code.
- Verified: `synth.prompt_template` is read in **exactly one place** (`synth.py:244`). Nothing
  else in the pipeline touches it.
- Verified: `run.py:402` already adapts `TransitiveSynthOutput` → `SynthOutput`, and everything
  downstream (`cli/`, `mutate`, `obfuscate`, `progstore`) consumes `synth.app_py` as a single
  string. Keeping an `app_py` property on the new result type avoids touching all of that.
- Verified: `prompt_id` carries ad-hoc strings for "not generated" (`run.py:153`, `:418`), and
  `evaluate/metrics/rq1.py:67-81` collects them as a flat set.
- Key design point: **the two targets are asymmetric.** The app is a function of the seed
  alone; the PoC is a function of the seed *and* a concrete app.
- Key design point: **the prompt states the expected effect, never the observable the verifier
  checks** (suggestion page §C), so the generator is not handed its own rubric.
- Q1 (the ablation) decided by the user: two calls, not a combined default
  (`wiki/decisions/2026-09-29-vdyn-rework.md` §1).
- **2026-09-30 review pass:** line references re-checked against `claude/poc-form`
  (`46220e3`), all unchanged. The "Review" section of `wiki/suggestions/synth-targets.md`
  records the findings. Its first version (`1c62095`) had four errors, since corrected there.
  - Q3 **answered by the user**: no reference payload. The PoC is a script and
    `canonical_payload` is no longer carried. Three code consumers remain (`run.py:149`,
    `run.py:319`, `synth_transitive.py:172`), listed in the Review.
  - Q2 **answered by the user**: the PoC prompt sees the whole app dir (app.py + wrapper).
  - Q4 **answered by the user**: nested `synth: {app, poc}` map replacing the flat keys;
    `spec/models.py` may be edited (seed-split owner reconciles after). Previously open:
    additive flat fields vs nested map. Either needs a field on
    `spec/models.py::Provenance`, because it has no `model_config` and pydantic drops unknown
    keys (`synth_backend` is already dropped from every committed sample). Whether the
    `spec/models.py` freeze covers the sample models is **unconfirmed**.
  - App interface **partly derivable**: port/transport/method/path/content-type are structured
    for all 20 seeds. The body format is not, for 7 (base64 in prose for 3 direct deser seeds,
    JSON keys only in `canonical_payload` for 4 transitive seeds). Whether the body format
    belongs in the declared interface: **answered by the user, no**. It is the app's own
    choice, and the PoC reads it from the app source.
  - Found: 4 transitive seeds' `canonical_payload` names `/tmp/vexds_pwned` while the seed
    checks `/tmp/vexds_hit_f7_N` (drift).

- **2026-09-30: rebased onto `claude/vdyn-probes` (`88b1557`)**, which is verified and closed,
  per the user. `build/writer.py` is therefore free for the provenance change. vdyn-probes
  left one question to this work: whether the synth prompt keeps naming the marker path, or a
  probe watches a region instead (`wiki/suggestions/vdyn-probes.md`, "named path vs watched
  region"). Asked the user.

- **2026-09-30: three remaining questions answered by the user**, folded into the decision
  page (decisions 5 and 6):
  - Marker path: **watched-region probe** — the synth prompt names no path; a new probe fires
    on any new file under a watched dir. New verify-side code, honours §C. vdyn-probes had
    agreed the effect-not-check rule and left only this sub-question to us.
  - Provenance entry for a target not generated this run: **plain marker** (`staged`, or a
    `reused` marker naming its origin), not the frozen dataset's model carried forward.
  - Each target entry holds **`prompt_id` + `model`** only; tokens stay in `metrics.json`.

- **2026-09-30, design closed with the user** (decision page, decisions 5 and 7-11): prompt
  from structured fields only (`prompt_template`/`sink_recipe` no longer read); §C reworded;
  dedicated watched-dir probe, `fs_marker` kept as supporting; effect line in `probes.yaml`;
  golden prompt snapshots committed (`tests/fixtures/golden_prompts/`). Two small items still
  open there: `expected_effect`'s place in the prompt, and the watched directory's path.
- **Test environment gotcha:** plain `pytest` in this worktree imports `vexds` from the MAIN
  checkout. Run `PYTHONPATH=src .venv-host/bin/python -m pytest -m "not slow"`. With that:
  229 passed, 10 deselected, 0 failed (2026-09-30).

- **2026-09-30, coding started. Two units committed, offline-green (394 passed):**
  1. `2902580` — the watched-directory probe (`fs_region`), `fs_marker` kept as supporting,
     `effect_for(seed)` accessor, `probes.yaml` effect lines. `tests/unit/test_region_probe.py`.
  2. `924e817` — `build/prompt.py`: one builder, `app`/`poc` targets, structured fields only
     (no `prompt_template` / `sink_recipe` / `canonical_payload`). Golden snapshots
     regenerated (app+poc per seed) as the review diff. `tests/unit/test_prompt_builder.py`.
  Test gotcha: run `PYTHONPATH=src .venv-host/bin/python -m pytest -m "not slow"`, else pytest
  loads `vexds` from the MAIN checkout, not this worktree.

- **2026-10-01, implementation done except removal and Docker.** Commit `9114e00` wires the
  two-call flow through `run.py`, `cli`, `writer`, `progstore`, `dyn`, `rq1`, adds `vexds synth`,
  and updates fixtures/tests. Offline suite: 461 passed, 10 deselected (Docker). Choices I made
  without asking are listed as decision 14 of the decision page.

- **2026-10-01, old synthesizer deleted** at the user's request (`synth_transitive.py`, and
  the old `run_synth` / `_build_messages` / `SynthOutput` / `_run_poc_builder` /
  `PocBuilderError` in `synth.py`). Offline suite 461 passed. Left: the Docker tests
  (updated, unrun), the seed-schema fields (seed split), and a first live synthesis run.

- **2026-10-01, plan for the CLI payload builder and the PoC behaviour probe** is decisions 15
  and 16 plus the phase table of the decision page. Phase A is in progress; B and C wait for Docker.

- **2026-10-01, phase A of the CLI payload builder / PoC audit plan done** (`8e85327`).
  `poc.py` is a client (http) or a payload builder (stdin/argv/file/env), the role fixed by
  `spec.models.poc_role(seed)` and read by both the prompt builder and V_dyn so they cannot
  disagree. Found and fixed in review: the builder-role PoC prompt used to say "a client,
  V_dyn already launched the app" even for a CLI seed, which was wrong -- it now gets its own
  rules. Every `poc.py` run goes through a new audit-hook runner; the `poc_client` probe
  flags a script that writes a file or spawns a process, and `blame()` sends that back to the
  PoC. Offline suite: 505 passed. Phase B (rewrite the 4 Docker CLI-transport tests, run
  `make test-slow`) and phase C (delete the old string machinery) still need Docker.

## Next steps
0. **Decision page written**: `wiki/decisions/2026-09-30-synth-targets.md`. Three
   implementation details there are still open for the user (writer.py ownership, the `app`
   entry for staged/reused apps, which fields each target entry holds).
   Previously: user decides Q4 and the `spec/models.py` freeze scope
   (see the Review section). This blocks the decision page and all Phase 2+ code.
1. Reviewer / user answers the four questions at the end of the suggestion page — especially
   **is the ablation worth two calls per seed**, which decides whether `--target` is a
   research instrument or only a retry optimisation.
2. Decision page, then implement in the phases listed there.
3. Golden-prompt snapshots (all 20 seeds × both targets, rendered with **no LLM call**) are the
   review artifact for the prompt change — commit them so the diff is readable text.

## Gotchas / do not repeat
- **The artifact your `poc` target must emit is now defined and running.** poc-form landed
  the V_dyn side on branch `claude/poc-form` (2026-09-30): V_dyn runs a `poc.py` client for
  every seed, and `vexds.verify.dyn._GENERATED_POC_CLIENT` is the reference implementation of
  the contract your synthesised script has to satisfy — argv `--benign`, the
  `VEXDS_POC_SPEC` / `VEXDS_POC_BODY` / `VEXDS_POC_PORT_UP` / `VEXDS_NONCE` environment,
  stdlib only, never starts `app.py`, exit code is not the oracle. Emit a script that meets
  it and V_dyn needs no further change to run it. `tests/integration/test_poc_client.py`
  already asserts the client-not-driver property over the AST; point it at your output too.
  Note that the string-PoC machinery (`poc_builder`, `_run_poc_builder`, `poc_kind`) is
  **still there** — poc-form could not delete it without touching the frozen schema.
- **Do not migrate the seed YAMLs from this work.** A colleague is splitting the seed file
  into app / poc / verifier files; deleting `prompt_template` and dissolving `PocSpec.transport`
  is part of that migration. Two work items rewriting the same 20 files is what AGENTS.md
  forbids. Hand them the field→file table in the suggestion page ("Mapping to the seed-file
  split") instead.
- Field names are provisional until that split lands.
- **Expect the direct arm's admission rate to drop.** Its prompts are hand-tuned per fixture.
  That is the expected result, not a regression — but do not discover it by surprise mid-run.
- Branch `claude/consistency-fixes` had uncommitted edits by another session in
  `store/progstore.py`, `store/replay.py`, `build/run.py`, `Makefile` (2026-09-28). This work
  touches `run.py`. Coordinate before starting.
  **2026-09-30: checked.** Those edits are now committed (`bd8d895`, same message on both:
  "Fix v3 leftovers found by a consistency pass"), and the `run.py` portion of that commit
  (`DEFAULT_COST_IN`/`DEFAULT_COST_OUT` lowered, `SEEDS_DIR` made `Path | None` with no
  default) is **already present, byte-for-byte, in `claude/poc-form`'s `run.py`** under a
  different commit hash (`b14399c`, this branch's base) — the two branches converged on the
  same fix independently. No outstanding conflict on `run.py` as of this branch's tip.
- After changing framework code: `docker rmi` the `*-v<version>` images, then `make test-slow`.

## Branch and merge protocol
- Branch `claude/synth-targets` in its own `git worktree`.
- **Merges last** of the four.
- **Blocked by** `handoff/2026-09-29-poc-form.md` (the `poc` target emits `poc.py`).
- Needs one thing from `handoff/2026-09-29-vdyn-probes.md`: agreement on the effect-not-check
  rule (§C). Nothing else.
- Does **not** touch `verify/dyn.py` at all, so it has no region conflict with the other two.
  It does share `build/run.py` with poc-form — that is the file to watch.
- **Do not touch `src/vexds/spec/models.py`** until the seed-file split lands. The section
  catalogue and prompt builder can be built against current field names behind a thin accessor.
- **Docker images are global, not per-worktree.** `make test-slow` needs `docker rmi` of every
  `*-v<version>` image, tagged from `IMAGE_VERSION` in `src/vexds/__init__.py`, identical in
  every worktree. Serialise the runs, or bump `IMAGE_VERSION` for the life of the branch and
  revert before merge.
- **The dataset rebuild and `vexds report` happen once, on `main`, after all four merge.**
  This item is the one that will move the numbers, so it should be the last merge before that
  rebuild.

## Relevant wiki pages and files
- wiki/suggestions/synth-targets.md, wiki/suggestions/poc-form.md, wiki/suggestions/vdyn-probes.md
- wiki/concepts/vdyn-flow.md §1 (the four PoC routes)
- src/vexds/build/synth.py, src/vexds/build/synth_transitive.py
- src/vexds/build/run.py (:149, :153, :168, :340, :402, :418, :533)
- src/vexds/spec/models.py (SynthSpec), src/vexds/evaluate/metrics/rq1.py
