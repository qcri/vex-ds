---
title: Schema v2 aligned with the SYNTH and V_dyn rework (four files, no exploit in the seed)
type: decision
status: stable
sources: [../../src/vexds/spec/v2.py, ../../src/vexds/harvest/emit_v2.py, ../../src/vexds/harvest/facts.py, ../../tests/unit/test_harvest.py]
updated: 2026-10-12
updated_by: claude
---

**Decision.** Schema v2 (`spec/v2.py`, the proposal on issue #12) changes in four places, so that a
harvested seed fits the pipeline Jawed's `claude/synth-targets` branch builds. Agreed between
Cathrine and Jawed on 2026-10-04 (points P4, P5, P7 and P8 of
`handoff/2026-10-01-align-with-cathrine.md` on `claude/align-with-cathrine`).

**Why.** After the rework SYNTH writes the PoC (`poc.py`) for each program, and V_dyn checks an
effect through probes (a watched directory, a canary service), not a named file. A seed that carried
a payload and a canary path described a pipeline that no longer exists.

## What changed

| Point | Before | Now |
|---|---|---|
| P4, the PoC | `poc.yaml`: an `[llm]` `payload` (must contain `{canary}`) plus the transport | **no `poc.yaml`; v2 is four files.** No exploit in the seed. How the app is started and reached (entrypoint, transport, http, argv template, env var) is `synth.yaml` `app.launch` |
| P5, the canary | `verification.v_dyn.canary`, a per-seed path, "the single source of truth"; no other file could contain it | **removed**, with that rule. The seed says only `v_dyn.witness` (`filesystem` or `ssrf_canary`); where the effect is looked for belongs to the probe catalogue |
| P7, `sink_recipe` | required `[llm]` field; harvested empty and `unverified`, so no harvested seed could be built | **optional**, outside `unverified`. If present, its provenance must say `verified: true`: a recipe is kept only once running it confirmed it. Since decision 20 (#33), SYNTH's app prompt shows a verified, model-written recipe |
| P8, `fq_call` | any form (`PyJWKClient`, `yaml.load`, `pkg.mod.func`) | **always two parts, `Head.name`**, checked on load. A method keeps its class (`PyJWS.decode`); a function or class takes the last segment of the module a consumer imports it from (`yaml.load`, `jwt.PyJWKClient`) |

A seed directory that still has a `poc.yaml` fails to load, with a message.

**A reference seed:** `tests/fixtures/seeds_v2/ply-cve-2025-56005/` is a complete, buildable v2
seed, every field commented: what the harvester should produce for that CVE once every field is
right. Seeds are made by the harvester (Cathrine, 2026-10-12), so this is the target its output
is measured against, not a template to fill in. `tests/unit/test_seed_v2_example.py` keeps it
valid, checks its sink and verifier settings against the paper seed they come from, and (a `slow`
test) compares it with the harvester's live draft: the facts must match; the 8 fields where the
draft still differs (the function pick, the verifier engine and mode, the port and path) are listed
as `KNOWN_GAPS`, and the test fails when one of them gets fixed, so the list stays honest.
Writing it found one gap: an `[llm]` list that is correctly empty (ply has no safe callable) could
never count as checked. An empty list now counts as set when its provenance says `verified: true`;
`None` and `""` still count as unset.

## In the harvester

- `emit_v2` writes four files, with `app.launch` set to the default (HTTP, port 8000) and no
  `sink_recipe`.
- `witness` comes from the CWEs (CWE-918 gives `ssrf_canary`), not from the class default.
- `facts.fq_call_form` writes the pick as `Head.name`, in both formats; `Harvest.fq_call_head_from`
  says where the head came from. Only `--resolve` knows the **public** import path
  (`jwt.PyJWKClient`, defined in `jwt/jwks_client.py`); without it the head is the package's import
  name and the draft says "guessed".
- The current-format writer still writes `side_effect_path`, `canonical_payload`,
  `prompt_template` and a `sink_recipe` placeholder: the `Seed` model on `main` requires or reads
  them until the rework's own model change (P5, P9). Since decision 20 it keeps writing
  `sink_recipe`, with `sink_recipe_provenance` once the harvester generates and run-checks recipes.

## Not done here

- Generating a `sink_recipe` and confirming it by running it: needs the sandboxed resolver (#28).
- The fixed-version check (P6): `library.fixed_version` stays a fact; the check is Jawed's to add.
- Per-seed ports and one set of `app.launch` defaults (the paper seeds use 8200-8236 and `/parse`;
  the harvester writes 8000 and `/`): left open in P4.
- `exploit.kind` / `exploit.effect` in `seed.yaml`: removed by PR #26, not here.
- Transitive seeds: since #33 a current-format transitive seed needs an `app:` block and
  `reach_via`; v2 does not require them for a synthesized transitive seed. Issue #37.
- One provenance shape: #33's `RecipeProvenance` is `{by, model, prompt_sha, verified}`; v2's
  `Provenance` has more fields; P11 asks for `prompt_id` and `version` on both.

## See also
- [[2026-09-29-seed-harvester]]
