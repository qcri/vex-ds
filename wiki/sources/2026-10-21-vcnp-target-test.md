---
title: VCNP target test (2026-10-21): dummy on fq_call vs on the fix-diff function, then fq_call renamed
type: source
status: stable
sources: [../../results/vcnp-targets-2026-10-21/README.md, ../../src/vexds/build/vcnp_dummy.py, ../../src/vexds/verify/vcnp.py]
updated: 2026-10-21
updated_by: claude
---

Two runs on the 4 paper10-direct seeds that have an admitted parent on current code:
- pyyaml, from `results/34-pyyaml-pocv4-2026-10-20`;
- banks, ai-prompter and snorkel, from `results/trial-*-2026-10-20`.

Each run takes the parent's app and PoC and verifies them against the per-CVE image, in which the
installed library file has been rewritten. Plus a static reading of every seed's fix. The outputs
are git-ignored, under `results/vcnp-targets-2026-10-21/` on `claude/mutation-transforms`. Its
README has the per-file guide. The decision this led to is on [[mutation-vcnp]].

## Static: fq_call vs. where the vulnerable code is (affected release, read by hand)
| Kind | Seeds | Example |
|---|---|---|
| fq_call holds the dangerous line | snorkel, monai | `BaseLabeler.load` -> `pickle.load(f)` (`base_labeler.py:144`); `pickle_operations` -> `pickle.loads` (`monai/data/utils.py:441`) |
| fq_call is the door; the dangerous line is below | pyyaml, utcp-cli, terminal-controller, pyjwt | `full_load` -> ... -> `make_python_instance` `cls(*args)` (`yaml/constructor.py:593`); `execute_command` -> `run_command` -> `create_subprocess_shell` (`terminal_controller.py:42`); `PyJWKClient(uri)` only stores the URL, `fetch_data` calls `urlopen` (`jwks_client.py:108`) |
| the flaw is a setting (plain jinja2 `Environment`), the attack runs in fq_call's render | banks, ai-prompter, giskard-agents | `banks/env.py:24`; `ai_prompter/__init__.py:131`; `giskard/agents/templates/environment.py:37`. Note: giskard's fq_call `ChatWorkflow.chat` does not render; `MessageTemplate.render` does |

What each fix changes:

| Seed | Fix | What the fix changes, relative to fq_call |
|---|---|---|
| pyyaml | 5.4, `a001f27` | `FullConstructor.construct_python_module`, `construct_python_object` and `construct_python_object_new`, all below fq_call. The earlier wiki line naming `construct_python_object_apply` was wrong: in 5.3.1, `apply` is already registered only on UnsafeConstructor. |
| banks | 2.4.2, PR #74 | no function, only a module-level import |
| giskard-agents | 0.3.4, `d1ab25f8` | `create_message_environment`, which is **off the app's path**: a dummy there leaves the CVE reachable |
| ai-prompter | 0.4.0, `7e0cbaf` | `Prompter._setup_template`, run in the constructor, before fq_call |
| pyjwt | 2.13.0, `95791b1` | `PyJWKClient.__init__` (the same as fq_call). `fetch_data`'s change belongs to another advisory. |
| utcp-cli | 1.1.2, `5d71bb1` | `_substitute_utcp_args`, two levels below fq_call |
| monai | 1.5.1, `948fbb7` | `pickle_operations` (the same as fq_call) and its callers |
| snorkel, terminal-controller | none | no fix |

## Run 1: dummy body only (name kept), A = on fq_call, B = on the fix-diff function
| Seed | A (fq_call) | B (fix-diff) |
|---|---|---|
| pyyaml | PoC stopped; harmless request: no answer (the app has no try/except, `app.py:10`) | PoC stopped; harmless: `200`, the same as the parent (plain YAML never reaches the `python/object*` constructors) |
| banks | PoC stopped; `500 VEXDS-VCNP` | none: no function to dummy |
| ai-prompter | PoC stopped; `500 VEXDS-VCNP` | PoC stopped; `500 VEXDS-VCNP` (runs on every request) |
| snorkel | PoC stopped; `500 Error: VEXDS-VCNP` | none: no fix |

The dummy is reached by the PoC in every case. None of these mutants is admitted, because the app-only
V_spec and V_stat still find the call to fq_call.

## Run 2: dummy on fq_call, fq_call renamed, app calls the new name
Code: `claude/vcnp-rename`, `979c1a5`.

All 4 seeds were **admitted**: the PoC was stopped, the dummy reached, and the new
library-then-app check (`renamed_dummy_applied`) passed. The in-image V_spec and V_stat passed too,
because the app no longer calls fq_call. The app change is one call:
- `yaml.full_load` -> `yaml.full_load_v2`
- `p.text` -> `p.text_v2`
- `.render` -> `.render_v2`
- `lm.load` -> `lm.load_v2`

Harmless requests behave as in run 1, A column.

## Also found
- **The banks parent is broken on every request.** The app does `run_until_complete(p.text())`, but
  `Prompt.text` in banks 2.4.1 is synchronous. It renders the template (so the exploit fires), then
  raises `TypeError`, and the app answers 500. The seed has no `sink_recipe` (#54 / PR #56).
  `benign_handled` passed because the app answered. Relevant to #49 (status codes) and #52.
- **The PoC's `--benign` client prints nothing on a 500 for banks,** so `benign_answer` was
  unmeasured. For ai-prompter's mutants it was also recorded empty, although a direct run prints
  `500 VEXDS-VCNP`. The cause was not investigated.

## See also
- [[mutation-vcnp]]: the design and the decision
- [[mutations]]
