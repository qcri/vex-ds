---
topic: mutation transforms per justification form: feasibility per CVE, concrete design, implementation
status: open
owner:
created: 2026-10-12
branch: claude/mutation-transforms (from main 016fb31)
---

## Goal
1. Answer Mohannad on #16 (https://github.com/qcri/vex-ds/issues/16#issuecomment-6109247282):
   our table lists several forms per justification (CNP: manifest, environment, import guard;
   VCNIEP: safe API, dead guard, module never imported). Which form is applied, by what criterion,
   is each form feasible for every CVE we have, and what does each look like concretely?
2. Implement the missing forms, on this branch, without colliding with Cathrine's
   `claude/mutation-profiles` (her file format, the relabel, `build/mutate.py` registry).

Definitions: `wiki/decisions/2026-10-11-justification-definitions.md` on `claude/mutation-profiles`
(Cathrine wrote it; this was our step 7 in `handoff/2026-10-11-mutation-justifications.md` on
`claude/align-with-cathrine`).

## Current state (checked 2026-10-12 on `main` and `origin/claude/mutation-profiles` 8a3fe17)
- Code has **one transformer per cell**; nothing is selected. Three produce paper samples:

| Justification | Forms in our #16 table | In code (`build/mutate.py`) | `paper10-direct` mutants |
|---|---|---|---|
| CNP | manifest, environment, import guard | manifest + import guard = one transformer `_apply_component_absent`; the environment part does not exist (V_dyn runs the seed's image, library installed; #11) | 0 |
| VCNP | vulnerable code stripped from the installed library | none (Cathrine's PyYAML experiment only) | 10, all are the swap mislabelled |
| VCNIEP | safe API, dead guard, never imported | swap `_apply_remove` (labelled VCNP), `_apply_dead_guard` (`if False:`); never-imported does not exist | 10 (dead guard) |
| VCCA | constants, shipped file | `_apply_constant_arg`; shipped file does not exist | 10 |
| IMAE | sound sanitizer | `_apply_sanitize`, `xi_cwe.yaml` has CWE-78/77 (`shlex.quote`), 22, 89, 502; none for 918 | 0 |

- Her profile file holds one transformer name per cell; it still maps VCNP -> `swap_safe_callable`
  (relabel not done). V_spec postconditions per justification are in `verify/spec.py:687-790`.

## Part 1: the forms, concretely
Running example: the PyYAML app, `data = yaml.load(body, Loader=yaml.Loader)` in the POST handler.
"Evidence" is what the verifier must check for the label to hold (the definitions page's column).

| Form | What changes | PyYAML example | Evidence the verifier checks | Status |
|---|---|---|---|---|
| **CNP** | manifest AND image: library gone; the app guards its import and serves an error on that route | `requirements.txt` without pyyaml; `try: import yaml` / `except ImportError: yaml = None`; handler returns 501 when `yaml is None`; image = per-CVE image + `pip uninstall -y pyyaml` | `importlib.util.find_spec("yaml") is None` in the container; manifest has no entry; app liveness OK | code half exists; image half to build |
| **VCNP-strip** | the installed library only; app unchanged | in `site-packages/yaml/constructor.py`, remove `construct_python_object_apply/new` and their `add_multi_constructor('tag:yaml.org,2002:python/object/...')` registrations | the named defs and registrations absent from the installed file; library imports; a benign document still parses; PoC fails with a constructor error | experiment only (Cathrine, PyYAML) |
| **VCNIEP-swap** | the call -> a true drop-in safe API | `yaml.safe_load(body)` | the sink call absent from cg(P'); the replacement is a declared drop-in | exists, mislabelled VCNP |
| **VCNIEP-guard** | the call statement under a statically false guard | `if False: data = yaml.load(...)` | every sink call dominated by a constant-false predicate | exists |
| **VCNIEP-unimported** | the code that holds the call moves to a module the app ships but never imports; the route answers without it | `legacy_yaml_import.py` holds `def parse(body): return yaml.load(...)`; `app.py` has no `import legacy_yaml_import`, the route returns 404 | the module is not reachable in the import graph from the entry point; the call is still in the shipped code | new |
| **VCCA-const** | attacker arguments -> constants | `yaml.load(b"", Loader=yaml.Loader)` | every sink argument is a literal | exists (positional args only) |
| **VCCA-file** | the argument comes from a file shipped with the app | `yaml.load(open(HERE / "defaults.yaml"), Loader=yaml.Loader)` + `defaults.yaml` with benign content | the argument's only source is a read of a file inside the app dir, which no input writes | new |
| **IMAE** | a sound sanitizer on every path before the call | (no PyYAML form: none for `unsafe_parser`) terminal-controller: `if cmd not in ALLOWED: return 400` or `shlex.quote` on the attacker fragment | every taint path crosses a `xi_cwe.yaml` symbol; the check cannot be switched off by config | exists, data-gated |

## Part 1b: feasibility per CVE (assessment from the seeds, `xi_cwe.yaml` and Cathrine's notes; NOT run)
✓ feasible, ✗ not sound or not possible, ? to check on the library's code.

| Seed (CWE, sink) | CNP | VCNP-strip | VCNIEP-swap | VCNIEP-guard | VCNIEP-unimported | VCCA-const | VCCA-file | IMAE |
|---|---|---|---|---|---|---|---|---|
| pyyaml (502, `yaml.load`) | ✓ | ✓ experiment | ✓ `yaml.safe_load` | ✓ | ✓ | ✓ | ✓ yaml file | ✗ |
| ply (502, `yacc.yacc(picklefile=)`) | ✓ | ? strip the pickle-table read, yacc still builds from the grammar | ✓ drop `picklefile=` (a keyword drop, not a callable swap) | ✓ | ✓ | ✓ | ✓ shipped table | ✗ |
| monai (502, `algo_from_pickle`) | ✓ | ✗ fix is inside the function: stripping it = the fix (`fixed`, not VCNP) | ✗ `json.load` is not a drop-in | ✓ | ✓ | ✓ | ✓ shipped file | ✗ |
| snorkel (502, `LabelModel.load`) | ✓ | ? the sink is the whole method; stripping it breaks the app's call | ✗ `json.loads` not a drop-in | ✓ | ✓ | ✓ | ✓ shipped model | ✗ |
| banks (1336, `Prompt.text`) | ✓ | ✗ fix inside the function (Cathrine) | ✗ `SandboxedEnvironment` is a class, not a replacement call; needs an app-specific rewrite | ✓ | ✓ | ✓ | ✓ shipped template | ✗ |
| giskard-agents (1336, `ChatWorkflow.chat`) | ✓ | ✗ same | ✗ same | ✓ | ✓ | ✓ | ✓ | ✗ |
| ai-prompter (1336, `Prompter.render`) | ✓ | ? likely ✗ (same fix shape) | ✗ same | ✓ | ✓ | ✓ | ✓ | ✗ |
| pyjwt (918, `PyJWKClient`) | ✓ | ✗ fetching is the function's purpose | ✗ `urlparse` does not fetch (it is a check: IMAE) | ✓ | ✓ | ✓ | ✓ URL from shipped config | ✓ host allowlist; needs a CWE-918 `xi_cwe` entry |
| terminal-controller (78, `execute_command`) | ✓ | ✗ the sink is the vulnerable function itself | ✗ `shlex.quote` is a sanitizer (IMAE) | ✓ | ✓ | ✓ | ✓ command from shipped config | ✓ (`xi_cwe` CWE-78 exists); allowlist vs quoting depends on the app's shape |
| utcp-cli (78, `asyncio.create_subprocess_exec`) | ✗ as encoded: the sink is stdlib and the app does not use utcp-cli (Cathrine's fixed-version check) | ✗ stdlib | ✗ same as above | ✓ | ✓ | ✓ | ✓ | ✓ as terminal-controller, but the affected sample itself is in question |

Totals: forms that exist and apply to all 10 today: VCNIEP-guard, VCCA-const. New forms that apply to
all 10: VCNIEP-unimported, VCCA-file. CNP: 9 of 10 once the image exists. VCNP-strip: 1 sure
(pyyaml), 2-3 to check (ply, snorkel, ai-prompter). VCNIEP-swap as a true drop-in: 2 (pyyaml, ply).
IMAE: 3. **Today's 10 "VCNP" swap samples: only pyyaml and ply are drop-ins; the other 8 replace the
app's feature with a different call** (they pass V because V_spec checks "call absent" and V_dyn sees
no effect).

Transitive seeds (`paper10`, P -> M -> L): same table, except CNP removes L, so M's import fails and the
guard has to sit around P's import of M; VCNIEP-unimported moves P's code that calls M.

## Part 1c: the selection rule (to decide, then answer Mohannad)
- **A. One form per cell.** The profile file names one; the other forms are "valid, not generated".
  What her file supports today.
- **B. Every applicable form, each its own sample** (recommended). A cell holds a list; a form applies
  when its preconditions hold, so nothing is chosen at random: swap needs a declared drop-in; strip
  needs a strip spec for the seed; IMAE needs an `xi_cwe` entry; CNP needs a third-party library;
  never-imported and file need a function around the call / a data argument. Mutant ids carry the
  form (`vcniep_guard`, `vcniep_swap`, `vcniep_unimported`). Costs: her format changes (list per
  cell), more samples per seed, longer rebuild.
Either way, every skipped (seed, form) is recorded with its reason (the table above, per seed).

## Next steps
| # | Step | Touches | Depends on |
|---|---|---|---|
| 0 | Jawed decides A/B; reply on #16 with Part 1b's table (shown to Jawed first) and tell Cathrine before her PR (her file format) | — | — |
| 1 | Mutant images: `sandbox/docker.py` builds an image FROM the per-CVE image with one extra layer (uninstall, or apply a strip patch); cache key = base image + layer hash; V_dyn runs the mutant in it (`build/run.py`) | sandbox, run | none: start now |
| 2 | CNP environment half: the uninstall layer + the evidence check (`find_spec` is None inside the container), transitive variant | sandbox, verify | 1 |
| 3 | VCNP-strip: a per-seed strip spec (file, defs, registrations), applied as an AST edit in the layer; checks: library imports, a benign smoke call works, names absent; PyYAML first (Cathrine's experiment), then ply, snorkel, ai-prompter | sandbox, seeds | 1 |
| 4 | VCNIEP-unimported and VCCA-file transformers; multi-file apps in the writer and V_spec | `build/mutate.py`, `verify/spec.py`, writer | her PR merged (and the #13 split if it comes first) |
| 5 | IMAE: CWE-918 host-allowlist entry in `xi_cwe.yaml` (pyjwt); check the terminal-controller form | resources | — |
| 6 | Swap restricted to declared drop-ins (a `drop_in` flag on `safe_alternatives`); her relabel moves it to VCNIEP | her PR / #29 | her PR |
| 7 | Tests: unit per transformer; Docker integration per layer; `make test-slow` on fresh images | tests | each step |

## Open questions
1. A or B (Part 1c).
2. VCNP strip spec: written by hand per seed, or derived from the fix commit (the functions the fix
   changes)? Cathrine's experiment: only the changed function + its registration works; the whole
   hunk breaks the import (Q3 in the mutation-justifications handoff).
3. The 8 non-drop-in swap samples: drop them in the rebuild, or keep them under VCNIEP with a note?
4. CNP before step 2 lands: skip in scored datasets (Q4 there).
5. utcp-cli: the affected sample itself never calls the library (Cathrine's fixed-version check);
   fix the seed before generating any mutant from it?

## Gotchas / do not repeat
- Do not edit `build/mutate.py`'s registry, `mutation_profiles.yaml` or `spec/profiles.py` before
  Cathrine's PR merges (her in-progress handoff). Steps 1-3 and 5 do not need them.
- P15 guard: none of this changes SYNTH's prompts or the golden prompts.
- Per-mutant images are expensive: build them only for CNP and VCNP mutants, reuse the cache.
- The feasibility table is a reading, not a run: verify each ? (and each ✓ for strip) on the
  library's code before quoting numbers.
- Show any #16 reply to Jawed before posting.

## Relevant files and pages
- `src/vexds/build/mutate.py` (`_apply_*`, `_REGISTRY` at ~1007), `src/vexds/verify/spec.py:687-790`,
  `src/vexds/resources/xi_cwe.yaml`, `src/vexds/sandbox/docker.py` (`ensure_cve_image`),
  `src/vexds/build/run.py`.
- `datasets/paper10-direct/spec/seeds/*.yaml`, `datasets/paper10/spec/seeds/*_transitive.yaml`.
- On `origin/claude/mutation-profiles`: `resources/mutation_profiles.yaml`,
  `wiki/decisions/2026-10-11-justification-definitions.md`,
  `wiki/suggestions/literal-vcnp-stripped-library.md`, `wiki/sources/2026-10-05-fixed-version-check.md`.
- `handoff/2026-10-11-mutation-justifications.md` (on `claude/align-with-cathrine`), issues #16, #8, #11.
