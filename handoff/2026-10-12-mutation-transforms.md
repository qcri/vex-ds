---
topic: mutation transforms per justification form: feasibility per CVE, concrete design, implementation
status: open
owner:
created: 2026-10-12
branch: claude/mutation-transforms (from main 016fb31)
---

## State on 2026-10-14 (read this first)
- Branch merged with main (`0d7fb45`, incl. #39). Code built here, local commits: the dead guard binds
  the guarded names to `_UNSET = object()` in an `else` (`f9cdc96`, `b94f0c0`;
  `tests/unit/test_dead_guard.py`); full suite with Docker on fresh images 862 passed, 1 skipped.
- All decisions D1-D9 and the recommendations for later are on `wiki/concepts/mutations.md`
  ("Open decisions", "Decisions so far and recommendations for later") and on each form's page.
- Next (decided order still to confirm): the VCCA probe (record the sink's arguments, and a path's file
  content, in the parent's benign run) on `claude/code-pass`, then IMAE, then the strip (ply) and the
  CNP uninstall image, also on the code pass. Wire the sentinel into `benign_handled` there too.
- Waiting on #41 (Cathrine: retire the swap and `drop_component`, the other 5 points) before
  registering new forms in her profile file.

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

## Part 1b: feasibility per CVE, VERIFIED 2026-10-12
Sources: (1) the existing `paper10-direct` mutants (diffed, and an AST check of every dead-guard
mutant); (2) three read-only agents that downloaded the vulnerable, fixed and earliest releases of
the 10 libraries, diffed them against the fix commits/PRs and the advisories, and evaluated six VCNP
techniques (nothing installed or run; working files under the session scratchpad `vcnp-502/`,
`vcnp-ssti/`, `vcnp-ssrf-shell/`, not kept). "(a)" = the CVE's own exploit path, "(b)" = the
exploit the paper app actually uses.

### VCNIEP as implemented today: broken on most seeds
- **Swap** (labelled VCNP today) gives a working program for 2 of 10. Real diffs:
  `yaml.load(body, Loader=yaml.Loader)` -> `yaml.safe_load(body)` OK; ply `picklefile=` dropped OK;
  `algo_from_pickle(tmp_path)` -> `json.load(tmp_path)` (path, not a file: crash);
  `model.load(tmp_path)` -> `json.loads(tmp_path)` (crash); `asyncio.run(execute_command(body))` ->
  `asyncio.run(shlex.quote(body))` (not a coroutine: crash); `await create_subprocess_exec(...)` ->
  `await shlex.quote(...)` (crash); `PyJWKClient(uri)` -> `urlparse(uri)` (next line uses it as a
  client); banks / ai-prompter / giskard -> `jinja2.sandbox.SandboxedEnvironment()` (renders nothing).
  They were admitted because V_spec checks "call absent" and V_dyn "no effect", both true of a crash.
- **Dead guard** crashes on every request for 7 of 10 (ai-prompter, banks, giskard-agents, pyjwt,
  pyyaml, terminal-controller, utcp-cli): the guarded line assigns a name used later
  (`if False: result = yaml.load(...)` then `str(result)` -> NameError). OK: monai, ply, snorkel.
- Fix: swap only for a declared drop-in; dead guard adds `else: <targets> = None` (or guards the
  whole route); every mutant must answer a benign request (liveness today = "server up" only).

### VCNP (literal: the vulnerable code absent from the installed library, app unchanged)
Techniques: T1 strip defs + refs (Cathrine); T2 registration only; T3 submodule absent; T4 optional
extra not installed; T5 build variant / flag; T6 an in-range release that predates the code.

| Seed | Vulnerable unit (installed version) | Fix | Verdict | Why |
|---|---|---|---|---|
| pyyaml 5.3.1 | 3 `FullConstructor.add_multi_constructor` registrations (`constructor.py` 713-723) | 5.4 `a001f278` moves them to `UnsafeConstructor`, no body change | **strip = the fix** | the registrations ARE the vulnerable code; the app (`Loader` + `object/apply`) is not the CVE path and fires on any strip and on 6.0.1 |
| ply 3.11 | `LRTable.read_pickle` (`yacc.py` 2000-2025) + the `picklefile` dispatch (3290-3293) | no release; unreleased master `1fac9fed64` drops all table caching | **feasible** | strip both: PoC stops, library imports, `yacc()` rebuilds from the grammar. Realism: a patched/vendored copy, which a distro would call `fixed` |
| monai 1.4.0 | `data/utils.py` `pickle_operations` (425-445) | 1.5.1 PR #8566 deletes it | **strip = the fix**; seed targets the wrong function | the app's `algo_from_pickle` is a different function, byte-identical in 1.5.1 |
| snorkel 0.10.0 | `BaseLabeler.load` (`pickle.load` at 144) | none | **removes the feature** | the public method the app calls; nothing smaller, no registration/extra/flag |
| banks 2.4.1 | `env.py` module-global `Environment(...)` | 2.4.2: `SandboxedEnvironment as Environment` | **strip = the fix** | every `Prompt` renders through it; deleting breaks import |
| giskard-agents 0.3.3 | `templates/environment.py` `_inline_env = Environment(...)` | 0.3.4: `SandboxedEnvironment` (1.0.x also: `chat(str)` literal) | **strip = the fix** | the other strippable unit (string->template coercion) is the 1.0.x fix |
| ai-prompter 0.3.2 | `__init__.py` L131 `Environment(...)` in `_setup_template` | 0.4.0 `7e0cbaf`: `SandboxedEnvironment` | **strip = the fix** | single file; deleting breaks benign rendering. No CVE record exists (Aikido `AIKIDO-2026-10478`) |
| pyjwt 2.12.1 | `PyJWKClient`: no scheme check before `urlopen` | 2.13.0: allow only http/https | **strip = the fix** (a); **removes the feature** (b) | the fetch is the class's purpose |
| terminal-controller 0.1.7 | `execute_command` -> `run_command` (`shell=True`) | none | **removes the feature** | running commands is the tool; single module. T2 (drop `@mcp.tool()`) stops MCP access only: VCNIEP, not VCNP |
| utcp-cli 1.1.1 | `_substitute_utcp_args` L274 -> `create_subprocess_exec` L363 (via `call_tool`) | 1.1.2: `shlex.quote` on every placeholder | **n/a as seeded** | the app never calls the library. T6: 1.0.0-1.0.2 are in range and have no shell path (a true VCNP), but a different API |

Other techniques: T2 equals the fix (pyyaml) or leaves dead code = VCNIEP (ply, terminal-controller);
T3 breaks the import in every library checked; T4 no library keeps the vulnerable code in an extra;
T5 none (libyaml's C extension has no constructor code; monai's `USE_META_DICT` is a runtime flag,
VCNIEP at best). Patching jinja2 (remove `cycler`) stops the paper PoC but not the CVE and is not VCNP
for these components (the vulnerable code is their unsandboxed environment).

**VCNP result: 1 of 10 by strip (ply), plus version-based edge cases (utcp-cli 1.0.x; monai 0.9.0 lacks
`pickle_operations` but also the app's `auto3dseg`).** For a fix that changes the code in place, the
literal VCNP sample is the fixed library: the `fixed` status, not a `not_affected` justification.

### The affected samples themselves: 4 of 10 do not exercise their CVE
This explains all four "still fires on the fixed release" results of Cathrine's fixed-version check:
- **pyyaml:** the app uses `Loader=yaml.Loader` + `object/apply` (the documented unsafe loader); the
  CVE is FullLoader + `object/new`.
- **pyjwt:** the PoC is `http://`; the CVE is only `file://`, `ftp://`, `data:` (2.13.0 still allows
  http). The app also starts the 9302 "internal service" that writes the marker itself.
- **monai:** the app calls `algo_from_pickle`; the CVE is `pickle_operations` in `data/utils.py`.
- **utcp-cli:** the app builds its own bash command and never calls the library; the right sink is
  `CliCommunicationProtocol.call_tool`.
Also: ai-prompter's "CVE-2026-10478" has no CVE record; terminal-controller's PoC (`touch`) bypasses
nothing (the CVE is a denylist bypass); the monai seed's `MONAI_ALLOW_PICKLE` env gate does not exist.

### IMAE, concretely (the 3 `sanitizable_input` seeds)
- pyjwt: an exact-URI allowlist before `PyJWKClient(...)`; needs a CWE-918 `xi_cwe.yaml` entry and a
  local allowlisted JWKS server for the benign run.
- terminal-controller: `shlex.quote(body)` is NOT sound (attacker still picks the program, e.g.
  `reboot`) and breaks benign commands; sound = a full-command allowlist (or program allowlist +
  `shlex.join` of the tokens).
- utcp-cli: quoting inside the existing double quotes is unsound (`$()` still expands); sound =
  `'echo "...:" ' + shlex.quote(arg)` or passing it as `$1`. The current IMAE transformer cannot
  produce either (the value is inside an f-string).

### Still assessed, not verified: CNP, VCNIEP-unimported, VCCA-file
CNP: 9 of 10 once the image exists (utcp-cli as seeded: the library is unused). VCNIEP-unimported and
VCCA-file: all 10 in principle. Transitive seeds (`paper10`, P -> M -> L): CNP removes L, so M's import
fails and the guard sits around P's import of M.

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

## Posted on #16 (2026-10-12), and what it commits us to
Six comments answering Mohannad's 07:43 review, one per justification plus the two tables:
CNP https://github.com/qcri/vex-ds/issues/16#issuecomment-6121510231 ·
VCNP ...6121510741 · VCNIEP ...6121511247 · VCCA ...6121511725 · IMAE ...6121512132 ·
tables ...6121512520.
- **Order accepted (Mohannad's):** 1 fix the transformers (swap only for drop-ins of the app's call,
  dead guard binds names in `else`, type-correct constants that still run the code), 2 benign-response
  check decisive for not_affected, 3 fixed-version gate #34 (rebuild pyyaml / pyjwt / utcp-cli; monai
  re-keyed or its sink changed), 4 relabel (#38) and strip. This replaces the order in "Next steps"
  below (images first).
- **VCNP rule (Jawed):** `fixed` is decided by the version, so an affected version with the
  vulnerable code removed from the installed copy is VCNP. Removal works: ply now; pyyaml once its
  parent uses FullLoader; monai if its sink moves to `pickle_operations`. **Open:** does a backport
  (the fix diff applied, version unchanged) count too (+ banks, giskard-agents, ai-prompter, pyjwt,
  utcp-cli)?
- **Several forms per justification:** every applicable form is its own sample; the label is the
  first "no" in CISA's order.
- **IMAE as a CWE profile:** `xi_cwe.yaml` gets a `pattern` per CWE (wrap / check before the call /
  parameterise / none); the allowed value comes from the seed's benign request. Open: Mohannad's
  "SafeLoader pre-check then load" for YAML, to test against the tag bypasses.
- **Functionality:** every not_affected mutant must answer a benign request without error; swap and
  IMAE must also give the parent's answer.
- Watch: #29 now marks `SandboxedEnvironment` as banks' drop-in (true inside the library, not for the
  app's `Prompt(body).text()`); the mutator must not swap to it.

## Decided on #16, 2026-10-13 (Jawed, reply to Cathrine https://github.com/qcri/vex-ds/issues/16#issuecomment-6140017351)
- **Benign values:** the VCCA constant and the IMAE allowlist are taken at build time from the
  parent's benign request (`poc.py --benign`), option (b) of Cathrine's 2026-10-12 comment. No seed
  fields `vcca_constant` / `imae_allowlist`; SYNTH is told nothing new. Wiki pages updated
  (`mutation-vcca`, `mutation-imae`, `mutations`). Open: capture by a probe on the benign run, or read
  from the PoC's request.
- **`mutation_profiles.yaml`:** Cathrine updates her branch to Table 0 and opens her profiles PR
  first; we build the transformers on main after it merges.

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
