---
topic: mutations that match the five VEX justifications (definitions, gaps, work split with Cathrine)
status: open
owner:
created: 2026-10-11
branch: claude/align-with-cathrine (this file); work on claude/mutation-profiles (Cathrine) and a new branch of ours
---

## Goal
Every `not_affected` sample must be a faithful instance of its VEX justification. Jawed fixed the
definitions on 2026-10-11 (below). Today two of our five mutations do not match them (VCNP, and
CNP only on paper). This handoff records the definitions, how today's code maps onto them, the
work to close the gaps, who does what, and the questions still open.

Context: issue #16 (mutation profiles: CWE -> `sanitizable_input` / `unsafe_parser` -> transformer per
justification), #8 (where each mutation cannot apply; VCNP vs CISA), #11 (CNP and IMAE not
usable). Table posted on #16 on 2026-10-11:
https://github.com/qcri/vex-ds/issues/16#issuecomment-6108702825

## The definitions (Jawed, 2026-10-11)

| Justification | CISA meaning | The question it answers | PyYAML example | Evidence |
|---|---|---|---|---|
| component_not_present (CNP) | the vulnerable subcomponent is not included in the product | is the package installed at all? | pyyaml is not in requirements.txt, the lockfile or site-packages; the scanner matched a stale SBOM or a similar name | the manifest, `pip list` |
| vulnerable_code_not_present (VCNP) | the component is included but the vulnerable code is not; typically configured or built to exclude it | the package is there, but is the vulnerable function there? | the vulnerable code sits in an optional extra or submodule that isn't installed (the C extension wasn't built, or the wheel omits that module) | the files in site-packages |
| vulnerable_code_not_in_execute_path (VCNIEP) | the code cannot be executed because of how the product uses it; typically included but not called | the function is there, but can the app ever reach it? | the app only calls `yaml.safe_load`; or `yaml.load` sits behind `if DEBUG:` with `DEBUG = False`; or it is in a module that is never imported | call graph, reachability |
| vulnerable_code_cannot_be_controlled_by_adversary (VCCA) | present and used, but an attacker cannot control it | the function runs, but does attacker data reach it? | `yaml.load(open("config/defaults.yaml"))`, a file shipped with the app; or `yaml.load("a: 1")` with a constant | taint or data-flow analysis from inputs to the call |
| inline_mitigations_already_exist (IMAE) | built-in protections prevent exploitation; they cannot be subverted by the attacker or disabled by the user | attacker data reaches it, but is it neutralised first? | the request body goes through a strict validator that rejects YAML tags (`!!python/...`) before `yaml.load`, and the validator cannot be turned off by config | the sanitizer sits on every path and is sound |

## Target table per profile (as posted on #16)

| Profile | CNP | VCNP | VCNIEP | VCCA | IMAE |
|---|---|---|---|---|---|
| `sanitizable_input` | library removed from the manifest and the environment; the app guards its import | the vulnerable function stripped from the installed library; the app unchanged | the app calls the safe API instead, or a dead guard, or a module never imported | constants, or a file shipped with the app | a sound sanitizer on every path (`xi_cwe.yaml`) |
| `unsafe_parser` | same | same | the safe parser instead (`yaml.safe_load`, the sandboxed Jinja environment), or a dead guard | same | **none** (corrected 2026-10-11, below) |

Corrected and re-posted with the seeds per profile, plus a per-seed IMAE table:
https://github.com/qcri/vex-ds/issues/16#issuecomment-6109247282 and
https://github.com/qcri/vex-ds/issues/16#issuecomment-6109247479. Cathrine's correction (#16,
2026-10-11 12:31): a filter on YAML `!!python/` tags can be bypassed (verbose tags
`!<tag:yaml.org,2002:python/...>`, `%TAG` directives), so it is not "cannot be subverted"; the only
sound YAML check is the safe loader, which is VCNIEP. IMAE for `unsafe_parser` is none.

Seeds per profile (paper10): `sanitizable_input` = terminal-controller, utcp-cli (CWE-78), pyjwt
(CWE-918, chosen per seed: a JWKS client's issuer is a fixed set, so a host allowlist is sound);
`unsafe_parser` = banks, giskard-agents, ai-prompter (CWE-1336), monai, ply, snorkel, pyyaml
(CWE-502). IMAE is possible for 3 of the 10 seeds; the other 7 are "none, reason recorded". No
current sample is lost: today no paper seed declares IMAE or CNP.

## Current state: today's code against the definitions (checked 2026-10-11 on `main`)

| Justification | Today's transformer (`build/mutate.py`) | Matches? | Known limitation |
|---|---|---|---|
| CNP | `_apply_component_absent`: drops the library from the manifest, guards the import and the call | on paper only | V_dyn runs in the seed's image, which still has the library, so the guarded import succeeds and the check passes for the wrong reason (#11). Impossible for stdlib sinks (`eval`, `exec`, `pickle`). |
| VCNP | `_apply_remove`: swaps the call in the APP (`yaml.load` -> `yaml.safe_load`) | **no**: by the definition this is VCNIEP; the vulnerable code stays installed | needs true drop-ins; #29's `--safe-alt` fills the list blindly (review handoff `2026-10-11-review-cathrine-prs.md`) |
| VCNIEP | `_apply_dead_guard`: wraps the call in `if False:` | yes | whole statements only |
| VCCA | `_apply_constant_arg`: attacker args -> constants | yes (constant form) | V_spec skips non-gate keyword args; taint follows bare names; the "shipped file" form is not generated |
| IMAE | `_apply_sanitize`: inserts an `xi_cwe.yaml` sanitizer | yes for `sanitizable_input` | data-gated: only the shell sinks have an entry (1 sample in the dataset, #11); the registry marks `unsafe_parser` IMAE as None |

Cathrine's `claude/mutation-profiles` (stage 1, `e1842d1`, 10-05, no PR yet) already reads CWE ->
profile -> transformer from `resources/mutation_profiles.yaml` with no behaviour change; on 10-11 she
said on #16 she will switch it to Mohannad's CWE mapping, add a per-seed `mutation_profile` override,
and open the PR now that #33 is merged. Her `wiki/suggestions/literal-vcnp-stripped-library.md` on
that branch is the first literal-VCNP experiment (PyYAML: removing only `construct_python_object_new`
and its registration stops the CVE and keeps the library working; removing the whole fix hunk breaks
the import).

## Next steps

| # | Step | Owner (recommended) |
|---|---|---|
| 7 | Write the definitions down as the reference: a wiki decision page (CISA wording from the primary document, question, example, evidence) that also closes #8's VCNP question (option c, "artifact-level VCNP") | **Jawed / us**, first: everything else refers to it |
| 1 | Relabel the swap (`_apply_remove`) as VCNIEP in the profile file; existing VCNP samples are relabelled in the rebuild | **Cathrine**, on `claude/mutation-profiles` |
| 6 | Each profile cell carries the transformer AND the evidence the verifier must check | **Cathrine** (the file), with us for the verifier side |
| 2 | Literal VCNP: a transformer that strips the vulnerable function from the installed library in the mutant's image, app unchanged; the seed names what to strip, or VCNP is skipped with a reason | **us** (image and V_dyn work), building on her experiment |
| 3 | CNP verifiable: the mutant runs in an image without the library (an uninstall layer on the per-CVE image); CNP skipped until then | **us** |
| 5 | ~~IMAE for `unsafe_parser`: per-format validators~~ dropped: none for `unsafe_parser` (Cathrine's correction). IMAE work is only more `xi_cwe.yaml` entries for `sanitizable_input` seeds (shell quoting, the pyjwt host allowlist) | **us**, Cathrine reviews |
| 4 | VCCA "shipped file" form (optional) | **us**, later |

Why this split: Cathrine owns the profile file and the CWE mapping and is changing them now, so the
relabelling and the per-cell evidence belong in her PR (one change to one file). Steps 2, 3 and 5
change what V_dyn runs and which image it runs in, which is our code (PR #33) and the same area as
the PoC-faithfulness work (the PoC as a separate user) and the fixed-version check (#34, phase C of
the code pass). The definitions page comes first so both sides build to the same text.

Order with the #13 split of `build/mutate.py` (P15 left it open): her stage 1 is already done on
the unsplit file, so let her PR land first, then split, then add the new transformers (2, 3, 5).

## Open questions (to settle with Jawed, one by one)
1. ~~94 or 1336 for the three template-injection seeds?~~ **Decided 2026-10-11 (Jawed): switch to
   CWE-1336**, what the advisories say. The profile follows (1336 -> `unsafe_parser`) and #10's CWE
   point for these seeds is settled. Work: the 6 seed files (`paper10`, `paper10-direct`), and the
   1336 entries wherever code maps CWEs (e.g. `verify/boundary.py` `CATEGORY_BY_CWE`, the profile
   file). Answer Cathrine on #16.
2. **Posted on #16 (2026-10-11):** 3 `sanitizable_input` / 7 `unsafe_parser`, pyjwt set per seed.
   Open: the paper's class names and per-class RQ1 breakdown follow it in the step-10 rebuild; confirm
   with Mohannad that the regrouping is fine.
3. Literal VCNP: which strip rule (only the function the fix changes, plus its registration; or the
   whole fix hunk, accepting that some libraries then fail to import and VCNP is skipped)?
4. CNP until the image work lands: skip it in scored datasets, or ship it with the limitation stated (#11 asks to decide)?
5. ~~IMAE validators for `unsafe_parser`~~ **Settled 2026-10-11: none** (tag filters bypassable;
   templates and pickle have no sound filter). Cathrine: a format with a sound validator would belong
   in `sanitizable_input` anyway.
6. VCNP after the relabel: no VCNP samples until the strip transformer exists (Cathrine's note). Accept
   the gap for the rebuild, or block the relabel until the transformer lands?

## Gotchas / do not repeat
- P15 guard: none of this changes SYNTH's prompts or the golden prompts.
- `_apply_remove` swaps to `safe_alternatives[0]` blindly; #29's harvester writes that list with an
  LLM and only checks the callable exists (review: `os.system` passes). Do not let VCNIEP-by-swap
  depend on unchecked harvester output.
- VCNP and CNP change the INSTALLED environment, not the app: they need per-mutant images, so they
  are expensive; reuse the image cache, and keep them out of mutants whose verdict does not need it.
- Show any PR text or comment to Jawed before posting (memory rule).

## Relevant files and pages
- `src/vexds/build/mutate.py` (`_REGISTRY`, the five `_apply_*`), `src/vexds/resources/xi_cwe.yaml`,
  `src/vexds/resources/cwe_categories.yaml`, `src/vexds/sandbox/docker.py` (`ensure_cve_image`).
- On `origin/claude/mutation-profiles`: `resources/mutation_profiles.yaml`, `spec/profiles.py`,
  `wiki/decisions/2026-10-05-mutation-profiles.md`, `wiki/suggestions/literal-vcnp-stripped-library.md`.
- Issues #16, #8, #11, #10, #34; `handoff/2026-10-01-align-with-cathrine.md` (P15).
