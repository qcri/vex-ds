---
topic: mutation profiles: CWE -> profile -> valid mutations (#16)
status: done
owner: claude (with Cathrine)
created: 2026-10-05
branch: claude/mutation-profiles
---

## Goal
Issue #16: replace `category` (`taint_style` / `deserialization`) by named mutation profiles. A
CWE maps to a profile; a profile says, for each of the five justifications, which transformer
applies or why none does. File format: Jawed's comment on #16 (2026-10-05), from Cathrine's
proposal there (2026-10-01). Jawed asked Cathrine to start this on a new branch (2026-10-05).

## Current state (what is done, what is verified)
- Branch from `main` at 05e1120 (after PR #27). Pushed (cac480a). **No PR yet.**
- **Stage 1 done (e1842d1):** `resources/mutation_profiles.yaml` (Jawed's format from #16),
  `spec/profiles.py` (loader and checks), and `build/mutate.py` dispatching through it. No
  behaviour change: `tests/unit/test_mutation_profiles.py` checks that each of the 25 seed files
  gets the transformers its `category` gave. `make test-slow` on fresh images: 228 passed.
- **Stripped-library experiment done:** `wiki/suggestions/literal-vcnp-stripped-library.md`, raw
  script and output in `wiki/raw/2026-10-05-vcnp-strip-experiment/`. Removing PyYAML's vulnerable
  constructor and its registration stops the CVE's exploit and keeps the library working;
  removing function definitions alone breaks import. A proposal, not a decision.
- **Fixed-version check of all ten `paper10-direct` affected samples done:**
  `wiki/sources/2026-10-05-fixed-version-check.md`, raw script and output in
  `wiki/raw/2026-10-05-fixed-version-check/`. Each sample's own app and PoC, re-run with only the
  library pin changed:
  - stop firing on the fixed release (good): banks, giskard-agents, ai-prompter (0.4.0);
  - **still fire, clearly wrong:** PyYAML (the app uses `Loader=yaml.Loader`, unsafe by design;
    the CVE is `FullLoader`), utcp-cli (the app never calls the library; it re-implements the
    shell call);
  - **still fire, not explained:** PyJWT (2.13.0 and 2.15.1), monai (1.5.1);
  - no conclusion: terminal-controller (no fix named anywhere); not testable: ply, snorkel (no
    later release).
  Exploratory script, not a `vexds` command: none of it may go into the paper as is.
  **Cathrine has not told Jawed or Mohannad yet.**
- Wiki: `decisions/2026-10-05-mutation-profiles.md`, the suggestion page, the source page, index
  and log.

## Next steps
- **Tell Jawed and Mohannad about the fixed-version results** (draft the message for Cathrine).
  Optionally first examine PyJWT and monai: read each fix commit and see whether the seed's
  function is the one it changes.
- Open the PR for stage 1 (show Cathrine the description first). It touches `build/mutate.py`
  only in the registry block and `_lookup_transform`.
- Stage 2 (after `claude/synth-targets` and the #13 split are merged): remove `category` from the
  seed models, the 25 seed files, `build/run.py`, `verify/boundary.py`, the RQ1 report, schema v2
  and the harvester; delete `resources/cwe_categories.yaml`.
- Decide with the team: the CWE-94 / CWE-1336 (template injection) profile; whether to adopt the
  literal VCNP and relabel today's safe-swap samples; running the same check on the transitive
  dataset (`datasets/paper10`); turning the check into a `vexds` command (it is P6's
  fixed-version check, which Jawed agreed to add).
- Update #16's text: remove its "SYNTH prompts" task (the P15 guard), point to the profile file.
- Mohannad's paper ("Demystifying LLM Supply C…", full title not yet known): run its CVE list
  through `vexds seed harvest` and report how many are PyPI, their profile, and how many are
  eligible. Not started.

## All of Cathrine's open work (state on 2026-10-12)

Open PRs, all rebased on `main` (016fb31, after #33), tested with `make test-slow` on fresh images,
each with a comment listing what was fixed. All wait for Jawed's review:

| PR | Branch | What | Handoff (on that branch) |
|---|---|---|---|
| #26 | `claude/cwe-labels` | MITRE CWE/CAPEC labels (#19); the Weakness line now in `build/prompt.py`; Jawed's review notes fixed | `2026-10-01-cwe-labels.md` |
| #29 | `claude/safe-alternatives` | `--safe-alt` (#18); Jawed's four blockers fixed (alternative policy, prompt injection, host imports, no key) | `2026-10-01-safe-alternatives.md` |
| #31 | `claude/issue-migration` | docs only; Jawed's review fixed | archived in the PR |
| #32 | `claude/resolve-sandbox` | `--resolve` in Docker (#28); failed probe = gap, not fact | `2026-10-04-resolve-sandbox.md` |
| #39 | `claude/v2-align` | schema v2, 4 files (P4, P5, P7, P8) + the harvester's own Sonnet deployment (P12); step 5 of Jawed's flow | `2026-10-05-v2-align.md` |
| #40 | `claude/harvester-followups` | #30: failed fetches not cached, GHSA ids take CVE dates, CPE names checked | `2026-10-12-harvester-followups.md` |

Overlaps: #40 conflicts in small places with #29 (tests, wiki log) and #32 (`facts.py`, wiki log);
rebase whichever merges second. #29 and #32 also overlap (the `harvest()` signature).

Branches without a PR:
- `claude/mutation-profiles` (this one): profiles stage 1, the agreed CWE mapping and per-seed
  `mutation_profile`, the definitions page, the stripped-library experiment and the fixed-version
  check. **Needs updating to Jawed's target table** (#16, 2026-10-12): the safe-API swap is
  retired; VCNIEP = dead guard or dead function; VCNP = strip (not built); IMAE none for
  `unsafe_parser`. Whether Jawed's `claude/mutation-transforms` builds on this branch, or this PR
  goes first, was asked on #16 (2026-10-12) and is unanswered.

Issues opened or rewritten 2026-10-11/12: #34 (paper samples that fire on the fixed version; all
four causes explained, a gate before the rebuild), #37 (transitive `app:` block; Jawed's three
questions unanswered), #38 (rewritten 2026-10-12: retire the swap, build the strip transformer).
Issue texts #12, #5, #22 updated on 2026-10-12 to match #33 and the alignment.

Waiting on others:
- Jawed: reviews of the six PRs; #37 questions; #16: where the benign values for the new seed
  fields `vcca_constant` / `imae_allowlist` come from (Cathrine proposed: from SYNTH's app at build
  time); the mutation fixes on `claude/mutation-transforms`.
- Mohannad: CWE-94 vs 1336 for the three template-injection seeds; whether the YAML
  "safe-load check, then load" counts as IMAE (Jawed will test it).
- Nobody owns yet: the v2 loader for `vexds build` (blocker for using schema v2; after Jawed's code
  pass). Cathrine could offer to take it.

Jawed's flow status: `handoff/2026-10-01-align-with-cathrine.md` on `claude/align-with-cathrine`.

`.env` (git-ignored) has the harvester's own deployment (`VEXDS_RECON_FOUNDRY_*`,
`VEXDS_RECON_MODEL=claude-sonnet-4-6-cyberxpert`); the code that reads it is in #39.

Local pre-rebase backup labels were deleted on 2026-10-12 (every rebased branch is on GitHub and
tested): `backup/cwe-labels-before-rebase c07b6b4`; `backup/cwe-labels-before-rebase-2 a18e829`; `backup/mutation-profiles-before-rebase 404623b`; `backup/resolve-sandbox-before-rebase 1d76d8e`; `backup/safe-alternatives-before-rebase b57140d`; `backup/safe-alternatives-before-rebase-2 eca59a8`; `backup/v2-align-before-rebase dad232c`; `backup/v2-align-before-rebase-2 9bf581e`. `git reflog` can still recover them for a while.

## Gotchas / do not repeat
- Guard from the alignment review (P15): **no change to SYNTH's prompts.** Do not touch
  `build/synth.py`, `build/synth_transitive.py` or (after his merge) `build/prompt.py` and
  `tests/fixtures/golden_prompts/`.
- `build/mutate.py` is also the target of Jawed's #13 split and of a new mutator from his
  real-app work (F08). Keep the edit there to the registry block and `_lookup_transform`.
- `spec/v2.py` imports `_REGISTRY` from `build/mutate.py`: keep that name importable.

## Relevant wiki pages and files
- Issue #16 and its comments; `handoff/2026-10-01-align-with-cathrine.md` P15 (branch
  `claude/align-with-cathrine`).
- `src/vexds/build/mutate.py`, `src/vexds/resources/cwe_categories.yaml`, `xi_cwe.yaml`

## Update, 2026-10-11

- Rebased onto `main` after #33 (backup, local only: `backup/mutation-profiles-before-rebase`).
- Agreed on #16 today: the justification definitions (Jawed's table; IMAE none for
  `unsafe_parser`, Jawed looking for a bypass-proof check) and Mohannad's CWE mapping.
- Done here: `wiki/decisions/2026-10-11-justification-definitions.md`; the mapping in
  `mutation_profiles.yaml` (1336 and 502 -> unsafe_parser; 915, 23, 35, 79, 90 ->
  sanitizable_input; 77, 91, 94, 918 -> per_seed); `Seed.mutation_profile` (optional) used by the
  dispatch. No built sample changes: per-seed CWEs fall back to `category` until stage 2.
- **Not done, needs the team:** the relabel (safe-API swap -> VCNIEP) touches V_spec, the writer's
  witness rule, the re-labelers and the seed files; and the VCNP strip transformer. Proposed as an
  issue (draft shown to Cathrine 2026-10-11).
- Waiting on Mohannad: CWE-94 vs CWE-1336 for the three template-injection seeds (#16, #10). If the
  seeds switch to 1336, they need no `mutation_profile`.

## Update, 2026-10-13

- Rebased onto `main` after #31 and #32 (backup, local only: `backup/mutation-profiles-before-rebase-2`).
- Jawed (#16, 06:51): benign values come from SYNTH's app at build time (no `vcca_constant` /
  `imae_allowlist`); asked for this branch to carry the target table and open the profiles PR first,
  he builds the transformers on main after it merges.
- Done: `mutation_profiles.yaml` lists the forms of each justification with a status (built /
  planned / retiring, `replaced_by`); `spec/profiles.py` checks them and picks the form
  (`form_for`); `MutationSpec.form` lets a mutation name its form; `build/mutate.py` dispatches
  through it. Defaults are today's transformers, so no built sample changes (test).
  Wiki: the decision page's "Forms per justification" section.
- PR #41 opened 2026-10-13, Jawed reviewing. Next: answer his review; after it merges he builds the planned forms on main.

## Update, 2026-10-13 afternoon (paused mid-merge)

Jawed reviewed at 11:05: approved #39, #40, #29; one blocker left on #26; six points on #41.
Cathrine agreed with Jawed on #41 point 1: retire the swap and `drop_component` now (refused with
the reason, no fallback), even though that leaves no VCNP/CNP samples until Jawed builds `strip`
and `uninstall_from_image`.

State:
- **#39 merged** (`b717b05`).
- **#40** rebased onto main with #39 (`9eea637`), offline 828 passed, pushed. The `make test-slow`
  run on fresh images finished after the pause: 853 passed, 1 skipped. Ready to merge;
  merge it first next session.
- **#29** rebased onto the rebased #40, **local only** (branch `claude/safe-alternatives`,
  `79a5867`, worktree in the scratchpad `rb2`; remote still has the pre-rebase `975fc50`).
  Done: `safe_alt` threaded through `harvest` -> `_harvest`; the v2 `[llm]` check keeps #39's
  rule (a checked empty list counts as set) plus #29's optional-field skip; `gather_fix` runs
  inside `tracking_failures()` before `_disposition` (new test
  `test_a_failed_safe_alt_fix_fetch_is_a_gap`). Offline 862 passed. After #40 merges: rebase onto
  main (should be trivial), `make test-slow`, force-push, merge.
- Backups (local): `backup/<branch>-before-rebase-1013` (before this morning's rebase) and
  `backup/{harvester-followups,safe-alternatives}-before-rebase-1013b` (before this one).

Next:
1. **#26:** remove the log entry the rebase brought back (`wiki/log.md`, "MITRE CWE/CAPEC labels in
   samples ... SYNTH's prompt is unchanged"; `26af4e3` had removed it). Small: empty paragraph in
   the PoC prompt with `cwe=[]` (`prompt.py:331`), decision 2 in `synth-targets.md:31-32` still
   says `expected_effect`, PR text "#33" -> "#32" and test count. Then the ply v2 seed's `exploit:`
   block once #39 is in (it is now).
2. **#41:** swap and `drop_component` -> `retired` (refused, no fallback); IMAE `none` reason =
   no sound input filter exists (yaml `:83-95`, decision page); `mutation_profile: unsafe_parser`
   on banks, giskard-agents, ai-prompter seeds; definitions page aligned with
   `claude/mutation-transforms`; parser refuses `none: null`, a form under the wrong
   justification, duplicate forms, `replaced_by` on a built form; check `form` and
   `mutation_profile` at seed load; stale comments (`apply_mutation` docstring, `constant_arg`,
   unused `needs:`).
3. Follow-ups from the approvals (not blocking): #39 bare name -> class with `--resolve`
   (`facts.py:46-48`); #40 stale `rejected_buildable` cache and v2 `disclosed` for `incomplete`
   (matter for #24); #29 stdlib path walk (`pathlib.os.system`), `---` message line,
   probe-failed label in `emit_v2.py:84`.

Gotcha: when resolving rebase conflicts, do not keep both sides blindly. Today that duplicated a
gap block and a `def` line and restored a removed log entry. Check each block.

## Update, 2026-10-14

- Merged: #40 (`1c48517`), #29 (`4de1657`, with `safe_alt` through `_harvest` and `gather_fix`
  tracked before the disposition). #39 was merged on 10-13.
- #26 rebased on main after #29 and fixed (restored log entry removed, empty PoC paragraph,
  decision 2 wording, ply v2 `exploit:` block); pushed `a5ab7c0`, reply posted. Waiting for Jawed.
- #41 rebased on main and fixed per Jawed's review: swap and `drop_component` retired (no VCNP/CNP
  samples until strip and the image transformer exist); IMAE reason; template-injection seeds on
  `unsafe_parser`; stricter file checks; `form`/`mutation_profile` checked at seed load;
  definitions page aligned with `claude/mutation-transforms`; `cli._run_pipeline` now skips a
  refused mutation. Offline 934, `make test-slow` 959 passed, 1 skipped. Waiting for Jawed.
- Next: merge #26 and #41 when approved; then the follow-ups listed in the 10-13 update; then the
  transitive-discovery pilot.
- VCNP agreed in person with Jawed (2026-10-14), recorded on #16 (comment 6164564549): an LLM
  judges the CVE's fix patch; if viable it is applied to the installed library (same version),
  else the LLM writes the fix; checked in the image (imports, benign, PoC no effect); provenance
  recorded. Reverses "backport is not counted". Four open questions asked there (check-only fixes
  -> IMAE?, strip kept?, more than one PoC?, seeds with no fix). When answered: update the `strip`
  form in `mutation_profiles.yaml` and the definitions page.

## Closed (2026-10-14)
PR #41 merged. What was still open moved to `handoff/2026-10-14-cathrine-open-work.md`.
