---
topic: per-seed safe-alternative note from the seed's own fix (issue #18)
status: done
owner: claude (for CathrineShalby)
created: 2026-10-01
branch: claude/safe-alternatives
---

## Goal

Issue #18: the harvester's LLM fills a free-text `safe_alternatives_note` and, when it names a
real callable, the structured `safe_alternatives`, from the seed's own fix patch. Based on the
RESCUE experiment (comment on #18, 2026-10-01): the useful knowledge is per library, so extract
per seed, not per CWE; fall back to the CWE default when no fix exists.

## Plan

1. `fixcommit.gather_fix`: fix patches with their source (commit, PR, OSV range, PyPI release
   diff). c.api ranking keeps using commits and ranges only.
2. `harvest/safealt.py`: one LLM call per seed (model as the judge), JSON note + callables;
   callables kept as verified only when `--resolve` finds them.
3. `vexds seed harvest --safe-alt`; both writers; schema field `safe_alternatives_note`.
4. Offline tests (fake client); run on the 10 paper CVEs against the seeds.

## Out of scope

Passing the note to SYNTH's prompt (#18 last task), the critic (#17).

## Current state (2026-10-01)

- **PR #29** into `claude/seed-harvester` (merge after #27), reviewer Jawed.
- Done: `fixcommit.gather_fix` (commit + PR links, else OSV range, else PyPI release diff, each
  labelled with its source), `harvest/safealt.py`, `vexds seed harvest --safe-alt`,
  `safe_alternatives_note` in both seed formats; the legacy writer no longer wraps long values.
- Copilot's 5 findings on #29 fixed (2663a7b): reply shape checked, note flattened to one line, zip
  sdists and wheel fallback, the note is an [llm] field in v2 `unverified`, provenance `auto` when
  the class default stays. All answered on the PR.
- Tests: 7 offline tests for this step (fake model); full offline suite passes; `make test-slow`
  174 passed.
- Live run on the 10 paper CVEs: wiki/sources/2026-10-01-safe-alternatives-run.md. Only pyyaml's
  fix has a drop-in (`yaml.safe_load`); monai's is a flag (`weights_only=True`); giskard, banks and
  utcp-cli were fixed inside the same API (upgrade). Posted on #18 (one comment, findings for #8
  and #17 included there).

## Next steps

1. Merge after #27 and Jawed's review.
2. #18 last task: pass the note to SYNTH's transitive prompt (changes what SYNTH is told; check on a
   build).
3. Raised on #18 for #8: most real fixes have no drop-in function, so a faithful sample would be a
   version bump (`fixed` status), which nothing produces yet.

## Gotchas

- The model is Opus 4.6, the same as SYNTH: provenance records that schema v2's separation rule is
  not met.
- Experiment script (not in the repo): RESCUE's per-CWE prompt run on the pooled fix diffs; its
  results are in the wiki source page above.

## Update, 2026-10-05

- PR #27 was merged into `main` (05e1120). This branch is rebased onto `main` and force-pushed
  (was b57140d, now e14f7d3); PR #29's base is `main`. `make test-slow` on fresh images: 189 passed.
  The pre-rebase state is kept locally as `backup/safe-alternatives-before-rebase` until the PR
  is checked.
- Still to do here: when PR #32 (sandboxed `--resolve`) is merged, add `--safe-alt` to the CLI's
  up-front `require_docker()` check. Per Jawed's flow, #29 merges after his synth-targets PR and
  may need one more rebase then (P10: the note stays out of SYNTH's prompt, the field is kept).
- `--safe-alt` has not been run on the harvester's own Sonnet deployment yet
  (`VEXDS_RECON_FOUNDRY_*`, added on `claude/v2-align`).

## Update, 2026-10-11

- PR #33 (Jawed's SYNTH/V_dyn rework) was merged into `main` (016fb31). This branch is rebased
  onto it. Its `VulnLocation.safe_alternatives_note` is identical to this PR's, so `spec/models.py`
  no longer appears in this PR's diff; only the field comment was updated, as Jawed asked.
- **#18's last task is done by #33, not here:** decision 20 shows the note in the app prompt,
  next to the structured safe functions (this replaces the P10 line above, "the note stays out of
  SYNTH's prompt"). Nothing left to do in this PR for it.
- Still to do: `--safe-alt` in the CLI's up-front `require_docker()` check once PR #32 is merged;
  run `--safe-alt` on the harvester's own Sonnet deployment (code on `claude/v2-align`).

## Update, 2026-10-12: Jawed's review of #29 (his agents' notes, `handoff/2026-10-11-review-cathrine-prs.md` on `claude/align-with-cathrine`)

All four blockers were reproduced on this branch before fixing:
1. **"Verified" meant "exists".** `_check("os.system")` and `subprocess.call` came back verified.
   Now: refused if it is the c.api itself or a known dangerous call (`DANGEROUS`); stdlib names only
   from `STDLIB_ALLOWED`; package names only with `--resolve` and inside the package. The model says
   `drop_in` per alternative, and only checked drop-ins replace the class default (the mutator swaps
   the call's name and keeps its arguments).
2. **Prompt injection.** The commit message reached the prompt and a fence line survived. Now:
   `fixcommit._split_by_file` drops the text before the first `diff --git`; each diff is fenced with
   a tag derived from its own hash; the system prompt says the diff is untrusted data; the note is
   stripped of control and format characters and capped at 400 characters.
3. **Host imports.** `_stdlib_callable("this.s")` imported `this`. Now only allowlisted modules are
   imported; other stdlib names are refused unimported.
4. **No key.** A missing key or an API error no longer stops the harvest: `safe_alt.error` and a gap
   are recorded, the class default stays.

Also: `--no-cache` bypasses the safe-alt cache; the note's provenance records `prompt_id`/`version`
and `same_model_as_synth`. Not done: temperature (P13), size caps in `release_diff` and `sources._get`.
Live (2026-10-12, shared Opus): PyYAML -> `yaml.safe_load` (drop-in), monai -> `torch.load` refused as
dangerous, banks -> `SandboxedEnvironment` (marked drop-in by the model, but it is the drop-in *inside* banks, the 2.4.2 fix, not for the app's `Prompt(body).text()`); unchecked without `--resolve`, default kept.

## Update, 2026-10-13: Jawed's second review of #29

Rebased onto `main` after #31 (backup, local only: `backup/safe-alternatives-before-rebase-3`).
- **Blocker fixed:** an alternative is judged by where its function is DEFINED (`defining_module`
  and `qualname` from the resolver), not by the public module it was reached through:
  `rich.console.os.system` (defined in `posix`) is refused as dangerous, `yaml.reader.codecs.decode`
  as defined outside the package.
- Should-fix done: the sink-itself check compares dotted suffixes (`Prompt.text` / `banks.Prompt.text`,
  `decode` / `jwt.decode`) and, with `--resolve`, the resolved identity; every commit message of a
  `format-patch` text is dropped (each mail's text up to its `---` line), so a message line
  `diff --git` or `+++ b/x.py` cannot pass, in any commit of a multi-commit PR; the v2 provenance
  lists refused names with their reason and unchecked ones separately, cleaned; the release-diff
  cache name is sanitized (an advisory version `../../x` cannot leave the cache).
- My earlier "banks -> SandboxedEnvironment (drop-in)" was wrong: it is the drop-in inside the
  library (the 2.4.2 fix), not for the app's call (corrected above).
- Still for a follow-up: whole sdists read into memory; once #38 retires the swap, revisit the
  drop-in-only filter (the list then only means "safe forms to avoid" for SYNTH).
- **When rebasing after #40:** #40 splits `harvest()` into `harvest` / `_harvest`; `safe_alt` has to
  be passed through both, or every harvest raises NameError.

## Closed (2026-10-14)
PR #29 merged. What was still open moved to `handoff/2026-10-14-cathrine-open-work.md`.
