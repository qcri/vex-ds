---
title: nat3 runs PR #218 (CISA vocabulary) at 501a448 with Gemma; one `vexds nat3 run` command
type: decision
status: draft
sources: [../../configs/generators.yml, ../../configs/nat/pretriage3/README.md, ../../src/vexds/evaluate/generators/nat3/runner.py, ../../src/vexds/evaluate/generators/nat3/run.py, ../../src/vexds/evaluate/generators/nat3/README.md, ../sources/2026-11-16-nat3-gemma4-run.md]
updated: 2026-12-01
updated_by: claude (for vex-ds-v4-53; vex-ds-v4-e9; #153 review; vex-ds-v4-20)
---

**Decision (Jawed, 2026-11-19).** A new registry entry, `nat3-cisa-gemma4-26b-a4b`, scores the
benchmark with the version of NVIDIA's vulnerability-analysis that Jawed proposed to NVIDIA:
PR #218 on NVIDIA-AI-Blueprints/vulnerability-analysis, commit
`501a448952525bceb01e36e71c162196b3261903`, run with the PR's `config-cisa-vex.yml`. That
config makes NAT's VEX categorizer answer in CISA's vocabulary itself (four statuses, five
`not_affected` justifications). The model is the one of `nat3-gemma4-26b-a4b`. All runs go
through one command, `vexds nat3 run`, which replaces the bash loops of the 2026-11 runs.

## The blueprint version

- 501a448 is NVIDIA's `develop` (3 commits past the 3.0.0 tag, 16 `src/` files changed by
  them) plus the PR's 3 commits (`data_models/vex_vocabulary.py`,
  `prompts/cisa_vex_categorizer.py`, `configs/config-cisa-vex.yml`, ...). `develop` pins
  `nvidia-nat==1.8.0`, as 3.0.0 does. Its `config.yml` is the 3.0.0 one;
  `config-cisa-vex.yml` differs only by `vocabulary: cisa` on the categorizer, a
  `cisa-vex-...` stage-cache namespace and no FastAPI front end (local clone
  `vuln-analysis-cisa`, `git diff 3.0.0 501a448`).
- So the entry is **not** a 3.0.0 run: `generator_version` is
  "vuln-analysis develop@501a448 (PR #218, CISA vocabulary) / nvidia-nat 1.8.0 / no web search /
  gemma-4-26b-a4b-it-fp8". `vexds nat3 remap` (3.0.0 rows only) never touches its rows.
- How an entry pins a blueprint (`runner.py`): `image:` (own tag, `vuln-analysis:pr218-501a448`),
  `blueprint_source: {repo, ref, commit}` and `blueprint_config:` (a file in the image's
  `/workspace/src/vuln_analysis/configs/`, default `config.yml`). The image is built with the
  label `vexds.blueprint.commit=<commit>`, and preflight refuses an image whose label differs.
  Build commands: the nat3 README.

## The mapping

- With `vocabulary: cisa` in the run's config, the answer is already CISA. It is mapped by
  `runner.map_cisa`, the mapping the CISA categorizer prompts already used (moved there from
  `recategorize.py`, which imports it): `affected` + `none` -> affected; `not_affected` + one of
  the five justifications -> as is; `fixed`, `under_investigation` and anything else -> Off.
  Rows record `mapping: cisa-direct@2026-11-15` and `vocabulary: cisa` in `raw_output`.
- The runner reads the vocabulary from the config it builds, not from the registry, so the
  mapping always follows what NAT was actually told.

## The model

- Same as `nat3-gemma4-26b-a4b` (sources/2026-11-16-nat3-gemma4-run): RedHatAI's FP8 Gemma 4
  26B-A4B-it at ed35d7ab on vLLM v0.33.0 (`vexds-vllm`, network `vexds-llm`), NAT's own
  per-role temperatures, no web search, no key.
- `max_tokens_cap: 16384` is kept on purpose, so prompt + output fit the 128k context: in the
  2026-11-16 Gemma runs 5 of 11,728 calls hit the 16k output cap, and p99 output was 2,067
  tokens (figures from vex-ds-v4-53, 2026-11-19; recorded in the entry's provenance).

## The run command

`vexds nat3 run --generator <nat3 entry> --run-tag <tag> --samples canonical|twins|all
--dataset <d> [--dataset <d2> ...] [--skip-seed GLOB] [--skip-form GLOB] [--sample-id ID]
[--limit N] [--include-unadmitted] [--dry-run]` (`nat3/run.py`):

- To-do samples: the chosen set (held_out = 0, 1 or both), minus seed-id / form globs (the form
  is `synth` or the program's mutation form, read from `repo_path`; a twin has its parent's
  form), minus samples with a `generator_verdicts` row for the entry's `generator`,
  `generator_model` and `generator_version` (the `score` cache key; `nat3-nemotron` and
  `nat3-claude-opus-4-6` share a version, so the version alone is not enough).
  Ordered by seed, then sample, as the scripts were.
- Unadmitted samples (truth neither `affected` nor `not_affected`: `under_investigation`,
  `fixed` or no label) are left out by default (2026-11-25), since they have no ground truth;
  `SUMMARY` and `TODO` print `skipped unadmitted N`. `--include-unadmitted` (the name
  `report nat-failures` uses) runs them anyway. The reports drop them only once PR #168
  (rq2/rq3 `SCORED_TRUTH`, `n_excluded_unadmitted`) and PR #158 (`report nat-failures`)
  merge; before #168, rq2/rq3 count unadmitted rows, so a run made with this skip has a
  lower rq2 `n` than an older run of the same dataset.
- One sample at a time through `score.score_one` (the step `vexds score` runs, split out of
  `score_samples`), run id `<run-tag>-<dataset dir>`. A failed run or an exception (e.g. a leak
  refusal) records nothing; the loop goes on and a rerun retries it.
- stdout: `START` and `DONE rc=<rc> <verdict> truth=(...)` per sample, `SUMMARY` per dataset,
  `ALL-DONE`. `<dataset>/nat3_runs/<run-tag>-<dataset>/run.log` holds the full log and
  `RUN.txt` the vexds commit (`+dirty` when tracked files differ), command, entry, image,
  blueprint and start/end per invocation.
- The scripts' combined skip (VCCA twins of the pyyaml and titiler seeds only) is not one
  filter: `--skip-seed` and `--skip-form` each leave out on their own. That skip was for
  P5/P8, since fixed on main.

## The patched blueprint (`-pretriage3`, the paper's "fixes" runs)

`nat3-cisa-gemma4-26b-a4b-pretriage3` is this entry on `vuln-analysis:pr218-501a448-pretriage3`:
the released image + one vexds patch carrying six pre-triage and tool fixes, one fork commit
each, posted to NVIDIA as PRs #221-#226 (issue #220); table and build in
`configs/nat/pretriage3/README.md`. No web search, like the released entry, so the pair
measures the six fixes. Its own `generator_version` (`... + pre-triage/tool fixes: ... vexds patch
sha256:47614f78 ...`) keeps its rows apart. An entry's `blueprint_patch: {file, sha256}` makes
preflight check the committed patch's sha256 and the image's `vexds.blueprint.patch` label.

- It is the paper's "fixes" generator: run tags `cisa-pretriage3-nosearch-1` and `-obf`
  (`rebuild-2026-11-22/RUN-nat-nosearch.txt`, vexds e0f34fee, image sha256:4e05587083b4,
  label 47614f78; `rebuild-2026-11-25/tables/nat-3f/COMMIT.txt`). The entry on main equals
  e0f34fee's field for field except `provenance.note` (it named the `-pretriage2` entry, not on
  main).
- First on PR #167 (vex-ds-v4-e9) with SearXNG web search; the fixes part moved to its own
  PR. The search entry (`-searxng-pretriage3`) and the intermediate `-pep503`/`-pretriage2`
  entries stay off main: the search results were junk and a corrected search run is planned.
- A rerun from main skips unadmitted samples by default (#166); the paper's run at e0f34fee
  ran them, and the reports leave them out either way.

## See also
- [[2026-11-11-nat-redesign]] - the nat3 design (images, leak scan, store) this builds on
- [[2026-11-16-nat3-gemma4-run]] - the Gemma setup and its 3.0.0 results
- `configs/nat/pretriage3/README.md` - the six fixes, their fork commits and NVIDIA PRs
