---
topic: end-to-end run of every CVE we have, and what to improve (2026-10-28)
status: in-progress
owner: claude (with Cathrine)
created: 2026-10-28
branch: claude/synth-async
---

## Goal
Mohannad's ask (10-28): end-to-end analysis for all our CVEs by 10-29, the list refined or extended.
Results for the team: the "End to end" section of the team page
(https://claude.ai/artifact/1Po7HbPaNKyq5XJKNDh3qt).

## Current state
- Build outputs (not committed): `~/vexds-work/e2e-2026-10-28/` (paper seeds, direct and transitive,
  plus reruns), `~/vexds-work/harvest-2026-10-28/` (nltk, gradio), `~/vexds-work/harvest-older-2026-10-28/`
  (older CVEs), crawls under `~/vexds-work/crawl-*-2026-10-28/`. Run on crimv3srv038 with fresh images.
- 131 samples from 12 of 20 seeds. Direct paper seeds: 6 admitted with every mutant (pyjwt rejected by
  its fixed-version run, giskard fails). Transitive: 5 admitted (VCNP not built for transitive; VCCA
  skipped on monai and snorkel: path sink, no file to ship). PyYAML CVE-2017-18342 admitted on 3.13.
- This branch: app prompt v3 (a coroutine sink runs to completion, wrapper included) and one-hour image
  builds. That alone did not fix the transitive seeds: their recipes have no provenance, so SYNTH never
  saw them. With the direct twin's verified recipe (local copies in
  `~/vexds-work/e2e-2026-10-28/transitive-recipe-seeds/`), terminal-controller and utcp-cli transitive
  were admitted on the first attempt (17:02, 17:16). Mutants: terminal-controller 2/3 (9 samples); utcp-cli 0/3 (5 samples: VCNIEP and VCCA applied but not admitted, to look into).
  Transitive now 7 of 8 (giskard left).
- Real world: titiler affected (10-27). Crawl over 6,000+ repos pinning our libraries: one lead,
  Merrick1307/identity-access-management-system (pyjwt 2.12.1, a tenant admin sets the JWKS URL).

## Next steps
1. Read the transitive reruns; update the team page.
2. Give every transitive paper seed its direct twin's verified recipe (provenance), in a PR.
3. 10-29 morning: file-path inputs (app takes content; VCCA ships the file), harvester skips
   pre-releases; rerun nltk and the transitive VCCA mutants. The IAM case locally (owners first).
4. PR for this branch after `make test-slow`.

## Improvements we control (after the deadline, as issues)
1. Harness image tag carries a code hash: no stale or cross-branch image (sandbox/docker.py).
2. `vexds preflight`: image matches code, heavy images prebuilt, locks install, library installs on
   our Python, no pre-release, not disputed, `--synthesize` for transitive seeds.
3. Recipe as a gate before SYNTH retries; seed fields for how to drive the sink: `taint_param`,
   `kind: content|path|url`, async, a follow-up step (giskard's render, gradio's proxy request).
4. Harvest prefers CVEs whose feature takes outside content; flags path, multi-step, OS-specific ones.
5. VCNP for transitive seeds (build/mutate.py:apply_mutation_transitive; dummy image for app images).
6. pyjwt file-read witness (#53); harvester marks fields verified when resolver + recipe pass.
7. Build outputs in the home directory by default; `vexds report e2e` for the per-CVE table.
8. A decision page for the real-world attacker model (tenant admin, authenticated user) and
   input-first, past-commit search.

## Gotchas / do not repeat
- The harness image tag is shared by every worktree: `docker rmi` the `-v0-2-0` images before a run that
  counts and check the image's code (memory: shared-harness-image).
- Transitive paper seeds need `--synthesize` (their lock folders hold no app).
- `/local` is per machine: keep results in the home directory.
