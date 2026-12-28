---
topic: clean up the older seed format in the repo, and issue #185 (Semgrep/Bandit names, misleading comments, stale committed datasets)
status: open
owner:
created: 2026-12-14
branch:
---

## Goal

Jawed (2026-12-14 meeting): clean the older seed format out of the repo's directories, and do issue #185 with it.
Nothing here should change a verdict.

## Current state

**Older (legacy, single-file) seed format still in the repo** (counted 2026-12-14 on main 9856d8b5):

| Directory | Legacy `*.yaml` | v2 seed dirs |
|---|---|---|
| `datasets/kubectl-real/spec/seeds` | 3 | 0 |
| `datasets/paper10-direct/spec/seeds` | 0 | 17 |
| `datasets/paper10/spec/seeds` | 0 | 15 |
| `datasets/realworld-direct/spec/seeds` | 0 | 3 |
| `datasets/realworld-transitive/spec/seeds` | 0 | 7 |
| `tests/fixtures/seeds` | 8 | 0 |
| `tests/fixtures/seeds_v2` | 0 | 1 |

Code that still writes or reads the legacy format: `src/vexds/harvest/emit_legacy.py` (the harvester's default
`--format both` writes it), `src/vexds/spec/models.py` (the legacy `Seed`, which v2 seeds are adapted to through
`spec/adapt.py`, so the model itself stays), `seed_paths()` / `discover_seeds`, and tests that load
`tests/fixtures/seeds/`. Decide with Jawed what "clean" means: (a) migrate the 11 legacy files to v2 and keep the
loader for old datasets, or (b) also drop `--format legacy|both` from the harvester. Recommendation: (a), plus
make `--format v2` the harvester default.

**Issue #185** (open, "not urgent, after the paper's method section is settled"):
1. `v_stat.engine: semgrep` no longer means Semgrep (since #78 both run CodeQL + Pysa): 16 of 17 seeds in
   `paper10-direct`, the harvester's command-injection profile (`harvest/classify.py:46`), the schema (`spec/v2.py:408`).
   Proposed: write `codeql`, keep loading `semgrep` mapped to `codeql`, keep `vstat_tool(engine, before_78=True)`.
2. Bandit rule ids that nothing reads, in 14 seeds (7 CVEs x direct/transitive). Drop them; the validator refuses
   `rule` unless the engine is `bandit`.
3. Seed comments and provenance that describe V_stat before #78 (listed in the issue).
4. Misleading schema/seed text: `spec/v2.py:16`, `:166`, `:387` (rename `v_dyn.witness` to `effect`, loader still
   reads `witness`), templated_dictionary's "1.4.1" comment.
5. The committed datasets (`paper10-direct`, `paper10`) are older than their seeds (built 2026-09-28). To decide:
   commit the samples of the build the paper reports, or only seeds with samples in the release asset (#176).

## Added 2026-12-17 (Jawed): rename the chain fields, drop unused seed fields

Mainly Jawed's part. Catherine may clean what she comes across, but it is not required from her.
Do this together with #185 point 4 (`witness` -> `effect`), so the seed schema changes once. Background:
`handoff/2026-12-17-harvester-chain-redesign.md` and `wiki/suggestions/harvester-chain-redesign.md`.

1. **Rename into a new `chain` block** (Jawed's choice of names, 2026-12-17):

   | Today | New |
   |---|---|
   | `sink.fq_call` | `chain.entry_point` |
   | `sink.vulnerable_functions` | `chain.root_cause` |
   | `sink.harmful_calls` | `chain.sink` |

   - Everything that reads them follows: `spec/v2.py` (`Sink`, `LLM_FIELDS`, the validators), `spec/adapt.py`,
     the harvester (`emit_v2.py`, `judge.py`, `capi.py`, `vulnfuncs.py` output spelling), the mutations
     (`build/mutate.py` VCNP and VCCA, `build/vcnp_dummy.py`), V (`verify/dyn.py`, `verify/probes/`), SYNTH prompts,
     provenance keys (`sink.fq_call` -> `chain.entry_point`), docs and tests.
   - Old datasets: keep the loader reading the old names (mapped to the new ones), or migrate the committed seeds
     (`datasets/paper10*`, `realworld-*`, fixtures) in the same PR. Decide with Jawed; no verdict may change.
   - Amend `wiki/decisions/2026-11-24-paper-terminology.md`: item 7 ("'Entry point' means only the program's
     entry"; "'Sink' stays only in the harvester's own terms") and the term-table row api_c / F_c / H_c. Record the
     amendment as a new decision page and link it from the old one.
   - Not part of this step (still open on the proposal page): how a sink in a caller is recorded
     (`{call, in}`), and the entry kind field. Leave room for them, do not build them here.
2. **Drop seed fields that nothing needs.** For every field in `seed.yaml`, `synth.yaml`, `verification.yaml` and
   `mutation.yaml`, list which code reads it (`git grep`), and drop or deprecate the ones no code reads or that
   only older formats used. Candidates to check, not verified: `sink.module`, `sink.safe_alternatives` /
   `safe_alternatives_note`, `v_stat.engine: semgrep` and Bandit `rule` ids (#185 points 1-2), legacy-only fields
   kept by `spec/models.py`. Show Jawed the table before deleting anything.
3. The harvest-scale seed copies (`/home/user/Documents/Vex-DS/harvest-scale-2026-12-13/build*-seeds/`) are
   finished now and can be used as test input for the migration (copies, not the originals).

## Next steps

1. Claim; agree (a) or (b) with Jawed.
2. Branch `<agent>/seed-format-cleanup-185`. Migrate the 11 legacy seeds (check what loads them first: kubectl-real is
   a real-app dataset; the fixtures feed unit tests). Then #185 points 1-4.
3. `make test`, then `make test-slow` on fresh images. No verdict may change.
4. Point 5 needs Jawed's decision; record it in `wiki/decisions/`.
5. PR text to Jawed before it goes out; the PR closes #185 only if point 5 is decided, else a follow-up issue.

## Gotchas / do not repeat

- #185 points 4 (renaming `witness` to `effect`) touches the same field as the V_dyn witness work
  (`handoff/2026-12-14-vdyn-new-witnesses.md`). Coordinate: do the rename in one place, before or after, not both.
- The harvest-scale build seeds (`/home/user/Documents/Vex-DS/harvest-scale-2026-12-13/build*-seeds/`) are copies
  outside the repo; work on copies of them, never the originals (they are also in the tarball of
  `handoff/2026-12-17-harvest-scale-results.md`).
- `wiki/raw/` is immutable.

## Relevant wiki pages and files

- Issue #185, and issue #46 ("Build from seed schema v2, then remove the legacy seed format"; this cleanup is its
  last step); `wiki/decisions/2026-10-15-v2-migration.md` (if present), `wiki/decisions/2026-09-29-seed-harvester.md`
- `src/vexds/spec/v2.py`, `spec/models.py`, `spec/adapt.py`, `harvest/emit_legacy.py`, `harvest/cli.py`
