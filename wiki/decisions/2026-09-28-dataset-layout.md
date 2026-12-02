---
title: Built datasets are laid out by program lineage
type: decision
status: stable
sources: [../suggestions/dataset-layout.md, ../../src/vexds/store/progstore.py, ../../src/vexds/store/migrate.py, ../../README.md]
updated: 2026-09-28
updated_by: claude
---

**Update 2026-11-25:** program folders now sit in one folder per store (D, D_obf, D_rej, refused) inside the seed folder: [[2026-11-25-separate-stores]].

**Decision.** A built dataset holds one folder per program, named by how the program was
made, with the program's code beside its dataset record, and one copy per seed of what the
seed's programs share. Nothing Docker-specific is stored: replay and export assemble a
program's build context when needed. Chosen by the user on 2026-09-28 (option B of
[[dataset-layout]]); implemented on branch `claude/dataset-layout`.

**Why.** The 0.2 layout named program folders by random ids (`programs/<run>/<prog>/`), kept
each sample JSON apart from its code, and stored a full Docker build context per program:
paper10's 84 folders held 756 files, `run_harness.py` 84 times with one distinct content.
You could not see from the tree which program was a mutant, which mutation, or whether the
LLM wrote it. See [[dataset-layout]] for the counts.

## The layout

```
<dataset>/<seed_id>/
  seed.json                          the effective seed (interpreter pinned)
  metrics.json
  shared/{poc.txt, requirements.lock, poc.py}
  synth/{code/, sample.json}
  synth.obf-<obf id>/
  mut-<mutation id>/
  mut-<mutation id>.obf-<obf id>/
  rejected/attempt-<n>/{code/, poc.txt, verdict.json}
```

Authoritative description: the module docstring of `src/vexds/store/progstore.py`.
`programs.repo_path` is `<seed_id>/<lineage>`; every reader goes through it.

## Differences from the suggestion

- Folder names use the mutation id verbatim (`mut-vcnp_remove_yaml_load`), so they match
  `metrics.json` and `programs.transform`.
- `seed.json` (the seed the build actually used, as JSON) instead of `seed.yaml`: for an
  LLM-written closure the build retargets `app.source` at the generated code, and replay
  needs that seed, not the spec file.
- No `dataset.json`: `rq1_metrics.json` and `build.log` keep their names (the paper and the
  wiki cite them), and model / git revision are already in the `runs` table.
- Rejected synth attempts are archived (`rejected/attempt-<n>/` with the per-oracle verdict),
  which answers the suggestion's first open question. A failed seed's old `_app/` had to
  go somewhere, and it is what the ply failure needs to be diagnosed.
- `vexds build` refuses to build a seed whose folder already exists in `--out` (it used to
  wipe it, which would now orphan the seed's DB rows).
- `code/` gets the app's modules and packages; PoC material (`poc.body`, `poc.py`,
  `gen_payload.py`) always goes to `shared/`.

## Behaviour changes

- **NAT staging no longer leaks the exploit.** 0.2 staging copied the program folder minus a
  denylist that missed `poc.body` (and a fixture's `poc.py`): for all 84 transitive paper10
  programs the exploit payload would have reached the generator's workspace. Staging now
  copies `code/` plus the dependency manifest only, and the denylist also lists those files.
  No v4 dataset had been NAT-scored. Whether v3's RQ2 run was exposed has not been checked.
- **Sample records say which V_stat engine ran.** 0.2 hard-coded `bandit@1.7.x`; paper10 ran
  CodeQL (84/84), paper10-direct Semgrep (100) and Bandit (12). `provenance.origin` is new.
- Replay always builds `FROM vexds-harness:base-py<ver>-<version>`, the base the build
  verified in; the legacy-tag fallback from the src-layout follow-ups is gone, because
  migrated programs no longer store a Dockerfile.
- `vexds report realism` measures each seed's `synth` program (0.2 took whichever program
  had the first random id).
- New commands: `vexds export <program|sample id>`, `vexds migrate-layout`.

## Verification

See `log.md` (2026-09-28, dataset layout) for the migration and replay results.

## See also
- [[dataset-layout]] - the suggestion this implements
- [[2026-09-27-src-layout]] - the package layout this builds on
