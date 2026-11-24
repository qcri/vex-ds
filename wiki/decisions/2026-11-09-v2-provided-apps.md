---
title: A provided app (a real project) is a v2 seed, with its staged files inside the seed folder
type: decision
status: draft
sources: [../../src/vexds/spec/v2.py, ../../src/vexds/spec/adapt.py, ../../tests/unit/test_seed_adapt.py]
updated: 2026-11-23
updated_by: claude (subagent, claude/paper-report)
---

Decided by Cathrine on 2026-11-09. Phase 2 of the v2 migration (#37) is split: provided apps here, synthesized
transitive seeds in #111 (Jawed), announced on #111.

**Problem.** The real apps (#107: 3 direct, 5 transitive) were legacy one-file seeds whose `app.source` and
`app.lockfile` pointed outside the repo (`~/vexds-work/realapps/...`). The v2 adapter refused every provided app.

**Decision.**
- The adapter builds a provided app, direct or transitive (`spec/adapt.py` `app_spec`): v2's `app:` block becomes the
  legacy `AppSpec` with `consumer: provided`. A synthesized transitive seed is still refused (#111).
- **The app's files live in the seed folder** (`<seed>/app/`): the upstream code it needs, the deployment glue
  `app.py` and the lock, exactly as staged and verified. `app.source` and `app.lockfile` are relative to the seed
  folder; the adapter writes them repo-relative when the folder is in the checkout, else absolute. `app.commit` is the
  upstream commit, its repository URL in `provenance.app.commit`.
  - Chosen over fetching the upstream repo at build time: the staged folders are not plain checkouts (a subset of the
    repo, our glue, and for ATS the NLTK data the app downloads at run time), it needs no new code, and a build still
    works if an owner deletes or rewrites the repo after our disclosure. The cost is ~150 MB in the private repo
    (~24 MB in #107 after its review: ATS's `nltk_data` trimmed to what the app reads; the full build archives are
    on the shared disk, `/export/cyb-ai-research-data/cshalby/vexds-realworld-archives/`, not in git).
- `app.system_deps` is new in v2 (apt packages: plagiarism-detection's PostgreSQL and Redis, titiler's libexpat1).
- `app.disclosure: pending` with `app.alias` (added 2026-11-23, #139 review): a live app not yet disclosed, which
  `vexds report paper` shows only under its alias ([[2026-11-17-paper-report]] decision 7). Provided apps only.
- Real apps get no mutants yet (#109): each `mutation.yaml` skips every form of its profile with that reason.

**Conversion check** (2026-11-09, `~/vexds-work/tools/realapp_to_v2.py`). Each of the 8 v2 seeds loads to the same
pipeline `Seed` as its legacy file except: the two paths; `app.consumer`, now `provided` (for a direct app the legacy
default was already provided; for a transitive app it only feeds `is_provided_app`, which every caller combines with
"not transitive"); and `category`, derived from the mutation profile as for every v2 seed (`deserialization`, read only
by mutate, which has no mutants here, and by the RQ1 report). The copied `app/` folders equal their sources
(`diff -r`), apart from titiler-multidim's `poc.py` (SYNTH's 10-25 PoC staged by the old method, left out so a rebuild
writes its own) and git-ignored editor files (`.DS_Store`, `.vscode/`). ATS's upstream `ats/.gitattributes` (Git LFS rules for `*.pkl`, `*.png`, `*.pdf`) is kept as
`.gitattributes.upstream`, so our repo stores those files as they are (its `.pkl` models are real; its PNGs are
upstream's LFS pointers); the app never reads it.

**Not covered.** featurebyte and openml.org run on Python 3.8; main's harness needs 3.11+, so they convert but build
only once the older-Python branch lands. dtale's v2 seed sets `start_timeout_seconds: 60` (the default is 8 s since
#104).
