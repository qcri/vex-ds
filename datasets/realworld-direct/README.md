# realworld-direct

Real open-source apps that call the vulnerable library **directly** (app -> L), each verified by a PoC that `vexds build`
generated (SYNTH) and ran in the local, no-network sandbox. Kept in the repo, which is private, so the progress is not
lost (Cathrine, 2026-11-08). **Do not publish or share before everyone involved has been told**; see the live apps below.

| App | Commit | Library, CVE | Admitted build | Admitted samples | Live? |
|---|---|---|---|---|---|
| meshackbahati/plagiarism-detection | c6aa6fa (2026-06-03, HEAD) | pdfminer.six 20221105, CVE-2025-64512 | build-4 | 3 | **live**: owner told through private vulnerability reporting (11-06/08) |
| lilab-bcb/cirrocumulus | 6347bc1 | pyarrow, CVE-2023-47248 | build-1 | 2 | past commit, fixed upstream |
| developmentseed/titiler-multidim | 1f31282 (2024-10-16) | fsspec, CVE-2026-104851 | build-4 | 2 | past commit, option removed upstream |

Samples are the affected program plus its admitted obfuscations. There are no not_affected mutants for real apps. Each
sample passed the fixed-version run and the benign run.

## Layout

- The full archives are **not in git** (they would stay in its history; #107 review). Each app's whole working folder
  from `~/vexds-work/realapps/<app>/` (every build round with `vexds.db`, samples and rejected attempts, the build
  logs, the staged app code with its glue, the notes) is on the cluster's shared disk, team access only:
  `/export/cyb-ai-research-data/cshalby/vexds-realworld-archives/realworld-direct/<app>/<app>-full.tar.gz`,
  with `SHA256SUMS` and a `README.md` there. Extract with `tar -xzf <app>-full.tar.gz`.
- `<app>/staging/`: unpacked copies of the seed (`seed.yaml`), the glue (`app_app.py`), the lock
  (`app_requirements.lock`), and `run.sh` / `run.out`. These are for reading, and they are also in the archive.
- `spec/seeds/<seed_id>/`: the app as a **schema v2 seed** (2026-11-09; `wiki/decisions/2026-11-09-v2-provided-apps.md`), the seed to build from: `seed.yaml`, `synth.yaml` (`consumer: provided`, the upstream commit), `verification.yaml`, `mutation.yaml` (every form skipped: real-app mutants are #109), and `app/`, the app's files exactly as staged and verified, with the glue `app.py` and the lock. Build with `vexds build --seeds datasets/<this dataset>/spec/seeds/<seed_id>` (the adapter is on main since #112).

## Caveats

- The samples were built on local combinations of open PRs (#101, #102, #104, #105 and the older-Python branch), not on
  main. Each app's `run.out` records the code commit of every round. Rebuild on main once those PRs merge.
- Not in the lineage layout yet (`vexds migrate-layout`): do that with the rebuild.
- Screening notes, every NO, and the disclosure list: `~/vexds-work/realapps/NOTES.md`, and
  `handoff/2026-11-05-realapp-transitive-search.md` on `claude/handoff-2026-11-05-transitive`.
