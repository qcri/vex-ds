# realworld-transitive

Real open-source apps that reach the vulnerable library **through another package, exactly two hops**: the app calls M,
and M's own code calls L (rule from Cathrine, 2026-11-05; three hops do not count). Each case is verified by a PoC that
`vexds build` generated (SYNTH) and ran in the local, no-network sandbox. Kept in the repo, which is private, so the
progress is not lost (Cathrine, 2026-11-08). **Do not publish or share before everyone involved has been told**; see the
live apps below.

| App | Commit | Chain | Library, CVE | Admitted build | Admitted samples | Live? |
|---|---|---|---|---|---|---|
| man-group/dtale | 650a746 (2023-10-23) | app -> pandas.read_parquet -> pyarrow | pyarrow 13.0.0, CVE-2023-47248 | build-2 | 1 | past commit |
| featurebyte/featurebyte | 43650b99 (2023-11-03) | app -> pandas.read_parquet -> pyarrow | pyarrow 10.0.1 | build-2 | 2 | past commit (Python 3.8) |
| openml/openml.org | 0961cb8 | app (`server/data/views.py:213`) -> pandas.read_parquet -> pyarrow | pyarrow 8.0.0 | build-4 | 2 (+1 under_investigation: that variant's app did not start) | past commit (Python 3.8) |
| Manemax937/LegalAssistant | f410a2d (2026-07-24, HEAD) | app (`api_server.py:499` extract_pdf_text) -> pdfplumber -> pdfminer | pdfminer.six 20231228, CVE-2025-64512 | build-1 | 2 | **live**: disclosure NOT sent yet (drafts in `realapps/DISCLOSURE-DRAFTS-2026-11-06.md`) |
| Nikhilp29/ATS-Resume-Analyzer | d9700a1 (2026-06-25, HEAD) | app (`app.py:171` -> `:164`) -> pdfplumber -> pdfminer | pdfminer.six 20250506 | **build-2** (benign_handled measured) | 2 | **live**: disclosure NOT sent yet |

Two-hop apps whose repository is no longer maintained (outside the paper's set) are in `../realworld-unmaintained/`.

Two hops were checked for each case. For LegalAssistant, the PoC also fires through a 3-hop path at upload
(index_pdf -> langchain PDFPlumberLoader -> pdfplumber -> pdfminer). With that loader made to raise, the 2-hop path alone
is still admitted (check of 2026-11-06, `/local/cshalby-vexds/check-1106/`). Not counted: titiler-eopf 208a4ce, which is
3 hops (app -> titiler.xarray -> zarr 3 -> fsspec).

## Layout

- The full archives are **not in git** (they would stay in its history; #107 review). Each app's whole working folder
  from `~/vexds-work/realapps/<app>/` (every build round with `vexds.db`, samples and rejected attempts, the build
  logs, the staged app code with its glue, the notes) is on the cluster's shared disk, team access only:
  `/export/cyb-ai-research-data/cshalby/vexds-realworld-archives/realworld-transitive/<app>/<app>-full.tar.gz`,
  with `SHA256SUMS` and a `README.md` there. Extract with `tar -xzf <app>-full.tar.gz`. In ATS's archive (now one file), the
  upstream author's hardcoded Google API key in `ats/simple.py` is replaced with `DUMMY_GOOGLE_API_KEY`.
- `<app>/staging/`: unpacked seed, glue, lock and `run.sh` / `run.out`, for reading. They are also in the archive.
- `spec/seeds/<seed_id>/`: the app as a **schema v2 seed** (2026-11-09; `wiki/decisions/2026-11-09-v2-provided-apps.md`), the seed to build from: `seed.yaml`, `synth.yaml` (`consumer: provided`, the upstream commit), `verification.yaml`, `mutation.yaml` (every form skipped: real-app mutants are #109), and `app/`, the app's files exactly as staged and verified, with the glue `app.py` and the lock. Build with `vexds build --seeds datasets/<this dataset>/spec/seeds/<seed_id>` (the adapter is on main since #112).

## Caveats

- The samples were built on local combinations of open PRs (#101, #102, #104, #105 and the older-Python branch), not on
  main. Each app's `run.out` records the code commit of every round. Rebuild on main once those PRs merge, and rerun
  #101's new V_spec check ("never calls fq_call") on these apps; Jawed asked for that on #101.
- Not in the lineage layout yet (`vexds migrate-layout`): do that with the rebuild.
