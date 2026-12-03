# realworld-unmaintained

Real open-source apps admitted through the same pipeline as `realworld-transitive/` (two hops: the app calls M, and
M's own code calls L), but whose repository is **no longer maintained**: no commit within 183 days of the search, the
"maintained" rule (S5) of the paper's real-world set. They are **not in the paper**. They are kept here, as
`realworld-deep/` keeps the three-hop case, so the result is not lost (Cathrine, 2026-12-03).
The repo is private. **Do not publish or share** before everyone involved has been told.

| App | Commit | Chain (hops) | Library, CVE | Admitted build | Admitted samples | Live? |
|---|---|---|---|---|---|---|
| sutd-rms/fillet-flask | 042bf08 (2020-08-14, HEAD) | app -> pandas.read_parquet -> pyarrow (2) | pyarrow 0.17.1, CVE-2023-47248 (GHSA-5wvp-7f3h-6wmm) | run 3, 2026-12-03 | 6 (3 in `D`, 3 in `D_obf`; 1 in `D_rej`) | no deployment known; last push 2022-12-08 |

## fillet-flask 042bf08

A Flask backend of a student capstone project (price and demand models for a fish retailer). Found by the read-only
screen of 2026-12-02 for simple transitive apps (pair B, pandas -> pyarrow), where it was the simplest of four STRONG
leads; all four fail the maintained rule.

**Route**, frame by frame (no authentication):

1. app: `fillet_flask/app.py:46` `train` (`POST /train/`, form fields `cv_acc`, `project_id`, `modeltype` and the file
   `data`) saves the upload to `temp/staging/<project_id>/data_staging.parquet` (`:69-80`) and reads it with
   `pd.read_parquet(...)` (`:83`).
2. pandas 1.0.4: `pandas/io/parquet.py:130-134`, `PyArrowImpl.read` -> `pyarrow.parquet.ParquetDataset(path, ...)`.
3. pyarrow 0.17.1: `ParquetDataset.__init__` -> `validate_schemas` -> `get_metadata` -> `_open_dataset_file` ->
   `ParquetFile` -> `ParquetReader.open` (compiled) -> `PyExtensionType.__arrow_ext_deserialize__` unpickles the
   extension type named in the file's schema (CVE-2023-47248). The payload fires while the file is opened, before any
   read call.

**Result** (run 3, `vexds build --retry-poc 8`): SYNTH's PoC was admitted on its first attempt (witness file written,
`_open_dataset_file` reached, harmless run clean, fixed-version run with pyarrow 14.0.1 clean). Mutants: VCNIEP (dead
guard) and VCCA (constant argument) admitted as not_affected; CNP rejected; VCNP skipped by the seed (pyarrow's
vulnerable code is compiled, as for dtale). The import-alias variant of each of the three kept its label (the
affected one also clean in the fixed run). `vexds report rq1`: |D| = 3, |D_OBF| = 3, |D_rej| = 1.

**Why CNP is rejected**: SYNTH's PoC builds its parquet with `import pyarrow` inside the sandbox, so in the image
without pyarrow it fails before it sends a request, and the app's feature-off handling is never reached. dtale's CNP in
the paper's rebuild fails the same way; the follow-up ("build the payload where L is installed") is in
`wiki/sources/2026-11-10-realapp-mutants-check.md`.

**Runs 1 and 2** were rejected for faults in the seed, fixed before run 3 (details in `staging/NOTES.md`):
- run 1: V_dyn always starts `app.py` (`launch.entrypoint` is not used), and `app.py` was the app itself, not the
  deployment glue, so the app crashed at import (`KeyError: 'HOME_SITE'`). Fixed by the layout dtale's and ATS's seeds
  use: `app/app.py` is the glue, the app's three files are unchanged in `app/fillet_flask/`.
- run 2: the exploit fired, but `library_reach_function` was `read_table`, copied from dtale's seed (pandas 2.x calls
  it; pandas 1.0.4 never does). Now `_open_dataset_file`, written by hand (`by: human`, with the traceback as its
  source): the harvester proposes the function from the advisory alone and cannot see which API the pinned M calls.

**Environment**: the app's pins could not all be installed on Python 3.8 today (source-only releases that build
against today's numpy or not at all). pandas 1.0.4 and pyarrow 0.17.1 are as pinned; cvxpy 1.1.3 -> 1.1.13, ecos
2.0.7.post1 -> 2.0.8, scs 2.1.2 -> 3.0.0 and numpy 1.18.5 -> 1.20.3 (the oldest releases with usable wheels), and
fastparquet 0.4.0 is left out (no release that imports with pandas 1.0.4; the app never imports it, pandas falls back
to it only without pyarrow). `/train/` does not use cvxpy. The lock: `staging/requirements.in` +
`staging/overrides.txt`, `uv pip compile --python-version 3.8`; the first, uninstallable attempt is
`staging/requirements.lock.try0-2020`.

**Build code**: PR #179's head 890a439b (main 1fd07cb0 + the OBF harmless and fixed runs and the V_stat rule; approved
2026-12-03, not merged yet), on 10.4.64.27, scripts `staging/fillet{,-r2,-r3}-27.sh`. V_stat is advisory, as for every
provided app.

## Layout

- The full archive is **not in git** (#107 review). The working folder `~/vexds-work/realapps/fillet-flask-042bf08/`
  (notes, lock attempts, the seed, local smoke tests) without its local test virtualenvs and compiled wheels (about
  5 GB, rebuilt from the lock), plus the three builds `fillet-2026-12-03{,-r2,-r3}` with their scripts and logs, is on
  the cluster's shared disk, team access only:
  `/export/cyb-ai-research-data/cshalby/vexds-realworld-archives/realworld-unmaintained/fillet-flask-042bf08/fillet-flask-042bf08-full.tar.gz`
  (sha256 `c3e897365f14f3d04f3895b48c33bfb01617cfff611826970984090a201dfa2b`, also in `SHA256SUMS` there).
- `fillet-flask-042bf08/staging/`: the notes, the lock inputs, the first lock attempt, run 1's glue (`serve.py.run1`)
  and the three build scripts, for reading.
- `spec/seeds/<seed_id>/`: the v2 seed (`consumer: provided`) and `app/`, byte for byte the program run 3 admitted
  (`diff -r` against its `D/synth/code` and `shared/requirements.lock`). Build with
  `vexds build --seeds-dir datasets/realworld-unmaintained/spec/seeds --seeds <seed_id>`.

## Caveats

- Built on PR #179's code, not on main: rebuild on main once #179 merges.
- No NAT or OWASP run was made on it.
- The other STRONG leads of the 2026-12-02 screen (same rule failure) are not built: msk-mind/luna-waystation e959bf1
  and Robin66014/DataQualityTool 59448fb (pandas -> pyarrow), chinkan/wizledger-statement-processor 8853bb4
  (pandas -> fsspec, untested `data:` inner URL). Screen report: `~/vexds-work/screen-simple-transitive-2026-12-02/`
  (local, not in git).
