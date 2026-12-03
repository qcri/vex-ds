# fillet-flask 042bf08 staging (2026-12-02), pre-flight only, nothing run on Docker

- pipeline/requirements.in = the app's requirements.txt; pipeline/requirements.lock = uv pip compile, py3.8,
  --exclude-newer 2020-08-15 (adds ecos 2.0.7.post1, osqp 0.6.1, scs 2.1.2, future, setuptools). scs edited to 3.0.0 (see below).
- Source-only for cp38 linux: cvxpy 1.1.3, ecos 2.0.7.post1, scs 2.1.2, fastparquet 0.4.0 (+ pure-python future, sklearn, thrift: fine).
- Pre-flight (preflight-venv = uv-managed CPython 3.8, `pip install --no-deps -r lock` as the app image does):
  - scs 2.1.x (2.1.2/2.1.3/2.1.4) fails to build with current setuptools (distutils.msvccompiler); first cp38 wheel is 3.0.0 (2022-01).
  - cvxpy 1.1.3 and ecos build, but against today's numpy (build isolation), so import fails with numpy 1.18.5
    ("compiled against API version 0x10 but this version of numpy is 0xd"). app.py and core_functions.py import cvxpy at module level.
  - fastparquet 0.4.0: `No module named 'packaging'` (not in its metadata, so not in the lock).
  - Earliest cp38 wheels: cvxpy 1.1.13 (2021-05), ecos 2.0.8 (2021-12), fastparquet 0.6.0.post1 (2021-05).
- /train/ never uses cvxpy or scs (solve only in /detect_conflict via core_functions.solve_cvx).

## Option 1 (2026-12-03, Cathrine OK'd): substitutes
- Lock (pipeline/requirements.lock, also app/requirements.lock in the seed): the app's pins, except cvxpy 1.1.3 -> 1.1.13,
  ecos 2.0.7.post1 -> 2.0.8, scs 2.1.2 -> 3.0.0 (pipeline/overrides.txt), numpy 1.18.5 -> 1.20.3 (cvxpy 1.1.13 / ecos 2.0.8
  wheels are built against numpy API 0xe = 1.20+), fastparquet 0.4.0 left out (no install that imports with pandas 1.0.4;
  0.6 needs pandas >= 1.1). First attempt kept as pipeline/requirements.lock.try0-2020.
  NOTE: numpy 1.20.3 was installed by hand in preflight-venv2 after the lock; the lock file must carry numpy==1.20.3 (done below).
- preflight-venv2: all imports OK, cvxpy solves, pip check only "xgboost 1.1.1 is not supported on this platform" (wheel tag
  quirk; xgboost is not imported by the app).
- Smoke: serve.py starts the app on 127.0.0.1:5000; POST /train/ with a benign parquet -> "DATA SUCCESSFULLY LOADED", then
  KeyError on toy columns (before any outbound call; proxies pointed at a closed port).
- Bug check (scratch, harmless marker): extension-type parquet unpickles during pd.read_parquet with pandas 1.0.4 + pyarrow
  0.17.1; with pyarrow 14.0.1 no marker and a normal parquet still reads.
- Seed: seeds/fillet-flask-042bf08-ghsa-5wvp-7f3h-6wmm-transitive (from dtale's), `vexds seed validate` BUILDABLE on main and
  PR #179. Build script ~/vexds-work/fillet-27.sh (out ~/vexds-work/fillet-2026-12-03).

## Run 1 on .27 (2026-12-03 10:46-10:56, ~/vexds-work/fillet-2026-12-03): no sample
- attempt 0 rejected, blamed on the consumer (app), seed stopped: `KeyError: 'HOME_SITE'`, server exit 1. V_dyn's runner always
  runs app.py (runpy, dyn.py:1146); `launch.entrypoint` is metadata only. app.py was the app itself, so serve.py never ran.
- Fix: app/app.py = glue, the app's three files unchanged in app/fillet_flask/ (as dtale's package, ATS's APP_DIR);
  entry_file fillet_flask/app.py; old glue kept as seeds/<id>/serve.py.r1. Smoke via runpy.run_path('app.py') OK.
- Run 2 script: ~/vexds-work/fillet-r2-27.sh (out ~/vexds-work/fillet-2026-12-03-r2).

## Run 2 (11:00-11:03, ~/vexds-work/fillet-2026-12-03-r2): no sample, cause library_reach
- App up, SYNTH's PoC uploaded an extension-type parquet, /tmp/vexds_watch/pwned written (pickle.find_class eval in the app),
  V_spec ok; library_reach False: read_table never called by pandas 1.0.4 (ParquetDataset(...).read_pandas, pandas/io/parquet.py:130-134).
- Traced locally: payload fires in ParquetDataset.__init__ -> validate_schemas -> get_metadata -> _open_dataset_file -> ParquetFile
  -> ParquetReader.open -> PyExtensionType.__arrow_ext_deserialize__, before read_pandas.
- Fix (Cathrine OK, by: human): library_reach_function _open_dataset_file. Harvester gap: a transitive seed's reach function depends on
  M's version (pandas 1.0 vs 2.x); candidate for an issue. Run 3 script ~/vexds-work/fillet-r3-27.sh.

## Run 3 (11:13-11:24, ~/vexds-work/fillet-2026-12-03-r3): ADMITTED
- Affected parent vexds-20261203-109664 (attempt 0, baseline clean, fixed run clean). VCNIEP (dead guard) and VCCA (constant arg)
  admitted not_affected, both in fillet_flask/app.py. OBF alias_imports 3/3 preserved (parent: baseline clean, fixed clean).
- CNP (call-only mode, read_parquet wrapped in a feature-off guard) rejected: SYNTH's PoC imports pyarrow to write the parquet and
  crashes in the image without pyarrow, so no request reaches the guard (feature_off_reached not triggered). Same as dtale's CNP in
  rebuild-2026-11-25 and the known follow-up in wiki/sources/2026-11-10-realapp-mutants-check.md:86 ("build the payload where L is installed").
- rq1: |D|=3, |D_OBF|=3, |D_rej|=1 (mut_rejected 1).
