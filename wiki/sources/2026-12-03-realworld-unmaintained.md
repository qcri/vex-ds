---
title: A real app admitted on a simple two-hop route but no longer maintained (fillet-flask), kept outside the paper
type: source
status: stable
sources: [../../datasets/realworld-unmaintained/README.md, ../../datasets/realworld-unmaintained/fillet-flask-042bf08/staging/NOTES.md]
updated: 2026-12-03
updated_by: claude (for Cathrine)
---

sutd-rms/fillet-flask at 042bf08 (2020-08-14) is admitted on the same shape as dtale and openml.org: the request
handler passes the attacker's upload to pandas (M), and pandas reads it with pyarrow (L), CVE-2023-47248. `POST /train/`
saves the multipart file and calls `pd.read_parquet` on it (`fillet_flask/app.py:83`, no auth); pandas 1.0.4 opens it
with `pyarrow.parquet.ParquetDataset`, and pyarrow 0.17.1 unpickles the file's extension type while opening it. The repo's
last push is 2022-12-08, so it fails the real-world set's "maintained" rule and is not in the paper; it is kept in
`datasets/realworld-unmaintained/` (README: route, environment, build code, caveats), with the full working folder on
the shared disk.

## Result (2026-12-03, PR #179's code on 10.4.64.27)

Run 3 admitted SYNTH's first PoC (harmless run clean, fixed run with pyarrow 14.0.1 clean), VCNIEP and VCCA as
not_affected, and all three import-alias variants; CNP was rejected and VCNP skipped by the seed. `report rq1`:
|D| = 3, |D_OBF| = 3, |D_rej| = 1.

## What it showed about building real apps

- **V_dyn always starts `app.py`** (the coverage runner, `verify/dyn.py:1146`); `synth.app.launch.entrypoint` is
  recorded but not used. An app whose own entry module is `app.py` needs the glue layout of dtale or ATS: `app/app.py`
  the glue, the app's files unchanged in a subfolder, `v_dyn.entry_file` pointing there. Run 1 used `python serve.py`
  and the app crashed at import (`KeyError: 'HOME_SITE'`), blamed on the app, so the seed stopped.
- **The reach function of a transitive seed depends on M's version.** dtale's seed checks pyarrow's `read_table`,
  which pandas 2.x calls; pandas 1.0.4 reads through `ParquetDataset`, and the payload fires in
  `ParquetDataset.__init__ -> ... -> _open_dataset_file -> ParquetReader.open`, before any read call. Run 2 fired the
  effect but failed `library_reach`. The seed now names `_open_dataset_file` (`by: human`); the harvester proposes
  the function from the advisory alone and cannot see this.
- **CNP with a PoC that imports L**: SYNTH's PoC writes its parquet with pyarrow inside the sandbox, so it fails in the
  image without pyarrow and no request reaches the app. Same as dtale ([[2026-11-10-realapp-mutants-check]]); the
  follow-up there, building the payload where L is installed, is still open.
- **Old pins**: several 2020 source-only releases (cvxpy, ecos, scs, fastparquet) no longer build or import against
  the pinned numpy; the lock substitutes the oldest releases with usable wheels and keeps M and L as pinned (README).

## See also
- [[realworld-transitive]] - the paper's two-hop real apps
- [[2026-12-02-realworld-deep]] - the three-hop case, kept apart the same way (branch claude/realworld-deep)
