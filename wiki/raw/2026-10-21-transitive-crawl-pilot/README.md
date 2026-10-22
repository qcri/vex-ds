# Transitive crawl pilot: first runs, 2026-10-21

**Live projects are named here. Nothing in this folder is reported to their owners, published or used
in the paper until Mohannad approves (#23: a working PoC and a maintained repo first).** Every label
below is a candidate from reading code; none has been run.

## Lockfile-first (`vexds crawl locks`, `vexds crawl callers`)
Stage 1's advisories, top 20 libraries by downloads, 3 newest affected releases each, poetry/uv/pdm
locks, 100 per GitHub code search (`--per-query 100`).
- Hunt `affected` (pyarrow, pyyaml, jinja2, pyjwt, fsspec, python-multipart, aiohttp):
  `locks_funnel_affected_hunt.json`, `locks_affected_hunt.jsonl.gz`. 4,935 locks, 2,948 transitive,
  809 direct, 1,161 where the version string belonged to another package.
- Stage 2b, whether M calls the vulnerable function: `callers_funnel_affected_hunt.json`,
  `callers_affected_hunt.jsonl.gz`. M calls it in: pyarrow 207 of 220, jinja2 144/680, pyyaml 82/94,
  pyjwt 70/433, fsspec 53/639, aiohttp 0/396, python-multipart 0/486.
- Hunt `not_affected` (numpy, scikit-learn: disputed, not built; pydantic-settings, setuptools):
  `locks_funnel_not_affected_hunt.json`, `locks_not_affected_hunt.jsonl.gz`. Recorded only.
- pyarrow followed to the app: the 156 repos where pandas calls pyarrow's readers were cloned (code
  only, nothing run); 10 call `read_parquet`/`read_feather`/`read_orc` themselves, all on their own
  files (local paths, their own S3 bucket, script arguments), **0 on an upload**.

## Code-first (pyarrow, CVE-2023-47248, affected < 14.0.1)
GitHub code search, first 100 results of each: `file_uploader read_parquet` (1,080 files),
`file_uploader read_feather` (96), `UploadFile read_parquet` (967), `UploadFile read_feather` (38),
`"request.files" read_parquet` (595), `gr.File read_parquet` (44): 418 repos read; 179 name a pyarrow
version; 15 pin or lock a vulnerable one exactly (a `>=` bound is not a pin).
`codefirst_pyarrow_candidates.json`, read by hand: 7 affected candidates (2 transitive:
Sivolc2/auto_wing_hacks, arsnfreitas/pipeline-para-analise-de-credito), 6 VCCA candidates, 1 unknown,
1 not through pyarrow (polars).

Code-first gave 7 candidates from 15 repos; lockfile-first gave 0 from 220 apps. Labels follow
`wiki/suggestions/real-world-labelling.md`; the next test is the harmless run with a marker.
