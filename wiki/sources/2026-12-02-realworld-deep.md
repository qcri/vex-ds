---
title: Real apps admitted on a route of three or more hops (titiler-eopf), and the search for more
type: source
status: stable
sources: [../../datasets/realworld-deep/README.md, ../../datasets/realworld-transitive/README.md]
updated: 2026-12-02
updated_by: claude (for Cathrine)
---

One real app is admitted on a route with more than one intermediate package: titiler-eopf 208a4ce (a past commit,
2025-07-30), app -> titiler.xarray 0.22.4 -> zarr 3.1.1 (`FsspecStore.from_url`) -> fsspec 2025.7.0
(`url_to_fs`, then `ReferenceFileSystem._process_gen` renders the attacker's reference document with an unsandboxed
`jinja2.Template`), CVE-2026-104851. Build-12b of 2026-11-03 admitted 2 samples (the app and its import-alias
variant) with a PoC that SYNTH wrote (second attempt), the fixed-version run clean. It is not in the paper, whose
real-world set keeps to two hops ([[realworld-transitive]], rule of 2026-11-05); it is kept in
`datasets/realworld-deep/` (README: route with file:line, build code, layout, caveats), with the full working
folder on the shared disk.

## The search for more (2026-12-02)

- Every admitted real app in the local builds was listed (seed with `app.consumer: provided` or an `app:` block,
  SYNTH admitted): titiler-eopf is the only one beyond two hops. The others are direct (cirrocumulus, App A,
  titiler-multidim, featurebyte) or two hops (dtale, openml.org, docsifer, Apps B-D, and featurebyte's transitive
  route once, in an early build).
- App C fires through a three-hop path at upload too (langchain PDFPlumberLoader -> pdfplumber -> pdfminer),
  but its admitted sample was isolated to the two-hop path (check of 2026-11-06); no three-hop sample exists.
- A read-only screen of the 51 fsspec leads not screened before (3 past commits of the 2026-11-03 titiler crawl,
  48 current heads) found none: `~/vexds-work/screen-fsspec-deep-2026-12-02/REPORT.md` (local). titiler and
  titiler-eopf moved to obstore; titiler-multidim b784516 has the three-hop code path, but
  `identify_storage_backend` accepts only `file` and `s3` URLs. Lead for a later crawl: apps that pass a request
  URL to titiler.xarray's `FsReader` / `fs_open_dataset` without a scheme check.

## Caveats

- Built before the V_dyn rework and the store layout, from a local combination of branches (not main): a rebuild on
  main is needed before the sample is used as data. No NAT or OWASP run was made on it.

## See also
- [[realworld-transitive]] - the two-hop real apps of the paper
- [[2026-11-09-v2-provided-apps]] - how a real app becomes a v2 seed (same converter)
