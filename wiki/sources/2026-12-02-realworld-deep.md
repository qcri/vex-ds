---
title: Real apps admitted on a route of three or more hops (titiler-eopf), and the search for more
type: source
status: stable
sources: [../../datasets/realworld-deep/README.md, ../../datasets/realworld-transitive/README.md, ../raw/2026-12-02-realworld-screens/README.md]
updated: 2026-12-03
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

## Rebuilds on main's code (2026-12-02)

Both on the shared disk next to the full archive (`.../realworld-deep/titiler-eopf-208a4ce/`, sha256 in the
archive's `SHA256SUMS`), not in git (the `.gitignore` keeps real-world build runs out).

- **r1** (`eopf-deep-2026-12-02.tar.gz`, code 3e7928c7 = main + this dataset, `vexds build --retry-poc 8`): admitted
  again (D 1, D_obf 1). No mutants, because the converted `mutation.yaml` still carried the "#109" skips.
- **r2** (`eopf-deep-2026-12-02-r2.tar.gz`, code 1d1a9d76, every mutation form; host crimv3mgpu015, 13:29-13:37,
  exit 0): SYNTH admitted on its 3rd attempt (retries_to_first 2), fixed-version run clean, $0.26; the import-alias
  OBF variant kept its label. The build refused all four mutation forms, each for a reason of the app, not a crash:
  VCNP needs `vulnerable_functions` in the seed (not set); VCNIEP finds the app's `fsspec.url_to_fs` call at module
  level in `titiler/eopf/main.py`, so it runs at startup; VCCA finds no argument of `url_to_fs` it can change; CNP's
  `pip check` fails because s3fs 2025.7.0 requires fsspec. Inline mitigations: the `unsafe_parser` profile.
  So the sample stands as admitted on main, with no mutants.

## Screens of 2026-12-02 (reports in wiki/raw)

`wiki/raw/2026-12-02-realworld-screens/` (redacted copies: live apps by letter; downloaded third-party code left out):

- `fsspec-deep/`: the 51 leads above, all NO.
- `pdfminer-deep/`: pdfminer apps on three or more hops. App C is STRONG on three hops (`POST /documents` ->
  langchain `PDFPlumberLoader` -> pdfplumber -> pdfminer), not built as a three-hop sample; niteshchavan/RAG_Application
  MAYBE but unmaintained; the rest NO.
- `simple-transitive/`: two-hop pandas -> fsspec and pandas -> pyarrow apps. STRONG 4 (DataQualityTool 59448fb,
  fillet-flask 042bf08, luna-waystation e959bf1, wizledger 8853bb4), all failing the maintained rule; MAYBE 3; NO 42.
  fillet-flask was built and admitted (2026-12-03): `datasets/realworld-unmaintained/` on branch
  `claude/realworld-unmaintained`.

## Caveats

- The first admission (build-12b) was on a local combination of branches; r1 and r2 confirm it on main's code.
- No NAT or OWASP run was made on it. No mutants (see r2).
- Leads not followed: App C's three-hop sample; titiler.xarray `FsReader` callers; VCNP would need
  `vulnerable_functions` added to the seed by a pipeline tool, not by hand.

## See also
- realworld-unmaintained (branch `claude/realworld-unmaintained`) - fillet-flask, the two-hop app that fails the maintained rule
- [[realworld-transitive]] - the two-hop real apps of the paper
- [[2026-11-09-v2-provided-apps]] - how a real app becomes a v2 seed (same converter)
