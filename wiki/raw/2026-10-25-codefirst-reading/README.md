# Code-first with the activity rule, read by hand: pyjwt and fsspec, 2026-10-25

`vexds crawl codefirst` with the activity rule (a commit on the default branch within 183 days, 5+ commits in the
last 12 months, not archived, not a fork; stars recorded only), then the code of every vulnerable, maintained repo
read without running anything or contacting any project. Each folder has the run's `funnel.json`,
`candidates.json` (maintained and vulnerable pin today) and `codefirst.jsonl.gz` (every repo the search found).
pyarrow under the same rule is in `../2026-10-22-harmless-run-scout/` (1 candidate, scout).

| Run | Advisory | Repos found | Maintained | A pin | Vulnerable pin |
|---|---|---|---|---|---|
| `pyjwt-active` | GHSA-993g-76c3-p5m4, GHSA-9v7f-9g4p-ffgj (PyJWKClient: follows redirects; no scheme allow-list) | 2,415 | 1,029 | 251 | 171 |
| `fsspec-active` | GHSA-27vj-qcqg-25rc (template injection in ReferenceFileSystem) | 1,496 | 238 | 33 | 22 |
| `fsspec-services` | same; queries for web routes that open a client's reference URL | 1,050 | 584 | 110 | 50 |

**Result: 0 `affected` candidates.** In every repo read, the dangerous input (the JWKS URL, the references
document) is chosen by the project or its operator, never by a client.

## pyjwt: the jku subset (13 of 171)
Both advisories need the JWKS URL to come from the attacker (built from the token's `jku` or `iss` before it is
verified). The 13 repos whose matched file also mentions `jku` (`pyjwt-active/jku-subset.json`):
- 11 committed a virtualenv; the match is pyjwt's own `jwt/jwks_client.py` inside it.
- iliazlobin/events-concierge: a test file.
- OS2mo/os2mo (and its mirror magenta-aps/os2mo): `mora/auth/keycloak/oidc.py` builds the URL from its Keycloak
  settings (`{schema}://{host}:{port}/auth/realms/{realm}/protocol/openid-connect/certs`) and passes the token
  to `get_signing_key_from_jwt`. Vulnerable code runs on every request, with a URL the attacker cannot choose:
  **VCCA-shaped**. `jku` appears only in `tests/test_oidc.py`.
The other 158 match `PyJWKClient` with `get_unverified_header` or `request.headers`; not read.

## fsspec: the 22 maintained, vulnerable repos (`fsspec-active`)
Read by three agents (clone, grep, read; nothing run). Rule they used: `fsspec.filesystem("reference")` without
`fo=` cannot load a references document, so choosing only the protocol name does not reach the template code.

| Repo | Kind | Verdict | Why |
|---|---|---|---|
| Arbol-Project/gridded-etl-tools | climate ETL library | VCCA-shaped | `transform.py` writes Kerchunk JSON from public files, reopens it as `reference://` with `fo` = its own path |
| carbonplan/cmip7-virtualization | notebooks, scripts | VCCA-shaped | writes refs of public CMIP6 files and reopens them; one remote ref is its own bucket |
| oceanmodeling/seanode | library + CLI | VCCA-shaped | refs generated from NOAA's public buckets into a local dir, reopened; API takes model, dates, stations |
| podaac/virtualzarr-gen | NASA batch job | VCCA-shaped | builds refs for Earthdata collections and reopens them; collection set by the operator |
| BLayman-NOAA/AA-SI_recipe_manager | CLI + loopback UI | operator-only | recipe URLs reach `url_to_fs`; no `fo`, no reference code |
| Emmi-AI/noether | ML framework | operator-only | `--source-url` to `url_to_fs`; no reference code |
| ymiftah/nemdb | CLI | not relevant | `--filesystem` names a protocol; no `fo` |
| Cledar/cledar-python-sdk | SDK | not relevant | passes the caller's path to `fsspec.open`; nothing in the repo passes untrusted paths |
| spaceml-org/georeader, torchgeo/terrakit | libraries | not relevant | fixed protocols; no API takes a references document (not an M) |
| climate-federation/legoESM, jhbravo/mpasviewer, YuigaWada/CaptionEvalKit-for-VLMs, jkobject/pert-gym | research code | not relevant | fixed buckets or protocols (s3, gs, https, hf) |
| NVIDIA-NeMo/Nemotron (+ 2 identical copies), GhostPeony/bashgym, jakbuczarnecki/intergrax | frameworks | not relevant | "reference" is a word, an MCP URI or the project's own scheme |
| devbyvansh/CHAT-WITH-PDF, hemanthsreeramu-spec/IQEA_refined_version, shanka4003/blqc_new | demo apps | not relevant | the match is fsspec inside a committed virtualenv |

Not in the 22, checked because they once had a client-facing `reference` option: developmentseed/titiler-multidim
and titiler-cmr. Current code has no reference support (the old titiler-xarray `reference` parameter is gone).

## fsspec: services (`fsspec-services`, 50)
Queries for routes (FastAPI, Flask, `Query`, xpublish, TiTiler) that open a reference URL. All 101 matched files
fetched and grepped for `reference://`, `"reference"`, `kerchunk`, `ReferenceFileSystem`; 7 repos open references:
- Arbol, podaac: as above.
- cedadev/cci-tools, Deutsches-Klimarechenzentrum/2catalogs: batch catalogue builders, refs they make or host.
- earthaccess-dev/earthaccess: `virtual/core.py` writes refs of NASA granules and reopens them (VCCA-shaped).
- ocean-ai-data-challenges/dc-tools: builds ARGO refs from GDAC files and reopens them (VCCA-shaped).
- cedadev/datapoint: a client library; opens the Kerchunk `href` of an item in CEDA's STAC catalogue, so whoever
  runs the catalogue picks the document. A trusted server, not a client of the app.
Service-shaped repos without reference code: simonbesnard1/eoforeststac `deploy/titiler/app.py` takes a `url`
query parameter, checks it against an allow-list (`s3.gfz.de` and fixed path prefixes) and opens plain Zarr;
sentinel-hub/titiler-openeo, earth-mover/xpublish-tiles, opera-adt/bowser, kalisio/kazarr, NVIDIA/earth2studio:
"reference" is a word (georeferenced, reference date, reference time). The rest: ML or data repos where the
broad queries matched an unrelated file.

## Lesson
Code search finds **who uses a library**, rarely a place where **a stranger controls the input**. For fsspec's
reference feature the users are climate-data pipelines that open references they made; for PyJWKClient the
JWKS URL is configuration. Both give VCCA shapes, not `affected` cases.

## Follow-up the same day: all of pyjwt, and a client-supplied reference in titiler
**pyjwt, the other 158.** The matched file of each of the 171 repos fetched (165 outside committed virtualenvs):
in all 153 non-test files the JWKS URL is a setting, an environment variable or a fixed provider (Supabase, Clerk,
Cognito, Azure, Apple, Keycloak). Code that reads `iss` from the unverified token first checks it against a fixed list
or the configured issuer (Cursiva, OpenTrace, crispy-waddle, Cohere's north-mcp SDK, an open-webui fork, ReLIFE).
0 `affected`. Past-commit lead: Heishigan/Cursiva `backend/auth.py` says an empty allow-list once meant any issuer
was trusted, so an earlier commit may have fetched keys from a URL in the token.

**titiler: the shape exists, at past commits.** developmentseed/titiler-xarray, renamed titiler-multidim (88 stars,
maintained), took `?url=...&reference=true` from the client and ran
`fsspec.filesystem("reference", fo=<the client's url>)` (`titiler/xarray/reader.py` at `c0893d1`, 2024-03-21): a
client chooses the references document, the input the fsspec advisory needs. Removed by `8e6d222` (2025-01-09, "use
factory from titiler.xarray"); no `titiler.xarray` release on PyPI has it (0.19.0 to 0.21.0 checked). Today:
- 7 forks pushed since 2025 (ne4os, garage-tech, christophenoel, maxrjones, curtis18, jbusecke, NOC-OI): none has it.
- NOC-OI/class_titiler_xarray keeps the old reader, fsspec unpinned; last commit 2024-08-29: not maintained.
- NASA-IMPACT/veda-deploy pins titiler-multidim as a submodule at `0e0181b` (2025-03-05): after the removal.
So titiler-multidim before 2025-01-09 is an `affected` case of a maintained project at a past commit (stage 3), the
question open with Mohannad on #23. Hosted deployments were not contacted.
