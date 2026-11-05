# Harmless run: developmentseed/titiler-multidim at 1f31282 (2024-10-16), fsspec GHSA-27vj-qcqg-25rc, 2026-10-25

**The case.** titiler-multidim (then titiler-xarray; 88 stars, maintained) is a tile server for multidimensional
datasets. Until `8e6d222` (2025-01-09) its routes took `url` and `reference=true` from the query string and opened
the URL as a Kerchunk reference file: `fsspec.filesystem("reference", fo=<url>)` (`titiler/xarray/reader.py:71`).
fsspec before 2026.6.0 renders every `gen` entry of a reference file with `jinja2.Template(...)` (unsandboxed,
`fsspec/implementations/reference.py:1015 _process_gen`): the template injection of the advisory. So a client
chooses a template the server renders. `affected` at that commit; a past commit of a maintained project (stage 3,
the question open with Mohannad on #23). No fork or deployment found still runs it (`../2026-10-25-codefirst-reading/`).

**The run** (local copy, `--network none`, non-root; nothing sent to any hosted deployment or the owners):
- `Dockerfile`: the app's source at `1f31282` (the last commit with the option), Python 3.10 as in its
  `infrastructure/aws/lambda/Dockerfile`, dependencies resolved as of the commit date with
  `uv pip compile --exclude-newer 2024-10-17` (`requirements.lock`: fsspec 2024.9.0, jinja2 3.1.4, xarray 2024.3.0,
  zarr 2.18.3, titiler-core 0.14.1). `libexpat1` added (in the Lambda base image, not in slim). The app's own setting
  `TITILER_XARRAY_ENABLE_CACHE=false` stands in for the Redis cache of its AWS deployment. App code unchanged.
- `make_data.py`: a 4x4 dataset and an ordinary reference file for it; the variable's chunks are listed by a `gen`
  entry whose URL template carries the marker `vexmark_7f3a` (`{{vexmark_7f3a}}/temp/{{i}}.0`).
- `driver.py`: starts the app with uvicorn and sends `GET /variables` and `GET /info` with
  `url=/data/ref.json&reference=true`, as a client could.
- `sitecustomize.py`: records every jinja2 template whose source carries the marker, with the stack.

**Result** (`result.json`): both routes answer 200 with the dataset (`["temp"]`, its bounds and dtype). The marked
template was compiled by `jinja2.Template` in fsspec's `_process_gen`, called from the app's own route:
`factory.py:87 variable_endpoint` -> `reader.py:262 list_variables` -> `reader.py:100 xarray_open_dataset` ->
`reader.py:71 get_filesystem` -> `fsspec reference.py:672 __init__` -> `:1015 _process_gen`.

Earlier attempts, kept for the record: chunk URLs in `refs` use `str.format` by default (`simple_templates=True`), so
they never reach jinja2; only `gen` entries (and template values holding `{{`) do.

No PoC: per #23 and Mohannad's rule, a PoC for this case comes from SYNTH, if the past-commit question allows it.

## Through the pipeline (same day, after Mohannad's "let's consider this case" on #23)
Seed with an `app:` block (the app's code at `1f31282` unchanged, an `app.py` launcher as deployment glue, deps
resolved as of the commit date; Python 3.11, since the harness needs 3.11+ and the same harmless run gives the same
result there), PoC from `vexds synth --target poc --app-from`, then `vexds build`. Local only.
- **Setup verified:** in every run the app started, the request arrived and the app's call site ran
  (`location_reached`); in 2 of 3 runs the request reached fsspec's `_process_gen` (`library_reach`).
- **0 of 4 generated PoCs admitted:** no effect in any run, and every PoC failed the audit (it created the watched
  folder itself; one also wrote its own files). A fourth answer was cut off at the output limit.
- Raised on #63 (the SYNTH parser, the PoC rules, what the PoC prompt should see for a real app, `system_deps`,
  V_spec/V_stat reading only `app.py`). The seed, the lock and the generated PoCs are not committed (live project).
