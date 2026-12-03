NO: FastAPI server accepts an uploaded NetCDF (POST /api/runs/import/netcdf), but writes it to a local temp file and opens that path; no fsspec chain, kerchunk not installed.

Repo BioMedAI-UCSC/terraforming (current, default-branch head) @ f38d6bc (2026-11-18). Clone: ~/vexds-work/realapps/BioMedAI-UCSC__terraforming
fsspec pin (lead): uv.lock 2026.2.0 (dask, dinosaur, torch)

App: yes, cli/server.py (FastAPI).
Route: POST /api/runs/import/netcdf (server.py:998-1006) -> _imported_netcdf_fields(payload, filename) (server.py:301-308): NamedTemporaryFile(suffix=user suffix),
xr.open_dataset(tmp.name) with engine guessed. The path is a local /tmp path, so no reference:: URL; a ".zarr" suffix would hit zarr's local store, not fsspec reference.
uv.lock has no kerchunk (engine="kerchunk" impossible). Lead file scripts/benchmark_mcd.py is a script.
