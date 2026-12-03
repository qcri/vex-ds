NO: the FastAPI api.py serves water-quality queries via EA/CS clients; the lead xarray open (samples.py:1954) is on a local eo_bands file path.

Repo FinleyGibson/eoflow (current, default-branch head) @ 4369081 (2026-08-05). Clone: ~/vexds-work/realapps/FinleyGibson__eoflow
fsspec pin (lead): uv.lock 2026.4.0 (dask)

App: yes, src/eoflow/api.py (FastAPI: /ea/water-quality, /cs/water-quality, /combined/...), using eoflow.ea/eoflow.cs HTTP clients.
samples.py:1954 xarray.open_dataset(eo_bands_path) on a sample's local layer file. No fsspec/zarr/reference sink reachable from api.py.
