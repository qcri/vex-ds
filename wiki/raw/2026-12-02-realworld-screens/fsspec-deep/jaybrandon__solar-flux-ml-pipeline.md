NO: FastAPI inference API (src/inference/api.py) serves predictions; the lead src/feature/backfill.py is a batch job opening a temp file it downloaded.

Repo jaybrandon/solar-flux-ml-pipeline (current, default-branch head) @ 92ff4d1 (2026-06-01). Clone: ~/vexds-work/realapps/jaybrandon__solar-flux-ml-pipeline
fsspec pin (lead): uv.lock 2026.3.0 (gcsfs, xarray)

App: yes, src/inference/api.py (/reload, /ready, /predictions/latest), no xarray/fsspec.
src/feature/backfill.py:39 xr.open_dataset(temp_path), a file the job itself downloaded. Batch Dockerfiles are operator jobs.
