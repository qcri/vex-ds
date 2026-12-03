NO: FastAPI crawler admin UI, but the lead crawler (crawler/ecmwf.py) only opens local GRIB downloads with cfgrib; no fsspec/reference sink.

Repo johannesschuhmacher/open-energy-data-server-KIT (current, default-branch head) @ 809ea74 (2026-11-05). Clone: ~/vexds-work/realapps/johannesschuhmacher__open-energy-data-server-KIT
fsspec pin (lead): uv.lock 2026.4.0 (dask)

App: yes, crawler_admin/app.py (FastAPI admin for crawler schedules/config).
crawler/ecmwf.py:134 xr.open_dataset(file_path, engine="cfgrib") on a locally downloaded file. No fsspec/zarr/kerchunk call in crawler/ or crawler_admin/.
