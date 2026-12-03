NO: a real titiler.xarray server (deploy/titiler/app.py), but every `url` is allowlisted to https://s3.gfz.de/<prefix> and the deployed image pins fsspec 2026.9.0 (fixed).

Repo simonbesnard1/eoforeststac (current, default-branch head) @ 5f0718d (2026-11-12). Clone: ~/vexds-work/realapps/simonbesnard1__eoforeststac-head (worktree of ~/vexds-work/realapps/simonbesnard1__eoforeststac, which was 1 commit behind)
fsspec pin (lead): pyproject.toml fsspec==2024.12.0 (library); deploy/titiler/constraints.txt:20 fsspec==2026.9.0

App: yes. deploy/titiler/app.py wraps `titiler.xarray.main.app` (app.py:36) and adds /dataset/dims (app.py:203-216), download and analysis routers (app.py:240-241), /proxy/fetch.
Sink: titiler.xarray (separate PyPI dist, titiler-xarray==2.3.0 in deploy/titiler/requirements.txt) default open_zarr; /dataset/dims calls xarray_io.open_zarr(url) (app.py:216).
In titiler-xarray 2.x open_zarr goes through obstore (see developmentseed__titiler.md), so even unchecked it would not reach fsspec's reference FS.
Block: middleware restrict_dataset_urls (app.py:164-174) validates every `url` query param with validate_remote_url (app.py:143-161): scheme must be https, host in
ALLOWED_DATA_HOSTS (default s3.gfz.de), path under ALLOWED_DATA_PATH_PREFIXES. /dataset/dims, download (download.py:495) and analysis re-validate.
Pins: the library pyproject.toml:41 pins fsspec==2024.12.0 (the lead), but the deployed server's constraints.txt:20 pins fsspec==2026.9.0 (fixed), zarr 3.4.1.
Hops if unblocked: app -> titiler.xarray -> obstore (not fsspec). No route.
