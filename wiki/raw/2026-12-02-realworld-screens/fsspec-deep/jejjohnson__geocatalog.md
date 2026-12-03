NO: catalog library + operator CLI; files/engine chosen by the local user.

Repo jejjohnson/geocatalog (current, default-branch head) @ 13c60b0 (2026-07-11). Clone: ~/vexds-work/realapps/jejjohnson__geocatalog
fsspec pin (lead): uv.lock 2026.4.0

Evidence: src/geocatalog/_src/xarray_backend.py:103,388 xr.open_dataset(resolved, engine=engine) on paths the CLI user passes.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
