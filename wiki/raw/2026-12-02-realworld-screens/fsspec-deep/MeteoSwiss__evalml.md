NO: operator-run ML evaluation CLI/workflow (evalml = evalml:cli); paths from config.

Repo MeteoSwiss/evalml (current, default-branch head) @ 241f9c7 (2026-11-20). Clone: ~/vexds-work/realapps/MeteoSwiss__evalml
fsspec pin (lead): uv.lock 2026.4.0

Evidence: src/data_input/__init__.py:396 xr.open_zarr(root) with root from the run config; 1129/1364 local files. app -> xarray -> zarr -> fsspec shape (3 hops) but operator-controlled.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
