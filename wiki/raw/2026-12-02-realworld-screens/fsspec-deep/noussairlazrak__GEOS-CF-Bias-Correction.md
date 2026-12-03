NO: batch forecast/ML jobs; fixed S3 templates.

Repo noussairlazrak/GEOS-CF-Bias-Correction (current, default-branch head) @ e406255 (2026-10-28). Clone: ~/vexds-work/realapps/noussairlazrak__GEOS-CF-Bias-Correction
fsspec pin (lead): uv.lock 2025.9.0/2026.2.0

Evidence: MLpred/mlpred.py:1055-1056 fsspec.get_mapper(S3_FORECASTS_TEMPLATE, anon=True) -> xr.open_zarr; :1102 same with a constant template.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
