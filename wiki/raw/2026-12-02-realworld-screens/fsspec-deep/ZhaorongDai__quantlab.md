NO: quant research library; zarr paths are the caller's.

Repo ZhaorongDai/quantlab (current, default-branch head) @ ef418f5d (2026-11-25). Clone: ~/vexds-work/realapps/ZhaorongDai__quantlab
fsspec pin (lead): uv.lock 2026.2.0

Evidence: quantlab/backend/zarr.py:106 xr.open_dataset(path), :518 xr.open_zarr(path) in XrBackend.read/write; no server (the web hit was a false positive).
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
