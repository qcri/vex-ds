NO: an xpublish tiles plugin library; its CLI server opens the dataset the operator names at start (--dataset), and HTTP requests only pick tiles from it.

Repo earth-mover/xpublish-tiles (current, default-branch head) @ 2124bc5 (2026-11-10). Clone: ~/vexds-work/realapps/earth-mover__xpublish-tiles
fsspec pin (lead): uv.lock 2026.3.0 (dask, pyiceberg, spatialpandas)

App: library + `xpublish-tiles` CLI (src/xpublish_tiles/cli/main.py) that starts an xpublish server for one dataset.
Sink shape: get_dataset_for_name (cli/main.py:134-) e.g. "zarr+file://<path>" -> xr.open_zarr(zarr_path) (cli/main.py:248-259); app -> xarray -> zarr -> fsspec
would be 3 hops for a reference:: path, but the name comes from argparse --dataset (cli/main.py:641-648), i.e. the operator. Icechunk/arraylake/local variants likewise.
The xpublish plugin (src/xpublish_tiles/xpublish/) serves tiles of datasets already registered by the host app; requests carry no URL.
