NO: by this commit titiler-eopf opens datasets with obstore (zarr ObjectStore), not fsspec; the admitted 208a4ce route via titiler.xarray/FsspecStore is gone.

Repo EOPF-Explorer/titiler-eopf (past) @ 31624f1 (2026-10-15). Worktree: ~/vexds-work/realapps/EOPF-Explorer__titiler-eopf-31624f1 (worktree of ~/vexds-work/realapps/EOPF-Explorer__titiler-eopf).
uv.lock: fsspec 2026.4.0 (affected; only "required by dask"), titiler-xarray 2.2.1, zarr 3.2.0, xarray 2026.4.0, obstore 0.11.1, titiler-openeo 0.19.0 (extra).

App: yes. FastAPI titiler/eopf/main.py (TilerFactory with GeoZarrReader, mosaic, STAC API, optional openEO service under titiler/eopf/openeo/).

Why no route:
- GeoZarrReader.opener defaults to open_dataset (reader.py:518). open_dataset (reader.py:224-245) -> _open_dataset_cached -> _open_from_store (reader.py:165-180):
  ObjectStore(store=_get_store(src_path)) -> xarray.open_datatree(zarr_store, engine="zarr").
- _get_store (reader.py:92-113): obstore S3Store or obstore.store.from_url(src_path) (reader.py:113). obstore has no reference protocol.
- titiler.xarray is imported only for _parse_dsl (reader.py:39); no fs_open_dataset/FsReader use. grep 'fsspec' over titiler/ and services/: no hit.
- openEO extra: load_zarr (titiler/eopf/openeo/processes/implementations/io.py:74-125) uses GeoZarrReader(url) -> obstore again.
  titiler-openeo 0.19.0 itself (cloned read-only to ~/vexds-work/realapps/sentinel-hub__titiler-openeo, tag v0.19.0): grep finds no fsspec/url_to_fs/FsspecStore/open_zarr.
Sandbox: plausible (Python 3.12-3.13, rasterio, optional Redis). Irrelevant given no route.
