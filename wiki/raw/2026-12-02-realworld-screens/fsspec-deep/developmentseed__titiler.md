NO: titiler.application mounts /zarr with titiler.xarray's default Reader, which opens via obstore (no fsspec); the fsspec FsReader is never wired in.

Repo developmentseed/titiler (past) @ cb94114 (2026-06-19). Worktree: ~/vexds-work/realapps/developmentseed__titiler-cb94114 (worktree of ~/vexds-work/realapps/developmentseed__titiler).
uv.lock: fsspec 2026.4.0 (affected; required by gcsfs, s3fs, titiler-xarray), zarr 3.1.6/3.2.1, xarray 2026.4.0, jinja2 3.1.6, obstore.
Monorepo: titiler-application and titiler-xarray are both uv workspace members (`source = { editable = "src/titiler/xarray" }`, uv.lock:5617-5618),
so titiler.xarray is the SAME repo/app at this commit and does NOT count as a hop.

App: yes. FastAPI titiler.application (src/titiler/application/titiler/application/main.py). /zarr router mounted when not disable_zarr (main.py:207-224):
XarrayTilerFactory(router_prefix="/zarr", extensions=[DatasetMetadataExtension(), ValidateExtension()]). No auth. The demo app titiler/xarray/main.py:149 does the same.

Why no route:
- XarrayTilerFactory.reader defaults to titiler.xarray.io.Reader (src/titiler/xarray/titiler/xarray/factory.py:37,46).
- Reader.opener defaults to open_zarr (io.py:260). open_zarr (io.py:34-106) does obstore.store.from_url(src_path, config) (io.py:102) -> zarr ObjectStore
  (io.py:103) -> xarray.open_dataset(..., engine="zarr") (io.py:104). A `reference::http://...` URL goes to obstore, which has no reference protocol and raises.
- The extensions' dataset_opener also default to open_zarr (extensions.py:34,66,136).
- The fsspec path exists but is unused: fs_open_dataset (io.py:310-372): fsspec.filesystem(protocol) for .nc (io.py:361) or
  zarr.storage.FsspecStore.from_url(src_path) (io.py:366) -> fsspec.url_to_fs. Exposed as FsReader (io.py:378-382) and alias xarray_open_dataset (io.py:375).
  grep: nothing in src/titiler/application or in titiler.xarray's factory/main uses FsReader or fs_open_dataset (only tests/examples).
  If a deployment subclassed the factory with reader=FsReader, the route would be: app -> zarr (FsspecStore.from_url) -> fsspec = 2 hops
  (titiler.xarray is in-repo). That is a deployer's choice, not this app's code.

Note: this FsReader/fs_open_dataset is the M1 layer used by downstream apps (titiler-multidim's guess_opener calls xarray_open_dataset; see that verdict).
Sandbox: plausible (Python >=3.11, rasterio/GDAL wheels, no services). Irrelevant given no route.
