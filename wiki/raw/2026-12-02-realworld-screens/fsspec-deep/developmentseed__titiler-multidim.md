NO: every opener (tiles, /variables, metadata, mosaic) first passes identify_storage_backend, which accepts only file and s3 URLs; reference:: is rejected and the old 1-hop `reference` route is gone.

Repo developmentseed/titiler-multidim (past) @ b784516 (2026-08-29). Clone: ~/vexds-work/realapps/developmentseed__titiler-multidim (fresh clone, checked out at the commit).
uv.lock: fsspec 2026.4.0 (affected; required by dask, s3fs, universal-pathlib), titiler-xarray 2.2.1 (PyPI registry, a SEPARATE distribution), zarr 3.2.1,
xarray 2026.4.0, obstore 0.9.5, icechunk. Python >=3.12.

App: yes. FastAPI src/titiler/multidim/main.py: XarrayMosaicTilerFactory (main.py:45-49), TMS, algorithms, colormaps. No auth.

The 3-hop shape exists but is gated:
- XarrayReader.__attrs_post_init__ sets opener = guess_opener (reader.py:211-214); list_variables (reader.py:225-242) and the metadata extension
  (extensions.py:14,26) also call guess_opener. Mosaic assets go through the same reader (mosaic.py:33,125; factory.py:57).
- guess_opener (reader.py:149-191) first calls identify_storage_backend(src_path) (reader.py:173).
- identify_storage_backend (reader.py:116-146): protocol = urlparse(src_path).scheme or "file"; "file" -> obstore LocalStore, "s3" -> obstore S3Store;
  ANY other scheme raises NotImplementedError (reader.py:131-134). `reference::http://...` parses as scheme "reference" -> rejected.
  `simplecache::reference::...` likewise. A chained URL whose FIRST segment is s3/file makes s3/file the outer fsspec filesystem
  (url_to_fs builds only chain[0]), so the reference filesystem is never built.
- Only after that gate: guess_opener -> titiler.xarray.io.xarray_open_dataset (= fs_open_dataset; titiler-xarray 2.2.x io.py:310-375; lines read from the
  2.2.0 wheel in ~/vexds-work/realapps/titiler-xarray-versions/2.2.0, 2.2.1 not read) -> zarr FsspecStore.from_url (io.py:366) -> fsspec.url_to_fs.
  That would be app -> titiler.xarray -> zarr -> fsspec = 3 hops, but only s3:// or local paths reach it, and neither builds a ReferenceFileSystem.
- The admitted 1-hop route (GET /variables with `reference` -> fsspec.filesystem("reference")) does not exist at this commit:
  grep -n 'reference\|fsspec' src/titiler/multidim/*.py finds no fsspec call and no reference parameter.
Sandbox: plausible (Python 3.12, icechunk/obstore/h5py wheels, boto3 Session for s3 only). Irrelevant given no route.
