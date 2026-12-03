NO: real FastAPI APIs (tc_radar_api.py, microwave_api.py, ...), but every fsspec/xarray open uses server-chosen GCS/S3/AOML paths; no user URL or protocol.

Repo MichaelFischerWx/TC-ATLAS (current, default-branch head) @ d373492 (2026-12-01). Clone: ~/vexds-work/realapps/MichaelFischerWx__TC-ATLAS
fsspec pin (lead): requirements.txt:27 fsspec==2026.2.0

App: yes, several FastAPI modules (ascat_api.py, tc_radar_api.py, microwave_api.py, realtime_tdr_api.py, global_archive_api.py, ir_monitor_api.py ...), Dockerfiles.
fsspec sinks: tc_radar_api.py:783-820 _open_dataset(data_type, era): gcsfs.GCSMap(GCS_PATHS[key]) / s3fs.S3Map(S3_PATHS[key]) -> xr.open_zarr, else fsspec.open(AOML_FILES[key]);
all keyed lookups into constant dicts. microwave_api.py:863 fsspec.filesystem("s3", anon=True) on s3://{TCPRIMED_BUCKET}/{s3_key}.
realtime_tdr_api.py:608-630 downloads bytes then xr.open_dataset(BytesIO) (h5netcdf/scipy); :1112 s3fs open of s3://{s3_key} (GOES bucket).
global_archive_api.py:2125 xr.open_dataset(thredds_url, engine="netcdf4") on an NCEI URL the code builds.
grep finds no reference::/kerchunk/url_to_fs/FsspecStore in the APIs. The attacker never chooses the protocol.
