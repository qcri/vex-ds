NO: an MCP server whose only fsspec sink (NASA POWER) opens hard-coded https zarr URLs; tool arguments choose dataset enums, not URLs.

Repo kbaseincubator/env-data-mcp (current, default-branch head) @ 437f02f (2026-09-29). Clone: ~/vexds-work/realapps/kbaseincubator__env-data-mcp
fsspec pin (lead): uv.lock 2026.4.0 (dask, gradio-client, huggingface-hub, s3fs)

App: yes, MCP server (src/env_data_mcp/server.py, script env-data-mcp).
Sink: sources/nasa_power/_client.py:45-68 open_store(dataset_type, temporal_resolution) -> zarr FsspecStore.from_url(ZARR_URLS[dataset_type][temporal_resolution]) (l.54);
ZARR_URLS is a MappingProxyType of constants under https://nasa-power.s3.amazonaws.com (_constants.py:122-135). Shape app -> zarr -> fsspec (2 hops) but no attacker URL.
era5_cds/_query.py:91 opens CDS response bytes with h5netcdf. No reference/kerchunk.
