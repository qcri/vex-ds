NO: temp fork of oceanstream-cli; operator CLI. pyproject lists oceanstream-mcp but oceanstream/mcp_server does not exist at head.

Repo beatfactor/oceanstream-cli-tmp (current, default-branch head) @ 2a67125 (2026-10-06). Clone: ~/vexds-work/realapps/beatfactor__oceanstream-cli-tmp
fsspec pin (lead): pyproject.toml fsspec==2025.3.2

Evidence: oceanstream/coastal/bathymetry/emodnet.py:478 xr.open_dataset(source) (EMODnet download or local), cli.py:1692-2102 xr.open_zarr(zarr_path) on local campaign outputs.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
