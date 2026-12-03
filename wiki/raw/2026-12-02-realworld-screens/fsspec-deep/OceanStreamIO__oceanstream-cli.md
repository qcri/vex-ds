NO: operator CLI (typer `oceanstream`); inputs are local campaign files and config; lead emodnet.py absent at head.

Repo OceanStreamIO/oceanstream-cli (current, default-branch head) @ 6837e9a (2026-11-28). Clone: ~/vexds-work/realapps/OceanStreamIO__oceanstream-cli
fsspec pin (lead): pyproject.toml fsspec==2025.3.2

Evidence: oceanstream/echodata/seabed/bathymetry.py:82 xr.open_dataset(gebco_path), a local/config path. No MCP/server module in this repo at head.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
