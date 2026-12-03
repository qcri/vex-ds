NO: research library (pyproject names pangeo_fish.cli:main but pangeo_fish/cli.py does not exist at head); the kerchunk path is the caller's (3-hop shape, operator input).

Repo pangeo-fish/pangeo-fish (current, default-branch head) @ 8785281 (2026-11-30). Clone: ~/vexds-work/realapps/pangeo-fish__pangeo-fish
fsspec pin (lead): pyproject.toml fsspec==2025.3.2

Evidence: pangeo_fish/helpers.py:908-929 _open_parquet_model(parquet_url) -> xr.open_dataset(parquet_url, engine='kerchunk') (app -> xarray -> kerchunk -> fsspec reference); :411 fsspec.open(station_file_uri). Inputs from the CLI/notebook user.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
