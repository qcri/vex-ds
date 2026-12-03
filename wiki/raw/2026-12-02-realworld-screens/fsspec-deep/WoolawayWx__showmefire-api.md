NO: a large FastAPI app, but its xarray opens are on local netCDF grids the server writes (history.GRID_DIR etc.); no fsspec/zarr/reference sink.

Repo WoolawayWx/showmefire-api (current, default-branch head) @ 21455d3 (2026-12-01). Clone: ~/vexds-work/realapps/WoolawayWx__showmefire-api
fsspec pin (lead): requirements.txt:59 fsspec==2026.2.0

App: yes, FastAPI main.py + ~90 routers, Dockerfile.
Lead file routers/fire_weather_data.py:59-80: _grid_path builds history.GRID_DIR/<date>/<HH>z.nc from a datetime; _load_grid -> xr.open_dataset(path) (l.73), local file, default engine.
Other opens (services/*.py, forecast/*.py, maps/*.py) are local paths or Herbie downloads. grep finds no fsspec./open_zarr/kerchunk/reference:: sink.
