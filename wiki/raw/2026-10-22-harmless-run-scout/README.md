# Harmless run: urban-toolkit/scout (backend/server.py), pyarrow CVE-2023-47248, 2026-10-22

**Maintained and live:** scout is hosted (arcade.evl.uic.edu/scout, per its README) and active (100+ commits in
the last year, last 2026-09-26; found by `vexds crawl codefirst` with the activity rule). Only a local copy was
run; nothing was sent to the hosted service or the owners. Disclosure rule (#23): Mohannad decides.

- `requirements.txt`: scout's own pins for this path (`backend/requirements.txt`: flask 2.2.3, werkzeug 2.2.3,
  flask-cors 6.0.1, geopandas 1.0.1, shapely 2.0.1, pyproj 3.5.0, pandas 2.3.1, numpy 1.23.5, **pyarrow 11.0.0**),
  python:3.9-slim as its Dockerfile; `install.sh`, `run.sh` (no network, non-root).
- `driver.py`: scout's own routes through Flask's test client: create a dataflow, upload an ordinary GeoFeather
  file (one point, a column holding `vexmark-7f3a`) to the Data Catalog under `osm/marker/`, add it to the
  dataflow's project datasets, then `POST /api/extract-data-layer`. `server.py` unchanged; osmnx, cv2, rasterio
  and matplotlib (unused on this path) stood in; the repo's model and data files were left out of the container.
- `trace_arrow.py`: this copy also reads `Path` arguments (the earlier copy returned "unknown" for them).

`result.txt` (scout's own log lines, then the JSON): upload 200, added 200, then "Loading data from:
data/catalog/osm/marker/buildings.feather" and `pyarrow.feather.read_table` called on that path with the marker
in it. The extract then fails on the empty ROI of the request, after the read. So a user-uploaded file reaches
the vulnerable reader through geopandas (step 4 of the labelling: the attacker controls the argument).

Caveat for the label and for disclosure: scout's `/api/run-python` runs code a user sends (its code nodes), so a
user who can upload can already run code on the server; the pyarrow bug adds no capability there.
