"""scout (urban-toolkit/scout, backend/server.py unchanged): does an uploaded file reach pyarrow's
reader? Through scout's own routes with Flask's test client, no network:
  1. POST /api/dataflows                      create a dataflow
  2. POST /api/data-catalog/upload            upload an ordinary .feather file (marker inside)
  3. PUT  /api/dataflows/<id>                 add it to the project's datasets (its permission check)
  4. POST /api/extract-data-layer             which calls gpd.read_feather on it
Modules this path does not use (osmnx, cv2, rasterio, matplotlib) are stood in. No exploit."""
import io, sys, types, importlib.util, trace_arrow as T
from unittest import mock
for m in ("osmnx", "cv2", "rasterio", "matplotlib", "matplotlib.pyplot"):
    sys.modules[m] = mock.MagicMock()
import geopandas as gpd
from shapely.geometry import Point
buf = io.BytesIO()
gpd.GeoDataFrame({"note": [T.MARKER]}, geometry=[Point(0, 0)], crs="EPSG:4326").to_feather(buf)
payload = buf.getvalue()                      # built before tracing
sys.path.insert(0, "/work")   # scout imports its own ai_settings module
spec = importlib.util.spec_from_file_location("server", "/work/server.py")
srv = importlib.util.module_from_spec(spec); spec.loader.exec_module(srv)
c = srv.app.test_client()
steps = {}
r = c.post("/api/dataflows", json={"name": "harmless check"}); steps["create"] = r.status_code; df = r.get_json()["id"]
r = c.post("/api/data-catalog/upload", data={"mode": "file", "destination": "osm/marker",
           "file": (io.BytesIO(payload), "buildings.feather")}, content_type="multipart/form-data")
steps["upload"] = (r.status_code, r.get_json())
r = c.put(f"/api/dataflows/{df}", json={"nodes": [], "edges": [],
          "projectDatasets": [{"id": "osm/marker/buildings.feather"}]}); steps["add_to_project"] = r.status_code
T.start()
r = c.post("/api/extract-data-layer", json={"id": "A", "source": "osm", "dataflow_id": df, "confirmOverwrite": True,
           "roi": {"datafile": "marker"}, "osm_features": [{"feature": "buildings", "attributes": []}]})
T.stop()
steps["extract"] = (r.status_code, str(r.get_json())[:300])
T.report(app="urban-toolkit/scout backend/server.py (unchanged; osmnx, cv2, rasterio, matplotlib stood in)",
         steps=steps)
