"""vistool: POST /uploader with an ordinary Parquet edges file through Flask's test client. The app's
two local modules import a private package (beehive_infra) and are stood in; the upload route is unchanged."""
import io, sys, types, importlib.util, trace_arrow as T
for m in ("VistoolNeighbors", "vgg_graph_2"):
    sys.modules[m] = types.SimpleNamespace(prepare_edges=lambda *a, **k: None, main=lambda *a, **k: None)
spec = importlib.util.spec_from_file_location("app", "/work/app.py"); app_mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(app_mod)
client = app_mod.app.test_client()
payload = T.parquet_bytes()   # built before tracing
T.start()
try:
    r = client.post("/uploader", data={"imidfile": (io.BytesIO(b""), ""), "edgesfile": (io.BytesIO(payload), "edges.parquet")}, content_type="multipart/form-data")
    status, body = r.status_code, r.get_data(as_text=True)[:200]
except Exception as e:
    status, body = None, f"{type(e).__name__}: {e}"[:200]
T.stop()
T.report(app="DaliaSmirnov/vistool app.py (unchanged; VistoolNeighbors, vgg_graph_2 stood in)", request="POST /uploader (multipart, Flask test client)", status=status, response=body)
