"""Convolve: POST /api/upload with an ordinary Parquet file, through Flask's test client (no network)."""
import io, importlib.util, trace_arrow as T
spec = importlib.util.spec_from_file_location("app", "/work/app.py"); app_mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(app_mod)
client = app_mod.app.test_client()
payload = T.parquet_bytes()   # built before tracing, so only the app's read is traced
T.start()
r = client.post("/api/upload", data={"file": (io.BytesIO(payload), "upload.parquet")}, content_type="multipart/form-data")
T.stop()
T.report(app="hemanthm1234/Convolve app.py (unchanged)", request="POST /api/upload (multipart, Flask test client)", status=r.status_code, response=r.get_json())
