"""Harmless check: does an uploaded file reach pyarrow's Feather reader in this app?

Runs the app's own main() from app_pycaret.py, unchanged, with the Streamlit module replaced by a
stand-in whose file_uploader returns an ordinary one-column Feather file holding a marker (what
Streamlit's uploader would hand the app). pandas and pyarrow are the app's locked versions. The app
then samples 50,000 rows, which fails on one row: it stops there, before loading any model.
No exploit.
"""
import io, json, sys, threading, types
import pandas as pd, pyarrow

MARKER = "vexmark-7f3a"
buf = io.BytesIO(); pd.DataFrame({"note": [MARKER]}).to_feather(buf)
upload = io.BytesIO(buf.getvalue()); upload.name = "upload.ftr"

st = types.ModuleType("streamlit")
st.cache = lambda f=None, **k: f if f else (lambda g: g)
st.set_page_config = st.write = st.markdown = lambda *a, **k: None
st.sidebar = types.SimpleNamespace(write=lambda *a, **k: None, file_uploader=lambda *a, **k: upload)
sys.modules["streamlit"] = st
pc = types.ModuleType("pycaret.classification")
pc.load_model = pc.predict_model = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("not reached in this check"))
sys.modules["pycaret"] = types.ModuleType("pycaret"); sys.modules["pycaret.classification"] = pc

calls = []
def has_marker(o):
    try:
        if hasattr(o, "getvalue"): return MARKER.encode() in o.getvalue()
        if isinstance(o, (bytes, bytearray)): return MARKER.encode() in o
    except Exception: return None
def prof(frame, event, arg):
    if event == "call" and "/pyarrow/" in frame.f_code.co_filename and (
            "feather" in frame.f_code.co_filename or "ipc" in frame.f_code.co_filename):
        s = frame.f_locals.get("source")
        calls.append({"fn": f"{frame.f_code.co_filename.split('/pyarrow/')[1]}:{frame.f_code.co_name}",
                      "source_type": type(s).__name__ if s is not None else None, "marker_in_source": has_marker(s)})

import runpy
sys.setprofile(prof); threading.setprofile(prof)
stopped = None
try:
    runpy.run_path("/app/app_pycaret.py", run_name="__main__")
except Exception as e:
    stopped = f"{type(e).__name__}: {str(e)[:120]}"
sys.setprofile(None); threading.setprofile(None)
print(json.dumps({"versions": {"pandas": pd.__version__, "pyarrow": pyarrow.__version__},
                  "app_function": "app_pycaret.main (unchanged; streamlit widgets stood in)",
                  "stopped_at": stopped, "pyarrow_feather_calls": len(calls), "first_calls": calls[:5],
                  "marker_reached_pyarrow": any(c["marker_in_source"] for c in calls)}, indent=1))
