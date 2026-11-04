"""Harmless check: does an uploaded file reach pyarrow's Parquet reader in this app?

Runs the app's own `file_formats` table and `load_data` function (taken unchanged from
chat_pandas_df.py) on an ordinary Parquet file whose only content is a marker string, and records
every call into pyarrow's Parquet reading code with whether the bytes it got carry the marker.
No exploit: the file is a one-column table.
"""
import ast, io, json, sys, threading
import pandas as pd, pyarrow, pyarrow.parquet as pq

MARKER = "vexmark-7f3a"
buf = io.BytesIO(); pd.DataFrame({"note": [MARKER]}).to_parquet(buf, engine="pyarrow")
upload = io.BytesIO(buf.getvalue()); upload.name = "upload.parquet"   # what st.file_uploader hands the app

src = open("/app/chat_pandas_df.py").read()
tree = ast.parse(src)
keep = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom)) and any(a.name in ("streamlit", "pandas", "os") for a in n.names)
        or (isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "file_formats" for t in n.targets))
        or (isinstance(n, ast.FunctionDef) and n.name == "load_data")]
ns = {}
exec(compile(ast.Module(body=keep, type_ignores=[]), "/app/chat_pandas_df.py", "exec"), ns)

calls = []
def has_marker(obj):
    for o in (obj,):
        try:
            if isinstance(o, (bytes, bytearray)): return MARKER.encode() in o
            if hasattr(o, "getvalue"): return MARKER.encode() in o.getvalue()
        except Exception: return None
    return None
def prof(frame, event, arg):
    if event != "call": return
    f = frame.f_code.co_filename
    if "/pyarrow/" in f and ("parquet" in f or frame.f_code.co_name in ("read_table", "ParquetFile")):
        args = {k: v for k, v in frame.f_locals.items() if k in ("source", "where", "self")}
        src_arg = args.get("source", args.get("where"))
        calls.append({"fn": f"{f.split('/pyarrow/')[1]}:{frame.f_code.co_name}",
                      "source_type": type(src_arg).__name__ if src_arg is not None else None,
                      "marker_in_source": has_marker(src_arg)})
sys.setprofile(prof); threading.setprofile(prof)
df = ns["load_data"].__wrapped__(upload) if hasattr(ns["load_data"], "__wrapped__") else ns["load_data"](upload)
sys.setprofile(None); threading.setprofile(None)

print(json.dumps({
    "versions": {"pandas": pd.__version__, "pyarrow": pyarrow.__version__},
    "app_function": "chat_pandas_df.load_data (unchanged)",
    "upload_name": upload.name,
    "returned_marker": bool(df is not None and MARKER in df.astype(str).values),
    "pyarrow_parquet_calls": len(calls),
    "first_calls": calls[:6],
    "marker_reached_pyarrow": any(c["marker_in_source"] for c in calls),
}, indent=1))
