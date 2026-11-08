"""Shared by the harmless runs: record calls into pyarrow's Parquet/Feather/IPC readers and whether
the source they get carries the marker. No exploit: the uploads are one-column tables."""
import io, json, os, sys, threading
MARKER = "vexmark-7f3a"
calls = []

def parquet_bytes():
    import pandas as pd
    b = io.BytesIO(); pd.DataFrame({"note": [MARKER]}).to_parquet(b); return b.getvalue()

def feather_bytes():
    import pandas as pd
    b = io.BytesIO(); pd.DataFrame({"note": [MARKER]}).to_feather(b); return b.getvalue()

def _marker(o):
    try:
        if isinstance(o, (bytes, bytearray)): return MARKER.encode() in o
        if hasattr(o, "getvalue"): return MARKER.encode() in o.getvalue()
        if hasattr(o, "read") and hasattr(o, "seek") and hasattr(o, "tell"):
            pos = o.tell(); o.seek(0); data = o.read(); o.seek(pos); return MARKER.encode() in data
        if isinstance(o, os.PathLike):
            o = os.fspath(o)
        if isinstance(o, str) and len(o) < 4096:
            if os.path.isfile(o): return MARKER.encode() in open(o, "rb").read()
    except Exception:
        return None
    return None

def _prof(frame, event, arg):
    if event != "call": return
    f = frame.f_code.co_filename
    if "/pyarrow/" in f and any(k in f for k in ("parquet", "feather", "ipc")):
        loc = frame.f_locals
        s = loc.get("source", loc.get("where", loc.get("path")))
        calls.append({"fn": f"{f.split('/pyarrow/')[1]}:{frame.f_code.co_name}",
                      "source_type": type(s).__name__ if s is not None else None,
                      "marker_in_source": _marker(s) if s is not None else None})

def start(): sys.setprofile(_prof); threading.setprofile(_prof)
def stop(): sys.setprofile(None); threading.setprofile(None)

def report(**extra):
    import pandas, pyarrow
    print(json.dumps({"versions": {"pandas": pandas.__version__, "pyarrow": pyarrow.__version__}, **extra,
                      "pyarrow_reader_calls": len(calls), "first_calls": calls[:5],
                      "calls_with_marker": sorted({c["fn"] for c in calls if c["marker_in_source"]}),
                      "marker_reached_pyarrow": any(c["marker_in_source"] for c in calls)}, indent=1, default=str))
