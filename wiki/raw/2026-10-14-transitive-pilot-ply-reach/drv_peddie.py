"""Drive peddie-hacks-2024's backend as `python app.py` does and trace the route to ply's pickle load.

Run from the backend directory: python drv_peddie.py <log>. Two harmless GET /api/set/image/ requests.
"""
import json, os, runpy, sys, threading, time, traceback, urllib.request

LOG = open(sys.argv[1], "a")
WATCH = {
    ("abjad/parsers/base.py", "__init__"),
    ("abjad/parsers/base.py", "__call__"),
    ("ply/yacc.py", "yacc"),
    ("ply/yacc.py", "read_pickle"),
    ("ply/yacc.py", "pickle_table"),
}


def emit(rec):
    rec["t"] = time.time()
    rec["thread"] = threading.current_thread().name
    LOG.write(json.dumps(rec) + "\n")
    LOG.flush()


def prof(frame, event, arg):
    if event == "call":
        co = frame.f_code
        for f, n in WATCH:
            if co.co_filename.endswith(f) and co.co_name == n:
                rec = {"ev": "call", "fn": f"{f}:{n}", "line": frame.f_lineno}
                if n == "read_pickle":
                    rec["filename"] = frame.f_locals.get("filename")
                if n == "__init__":
                    rec["cls"] = type(frame.f_locals.get("self")).__name__
                rec["stack"] = [f"{s.filename.split('site-packages/')[-1].split('/env/')[-1]}:{s.lineno} {s.name}"
                                for s in traceback.extract_stack(frame)]
                emit(rec)
    elif event == "c_call" and getattr(arg, "__name__", "") == "load" and getattr(arg, "__module__", "") in ("_pickle", "pickle"):
        emit({"ev": "c_call", "fn": "pickle.load", "caller": f"{frame.f_code.co_filename.split('/env/')[-1]}:{frame.f_lineno} {frame.f_code.co_name}"})


def client():
    url = "http://127.0.0.1:5000/api/set/image/?q="
    for _ in range(100):
        try:
            urllib.request.urlopen("http://127.0.0.1:5000/", timeout=2)
            break
        except Exception:
            time.sleep(0.3)
    for q in ("c4 r8 c8 c4 c4", "c8 c8 r4 c4 c4"):
        try:
            r = urllib.request.urlopen(url + urllib.parse.quote(q), timeout=120)
            emit({"ev": "http", "q": q, "status": r.status, "bytes": len(r.read()), "type": r.headers.get("content-type")})
        except Exception as e:
            emit({"ev": "http", "q": q, "error": repr(e), "body": getattr(e, "read", lambda: b"")()[:300].decode("utf8", "replace")})
    os._exit(0)


import urllib.parse
sys.path.insert(0, os.getcwd())
emit({"ev": "start", "python": sys.version, "cwd": os.getcwd(), "home": os.environ.get("HOME")})
threading.setprofile(prof)
sys.setprofile(prof)
threading.Thread(target=client, name="driver-client", daemon=True).start()
runpy.run_path("app.py", run_name="__main__")
