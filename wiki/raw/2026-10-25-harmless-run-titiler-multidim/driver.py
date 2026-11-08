# Starts the app as deployed (uvicorn, its own main:app) and sends ordinary requests through its own
# routes, the reference file given as `url` with `reference=true`, as a client could.
import json, os, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "titiler.xarray.main:app", "--port", "8000"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
for _ in range(60):
    try:
        urllib.request.urlopen("http://127.0.0.1:8000/docs", timeout=1); break
    except Exception:
        time.sleep(1)
out = {}
for route, extra in (("variables", {}), ("info", {"variable": "temp"})):
    q = urllib.parse.urlencode({"url": "/data/ref.json", "reference": "true", **extra})
    try:
        r = urllib.request.urlopen(f"http://127.0.0.1:8000/{route}?{q}", timeout=60)
        out[route] = {"status": r.status, "body": r.read().decode()[:400]}
    except urllib.error.HTTPError as e:
        out[route] = {"status": e.code, "body": e.read().decode()[:400]}
    except Exception as e:
        out[route] = {"error": repr(e)}
srv.terminate()
log = srv.communicate(timeout=10)[0].decode()[-1500:]
trace = [json.loads(l) for l in open("/tmp/trace.jsonl")] if os.path.exists("/tmp/trace.jsonl") else []
import fsspec, jinja2
print(json.dumps({"fsspec": fsspec.__version__, "jinja2": jinja2.__version__, "responses": out,
                  "marker_templates": len(trace), "trace": trace[:3], "server_log_tail": log}, indent=1))
