"""boostcamp backend: POST /create (meta_db router, unchanged) with an ordinary Feather file through
FastAPI's test client. The DB session and the project's utils/crud/db modules are stood in; the route
reads the upload before it touches the DB. httpx is added for the test client only."""
import io, sys, types, logging, trace_arrow as T
sys.path.insert(0, "/work")
logged = []
class _Rec(logging.Handler):
    def emit(self, r): logged.append(str(r.msg)[:200])
log = logging.getLogger("app"); log.addHandler(_Rec())
utils = types.ModuleType("utils"); utils.LOGGER = log; sys.modules["utils"] = utils
db = types.ModuleType("db")
def get_db():
    yield None
db.get_db = get_db; sys.modules["db"] = db
sys.modules["crud"] = types.ModuleType("crud")
from fastapi import FastAPI
from fastapi.testclient import TestClient
from api.api_v1.meta.meta_db import router
app = FastAPI(); app.include_router(router)
client = TestClient(app)
payload = T.feather_bytes()   # built before tracing
T.start()
r = client.post("/create", files={"file": ("crawl.feather", payload, "application/octet-stream")}, data={"category": "x"})
T.stop()
T.report(app="boostcamp backend api/api_v1/meta/meta_db.py (unchanged; DB, utils, crud stood in)", request="POST /create (multipart, FastAPI TestClient)", status=r.status_code, response=r.text[:200], app_logged=logged)
