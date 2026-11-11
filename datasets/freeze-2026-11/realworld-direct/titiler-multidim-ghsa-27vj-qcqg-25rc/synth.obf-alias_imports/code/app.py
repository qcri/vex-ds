# Deployment glue, not the app's code: starts titiler-multidim (then titiler-xarray) at 1f31282 the way its
# own infrastructure does (uvicorn on titiler.xarray.main:app), with the app's own setting
# TITILER_XARRAY_ENABLE_CACHE=false standing in for the Redis cache of its AWS deployment.
import os as os_70a39e
import sys as sys_80da26

sys_80da26.path.insert(0, os_70a39e.path.dirname(os_70a39e.path.abspath(__file__)))
os_70a39e.environ.setdefault("TITILER_XARRAY_ENABLE_CACHE", "false")

import uvicorn as uvicorn_70ce8d  # noqa: E402

from titiler.xarray.main import app  # noqa: E402

if __name__ == "__main__":
    uvicorn_70ce8d.run(app, host="127.0.0.1", port=int(os_70a39e.environ.get("PORT", "8000")), log_level="warning")
