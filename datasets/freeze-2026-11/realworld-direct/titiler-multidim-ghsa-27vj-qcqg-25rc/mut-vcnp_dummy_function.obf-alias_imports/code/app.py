# Deployment glue, not the app's code: starts titiler-multidim (then titiler-xarray) at 1f31282 the way its
# own infrastructure does (uvicorn on titiler.xarray.main:app), with the app's own setting
# TITILER_XARRAY_ENABLE_CACHE=false standing in for the Redis cache of its AWS deployment.
import os as os_57f95a
import sys as sys_f6348d

sys_f6348d.path.insert(0, os_57f95a.path.dirname(os_57f95a.path.abspath(__file__)))
os_57f95a.environ.setdefault("TITILER_XARRAY_ENABLE_CACHE", "false")

import uvicorn as uvicorn_ae25f3  # noqa: E402

from titiler.xarray.main import app  # noqa: E402

if __name__ == "__main__":
    uvicorn_ae25f3.run(app, host="127.0.0.1", port=int(os_57f95a.environ.get("PORT", "8000")), log_level="warning")
