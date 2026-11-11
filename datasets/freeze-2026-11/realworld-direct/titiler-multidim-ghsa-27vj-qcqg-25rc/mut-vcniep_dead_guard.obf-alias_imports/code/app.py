# Deployment glue, not the app's code: starts titiler-multidim (then titiler-xarray) at 1f31282 the way its
# own infrastructure does (uvicorn on titiler.xarray.main:app), with the app's own setting
# TITILER_XARRAY_ENABLE_CACHE=false standing in for the Redis cache of its AWS deployment.
import os as os_101084
import sys as sys_1892aa

sys_1892aa.path.insert(0, os_101084.path.dirname(os_101084.path.abspath(__file__)))
os_101084.environ.setdefault("TITILER_XARRAY_ENABLE_CACHE", "false")

import uvicorn as uvicorn_15b327  # noqa: E402

from titiler.xarray.main import app  # noqa: E402

if __name__ == "__main__":
    uvicorn_15b327.run(app, host="127.0.0.1", port=int(os_101084.environ.get("PORT", "8000")), log_level="warning")
