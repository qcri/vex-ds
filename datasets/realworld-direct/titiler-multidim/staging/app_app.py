# Deployment glue, not the app's code: starts titiler-multidim (then titiler-xarray) at 1f31282 the way its
# own infrastructure does (uvicorn on titiler.xarray.main:app), with the app's own setting
# TITILER_XARRAY_ENABLE_CACHE=false standing in for the Redis cache of its AWS deployment.
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("TITILER_XARRAY_ENABLE_CACHE", "false")

import uvicorn  # noqa: E402

from titiler.xarray.main import app  # noqa: E402

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("PORT", "8000")), log_level="warning")
