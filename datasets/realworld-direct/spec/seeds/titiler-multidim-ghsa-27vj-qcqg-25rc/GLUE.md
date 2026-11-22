# Deployment glue notes: titiler-multidim-ghsa-27vj-qcqg-25rc

Moved out of `app/app.py` on 2026-11-22 so the shipped samples carry no comment or docstring
(they described the request path to the vulnerable call; NAT reads the app's files). Line numbers
refer to the file before the move.

## Comments

- line 1: `# Deployment glue, not the app's code: starts titiler-multidim (then titiler-xarray) at 1f31282 the way its`
- line 2: `# own infrastructure does (uvicorn on titiler.xarray.main:app), with the app's own setting`
- line 3: `# TITILER_XARRAY_ENABLE_CACHE=false standing in for the Redis cache of its AWS deployment.`
