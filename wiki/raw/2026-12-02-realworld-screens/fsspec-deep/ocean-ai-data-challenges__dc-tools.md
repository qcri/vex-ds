NO: data-challenge library; builds ARGO kerchunk refs itself from GDAC files.

Repo ocean-ai-data-challenges/dc-tools (current, default-branch head) @ 83bb014 (2026-09-23). Clone: ~/vexds-work/realapps/ocean-ai-data-challenges__dc-tools
fsspec pin (lead): poetry.lock 2026.4.0

Evidence: dctools/data/connection/argo_data.py:7,25,390-462 NetCDF3ToZarr builds refs; no outside ref doc, no server.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
