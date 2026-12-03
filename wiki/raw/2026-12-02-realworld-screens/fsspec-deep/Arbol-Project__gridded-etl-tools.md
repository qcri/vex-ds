NO: ETL library; the lead file is an example manager; sources are the operator's ETL config.

Repo Arbol-Project/gridded-etl-tools (current, default-branch head) @ 88617f3 (2026-08-07). Clone: ~/vexds-work/realapps/Arbol-Project__gridded-etl-tools
fsspec pin (lead): uv.lock 2026.4.0

Evidence: examples/managers/my_new_etl.py:128 is a docstring mentioning xarray.open_dataset. No server/CLI taking outside URLs. Library uses kerchunk to BUILD refs from provider files.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
