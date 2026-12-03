NO: ML dataset/benchmark library; store protocols come from its own config.

Repo UKAEA-IBM-STFC-Fusion-FMs/tokamark (current, default-branch head) @ 146b0a0 (2026-10-29). Clone: ~/vexds-work/realapps/UKAEA-IBM-STFC-Fusion-FMs__tokamark
fsspec pin (lead): pyproject/uv.lock fsspec==2025.3.0

Evidence: src/MAST_tools/utils/store_utils.py:10,92-102 fsspec filesystems for base/target protocol set by the caller/config (MAST S3). No server.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
