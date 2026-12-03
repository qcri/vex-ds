NO: GHG data library + operator CLI; ICOS responses opened from bytes.

Repo openghg/openghg (current, default-branch head) @ 528b5395e (2026-11-26). Clone: ~/vexds-work/realapps/openghg__openghg
fsspec pin (lead): uv.lock 2026.2.0

Evidence: openghg/retrieve/icos/_data_parsing.py:436 xr.open_dataset(io.BytesIO(resp.read())), bytes not a URL; no reference sink.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
