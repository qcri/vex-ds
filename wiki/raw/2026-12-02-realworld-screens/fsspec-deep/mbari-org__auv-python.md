NO: operator data-processing scripts; ds_url from sys.argv.

Repo mbari-org/auv-python (current, default-branch head) @ 0f6f00f (2026-11-25). Clone: ~/vexds-work/realapps/mbari-org__auv-python
fsspec pin (lead): uv.lock 2026.3.0

Evidence: src/data/make_permalink.py:21-22 xr.open_dataset(ds_url), ds_url = sys.argv[1] (l.113). Local operator input. (gulper.py web hit is a false positive.)
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
