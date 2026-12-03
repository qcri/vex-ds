NO: operator verification scripts; fixed S3 buckets.

Repo david-levin11/alaska_verification (current, default-branch head) @ 97599e4 (2026-11-25). Clone: ~/vexds-work/realapps/david-levin11__alaska_verification
fsspec pin (lead): requirements.txt fsspec==2025.5.1

Evidence: utils.py:242 fsspec.filesystem('s3', anon=True); :300,306 fsspec.open(speed_url/dir_url, filecache) on URLs the script builds from NOAA bucket templates.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
