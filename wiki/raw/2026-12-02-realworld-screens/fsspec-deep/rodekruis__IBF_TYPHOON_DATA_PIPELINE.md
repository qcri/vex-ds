NO: scheduled typhoon pipeline (cron); local GRIB/netCDF.

Repo rodekruis/IBF_TYPHOON_DATA_PIPELINE (current, default-branch head) @ 3b7ae87 (2026-05-29). Clone: ~/vexds-work/realapps/rodekruis__IBF_TYPHOON_DATA_PIPELINE
fsspec pin (lead): requirements.txt fsspec==2026.4.0

Evidence: IBF-Typhoon-model/src/typhoonmodel/utility_fun/Rainfall_data.py:73-134 open_mfdataset(cfgrib) on downloaded files.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
