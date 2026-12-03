NO: operator simulation runner scripts; local netCDF outputs.

Repo eawag-surface-waters-research/alplakes-simulations (current, default-branch head) @ 8d16cd5 (2026-10-02). Clone: ~/vexds-work/realapps/eawag-surface-waters-research__alplakes-simulations
fsspec pin (lead): requirements.txt fsspec==2026.3.0

Evidence: src/functions.py:1407-1457 xr.open_dataset(os.path.join(folder, ...)).
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
