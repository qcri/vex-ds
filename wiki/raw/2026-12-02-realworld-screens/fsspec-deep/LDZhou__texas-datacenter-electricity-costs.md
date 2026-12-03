NO: Snakemake research workflow; inputs are workflow files.

Repo LDZhou/texas-datacenter-electricity-costs (current, default-branch head) @ 82f3fd4 (2026-10-27). Clone: ~/vexds-work/realapps/LDZhou__texas-datacenter-electricity-costs
fsspec pin (lead): uv.lock 2025.2.0

Evidence: workflow/scripts/add_electricity.py:721-838 xr.open_dataset on snakemake input paths.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
