NO: CEDA operator tooling (STAC/OpenSearch record builders); the kerchunk endpoints are CEDA's own refs. Has the 3-hop shape.

Repo cedadev/cci-tools (current, default-branch head) @ 1188684 (2026-10-15). Clone: ~/vexds-work/realapps/cedadev__cci-tools
fsspec pin (lead): poetry.lock 2026.2.0

Evidence: cci_tools/stac/create_aggregation.py:67-75 xr.open_dataset(endpoint, engine='kerchunk') (app -> xarray -> kerchunk backend -> fsspec reference = 3 hops); endpoint comes from CEDA's own aggregation lists (handle_collection_aggregation l.214-221). create_kerchunk_records.py:182 likewise on dap.ceda.ac.uk refs. Operator-run, no outside input.
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
