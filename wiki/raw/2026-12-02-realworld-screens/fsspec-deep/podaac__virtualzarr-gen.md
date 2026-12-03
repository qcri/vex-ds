NO: PO.DAAC operator pipeline that GENERATES virtual zarr refs for a collection; opens its own refs.

Repo podaac/virtualzarr-gen (current, default-branch head) @ 979da47 (2026-06-17). Clone: ~/vexds-work/realapps/podaac__virtualzarr-gen
fsspec pin (lead): poetry.lock/pyproject 2026.2.0; requirements.txt 2024.10.0

Evidence: podaac/generate_vds_s3_optimized.py:92-100 opends_withref: fsspec.filesystem('reference', fo=ref) -> xr.open_dataset(engine='zarr'); called at l.447 on output_file it wrote at l.442 (to_kerchunk). CLI args are a collection name (operator).
Not an app with outside input reaching a reference sink; runnable-ness not assessed further.
