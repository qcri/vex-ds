# A small ordinary dataset and a kerchunk-style reference file for it. The variable's chunks are listed
# through a `gen` entry (kerchunk's reference generators) whose URL template carries the marker;
# nothing else is unusual.
import json, os
import numpy as np, xarray as xr
os.makedirs("/data", exist_ok=True)
ds = xr.Dataset({"temp": (("lat", "lon"), np.arange(16, dtype="float32").reshape(4, 4))},
                coords={"lat": [10.0, 5.0, 0.0, -5.0], "lon": [0.0, 5.0, 10.0, 15.0]})
ds.to_zarr("/data/store", consolidated=False, mode="w")
refs, chunks = {}, []
for root, _, files in os.walk("/data/store"):
    for f in files:
        key = os.path.relpath(os.path.join(root, f), "/data/store")
        if f.startswith("."):
            refs[key] = open(os.path.join(root, f)).read()
        elif key.startswith("temp/"):
            chunks.append(key.split("/", 1)[1].split(".")[0])
        else:
            refs[key] = ["{{vexmark_7f3a}}/" + key]
gen = [{"key": "temp/{{i}}.0", "url": "{{vexmark_7f3a}}/temp/{{i}}.0", "dimensions": {"i": sorted(set(chunks))}}]
json.dump({"version": 1, "templates": {"vexmark_7f3a": "/data/store"}, "refs": refs, "gen": gen},
          open("/data/ref.json", "w"), indent=1)
print(len(refs), "references,", len(chunks), "generated")
