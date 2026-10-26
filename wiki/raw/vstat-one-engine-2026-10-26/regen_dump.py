"""Write current-main mutants of a direct seed's affected app to /exp/regen/<seed>/<variant>/."""
import json, shutil, sys, tempfile
from pathlib import Path
import yaml
from vexds.spec.models import MutationSpec, VexJustification, load_seed
from vexds.build.mutate import apply_mutation
ds, spec = Path(sys.argv[1]), Path(sys.argv[2])
raw = yaml.safe_load(spec.read_text()); l = raw["cve"]["location"]
if "." not in str(l["fq_call"]): l["fq_call"] = l["module"].split(".")[-1] + "." + l["fq_call"]
t = Path(tempfile.mkdtemp()) / spec.name; t.write_text(yaml.safe_dump(raw)); seed = load_seed(t)
out = Path("/exp/regen") / ds.name
for v, j in (("synth", None), ("regen-imae", VexJustification.inline_mitigations_already_exist),
             ("regen-dead_guard", VexJustification.vulnerable_code_not_in_execute_path)):
    d = out / v; shutil.rmtree(d, ignore_errors=True); shutil.copytree(ds / "synth", d)
    if j is not None:
        src = (d / "code/app.py").read_text()
        try:
            r = apply_mutation(src, MutationSpec(id=v, target_justification=j, description="x"), seed, manifest="x==1\n", sink_calls=[], sink_files={})
        except Exception as e:
            print(v, "skip", e); shutil.rmtree(d); continue
        (d / "code/app.py").write_text(r.new_source)
        s = json.loads((d / "sample.json").read_text()); s["vex"]["statements"][0]["status"] = "not_affected"
        (d / "sample.json").write_text(json.dumps(s))
    print(v, "ok")
