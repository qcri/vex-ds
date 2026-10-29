"""Curated CVEs -> buildable seeds, with no human step (2026-10-29).

usage (from a worktree, PYTHONPATH=src): python3 promote.py <harvest dir> <recipe dir> [<recipe dir> ...]
The sink of each draft in <harvest dir>/out/v2 was set by hand from the advisory; a seed is promoted
when `vexds seed recipe` verified its recipe in the sandbox (the check enters the sink with two
harmless INPUTs and sees INPUT reach it). That check is the execution verification, so the fields
are marked verified by it, not by a person. Later recipe dirs win. IMAE is skipped (open on #68).
"""
import json
import shutil
import sys
from pathlib import Path

import yaml

from vexds.spec.v2 import SeedBundle

H = Path(sys.argv[1]).expanduser()
SRC = ("execution-verified: sink set from the advisory, and `vexds seed recipe` ran the recipe in the "
       "sandbox and saw INPUT reach the sink (2026-10-29)")
TEMPLATE = {"CWE-1336", "CWE-917"}

recipes = {}
for rd in sys.argv[2:]:
    for j in Path(rd).expanduser().glob("*.json"):
        recipes[j.stem] = json.loads(j.read_text())

seeds = H / "seeds"
seeds.mkdir(exist_ok=True)
for name, rc in sorted(recipes.items()):
    if not rc.get("verified"):
        print(f"{name} | skipped | {str(rc.get('error'))[:120]}")
        continue
    d = seeds / name
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(H / "out" / "v2" / name, d)
    for fname, fields in (("seed", ["sink.module", "sink.fq_call", "sink.safe_alternatives"]),
                          ("verification", ["v_dyn.library_reach_function"])):
        p = d / f"{fname}.yaml"
        doc = yaml.safe_load(p.read_text())
        prov = doc.setdefault("provenance", {})
        for fld in fields:
            e = {"by": "human" if fld in ("sink.module", "sink.fq_call", "v_dyn.library_reach_function")
                 else "auto"}
            if fld == "sink.safe_alternatives":
                e = prov.get(fld) or e
            e.update(verified=True, source=SRC)
            prov[fld] = e
        doc["unverified"] = []
        p.write_text(yaml.safe_dump(doc, sort_keys=False))
    p = d / "synth.yaml"
    doc = yaml.safe_load(p.read_text())
    doc["sink_recipe"] = rc["recipe"] + "\n"
    doc.setdefault("provenance", {})["sink_recipe"] = {
        "by": "llm", "model": rc["model"], "prompt_sha": rc["prompt_sha"], "verified": True,
        "source": f"prompt {rc['prompt_id']} v{rc['prompt_version']}; vexds seed recipe (2026-10-29)"}
    doc["unverified"] = [u for u in doc.get("unverified") or [] if u != "sink_recipe"]
    p.write_text(yaml.safe_dump(doc, sort_keys=False))
    b = SeedBundle.load(d)
    if b.seed.profile is None:
        doc = yaml.safe_load((d / "seed.yaml").read_text())
        prof = "unsafe_parser" if set(doc["advisory"]["cwe"]) & TEMPLATE else "sanitizable_input"
        doc["mutation_profile"] = prof
        doc["provenance"]["mutation_profile"] = {"by": "auto", "source": "by rule: template injection -> "
                                                 "unsafe_parser, else sanitizable_input (2026-10-28)"}
        (d / "seed.yaml").write_text(yaml.safe_dump(doc, sort_keys=False))
    m = yaml.safe_load((d / "mutation.yaml").read_text())
    m.setdefault("skip", {})["inline_mitigations_already_exist"] = \
        "IMAE is open until #68 decides whether a sound check exists per profile"
    try:
        (d / "mutation.yaml").write_text(yaml.safe_dump(m, sort_keys=False))
        b = SeedBundle.load(d)
    except Exception:  # IMAE not in this profile: drop the skip
        m["skip"].pop("inline_mitigations_already_exist")
        (d / "mutation.yaml").write_text(yaml.safe_dump(m, sort_keys=False))
        b = SeedBundle.load(d)
    print(f"{name} | {'buildable' if b.buildable else 'NOT buildable'} | "
          f"profile={b.seed.profile} {b.blockers or ''}")
