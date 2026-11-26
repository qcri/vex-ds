#!/usr/bin/env python3
"""Two counts the paper text needs that no `vexds report` command prints (temporary, like the figure scripts).

1. Real-world samples admitted over a failing V_stat: every admitted sample of a real-world store
   (<seed>/D/*/sample.json and <seed>/D_obf/*/sample.json) whose `provenance.admission.oracle_agreement`
   lacks "V_stat" (V_stat is recorded but does not gate a provided consumer). Also: the applications whose
   admitted affected program (D/synth) lacks it, i.e. whose every sample a gating V_stat would have removed.
2. Fixed-release reading of each admitted synthetic affected program: `fixed_run` of the seed's
   metrics.json ("clean" = no effect on L@v_fix; "unavailable" = no reading), over seeds whose SYNTH
   admitted a program (`synth.admitted`).

Read-only. Standard library only.

usage: count_vstat_fixed.py STORES   (e.g. /home/user/Documents/Vex-DS/rebuild-2026-11-25/stores)
"""
import collections
import json
import sys
from pathlib import Path

stores = Path(sys.argv[1])
REAL = ("realworld-direct", "realworld-transitive", "realworld-p150")
SYN = ("synthetic-direct", "synthetic-transitive", "transitive10")

print(f"# count_vstat_fixed.py {stores}")
print("\n## 1. Real-world: admitted samples without V_stat in oracle_agreement")
n = collections.Counter()
apps_all, apps_no = [], []
for part in REAL:
    for seed in sorted(p for p in (stores / part).iterdir() if p.is_dir()):
        for store in ("D", "D_obf"):
            for sj in sorted((seed / store).glob("*/sample.json")):
                s = json.loads(sj.read_text())
                adm = (s.get("provenance") or {}).get("admission") or {}
                if adm.get("verdict") != "admitted":
                    continue
                ok = "V_stat" in (adm.get("oracle_agreement") or [])
                n[(store, ok)] += 1
                if store == "D" and sj.parent.name == "synth":
                    apps_all.append(seed.name)
                    if not ok:
                        apps_no.append(seed.name)
tot = sum(n.values())
no = n[("D", False)] + n[("D_obf", False)]
print(f"admitted real-world samples: {tot} (D {n[('D', True)] + n[('D', False)]}, D_obf {n[('D_obf', True)] + n[('D_obf', False)]})")
print(f"admitted without V_stat: {no} of {tot} (D {n[('D', False)]}, D_obf {n[('D_obf', False)]})")
print(f"applications with an admitted affected program: {len(apps_all)}; its affected program without V_stat: "
      f"{len(apps_no)} ({', '.join(a.split('-')[0] for a in apps_no)})")

print("\n## 2. Synthetic: fixed-release reading of the admitted affected programs (metrics.json fixed_run)")
c = collections.Counter()
other = []
for part in SYN:
    for mj in sorted((stores / part).glob("*/metrics.json")):
        m = json.loads(mj.read_text())
        if not (m.get("synth") or {}).get("admitted"):
            continue
        c[m.get("fixed_run")] += 1
        if m.get("fixed_run") != "clean":
            other.append(f"{mj.parent.name}:{m.get('fixed_run')}")
print(f"admitted affected programs: {sum(c.values())}; " + ", ".join(f"{k} {v}" for k, v in sorted(c.items())))
print("not clean: " + ", ".join(other))
