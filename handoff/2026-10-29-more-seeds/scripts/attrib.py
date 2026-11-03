"""#65 review: which of the three crawl fixes moves each repo between the old and the corrected crawl.

usage (from ../VEXDS-transitive, PYTHONPATH=src):
  python3 attrib.py <old crawl dir> <rerun dir> <YYYY-MM-DD the rule was judged on>
Each dir holds codefirst.jsonl from `vexds crawl codefirst`. Result 2026-11-02 for pyjwt-active:
171 -> 167 (-13 hits only in site-packages, +6 pins found in hashed requirement files, +3 repos whose
lookup had failed on 10-25); the bot rule removed 4 from "maintained", none with a vulnerable pin.
The "hashed" split was confirmed by running the old and new pinned() on the same files.
(Recreated 2026-11-03 from the session record.)
"""
import json
import sys
from datetime import date

from vexds.crawl.codefirst import RULE, maintained

old_dir, new_dir, on = sys.argv[1], sys.argv[2], date.fromisoformat(sys.argv[3])


def rows(d):
    return {r["repo"]: r for r in map(json.loads, open(f"{d}/codefirst.jsonl")) if r}


o, n = rows(old_dir), rows(new_dir)
m = lambda r: maintained(r, today=on, **RULE)
ok = lambda r: m(r) and r["vulnerable_pin"]
old_keep = {k for k, r in o.items() if ok(r)}
new_keep = {k for k, r in n.items() if ok(r)}
gone = old_keep - new_keep
vend = {k for k in gone if k not in n}
bots = {k for k in gone - vend if not m(n[k])}
other = gone - vend - bots
print(f"kept: old {len(old_keep)} -> new {len(new_keep)}")
print(f"  dropped, hits only in site-packages: {len(vend)}")
print(f"  dropped, not maintained once bot commits are left out: {len(bots)}")
print(f"  dropped, other: {len(other)} {sorted(other)[:5]}")
added = new_keep - old_keep
hashed = {k for k in added if any(p['version'] and 'requirements' in p['file'] and p['file'].endswith('.txt')
                                  for p in n[k]['pins'])}
print(f"  added: {len(added)}, of which with a requirements*.txt pin: {len(hashed)} {sorted(added)[:6]}")
mo, mn = {k for k, r in o.items() if m(r)}, {k for k, r in n.items() if m(r)}
print(f"maintained: old {len(mo)} -> new {len(mn)}; lost to the bot rule: "
      f"{len({k for k in mo & set(n) if not m(n[k])})}; lost as site-packages-only: {len(mo - set(n))}")
