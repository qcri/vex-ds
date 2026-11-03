"""#92: harvest a CVE live and compare the draft with a v2 reference seed, field by field.

Used to pick the harvester's live reference after ply's advisory lost its package: every v2 paper
seed was compared, and snorkel CVE-2026-31223 was the only eligible one agreeing on every MUST_MATCH
field (pyyaml and pyjwt differ in purl case and the CWE list).

usage (from a worktree, PYTHONPATH=src, with VEXDS_HARVEST_CACHE set to an empty folder for a fresh
fetch): python3 refcmp.py <CVE id> <v2 seed dir>
(Recreated 2026-11-03 from the session record.)
"""
import sys
from pathlib import Path

import yaml

sys.path.insert(0, "tests/unit")
import test_seed_v2_example as t  # noqa: E402  -- the test's FILES, MUST_MATCH, KNOWN_GAPS and _get
from vexds.harvest import emit_v2  # noqa: E402
from vexds.harvest.facts import harvest  # noqa: E402

cve, ref_dir = sys.argv[1], Path(sys.argv[2])
h = harvest(cve)
print("disposition", h.disposition, "gaps", h.gaps)
draft = {k: yaml.safe_load(yaml.safe_dump(v)) for k, v in emit_v2.build(h).items()}
ref = {n: yaml.safe_load((ref_dir / f"{n}.yaml").read_text()) for n in t.FILES}
for f, field in t.MUST_MATCH + list(t.KNOWN_GAPS):
    a, b = t._get(draft[f], field), t._get(ref[f], field)
    print("MATCH" if a == b else "DIFF ", f"{f}.{field}", "| draft:", a, "| ref:", b)
print("dates subset:", set(ref["seed"]["advisory"]["dates"]) <= set(draft["seed"]["advisory"]["dates"]))
