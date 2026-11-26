"""vexds tools remap: re-apply other_tools_cisa_mapping.json to stored verdicts of the other VEX tools.

Each runner stores the tool's raw label with every row (label_raw = nat_justification_raw), so a
changed mapping row is a DB rewrite of mapped_* and agree_*, never a re-run (as `vexds nat3 remap`
for NAT). Each rewritten row records the mapping that scored it in raw_output["mapping"]
(the tool's section of the file, sha256/12).

Score a COPY of a dataset, as `vexds tools run` does.

Usage:
    vexds tools remap --dataset <copy> [--dataset <copy2> ...] --generator <key> [--dry-run]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
from pathlib import Path

from vexds.evaluate.generators.registry import load_generator
from vexds.evaluate.generators.staging import load_mapping, map_label
from vexds.store import db as dbmod

log = logging.getLogger("tools.remap")


def mapping_id(tool: str, mapping: dict) -> str:
    digest = hashlib.sha256(json.dumps(mapping, sort_keys=True).encode()).hexdigest()[:12]
    return f"other_tools_cisa_mapping.json#{tool}@{digest}"


def remap(conn, spec, mapping: dict, dry_run: bool = False) -> dict:
    """Rewrite mapped_* and agree_* of every row of this generator; return change counts."""
    rows = conn.execute(
        "SELECT gen_verdict_id, sample_id, nat_justification_raw, mapped_status, "
        "mapped_justification, truth_status, truth_justification, raw_output "
        "FROM generator_verdicts WHERE generator = ? AND generator_model = ? AND nat_version = ?",
        (spec.generator, spec.generator_model, spec.generator_version)).fetchall()
    changed = 0
    mid = mapping_id(spec.tool, mapping)
    for gid, sid, label, old_s, old_j, truth_s, truth_j, raw in rows:
        new_s, new_j = map_label(mapping, label)
        if (new_s, new_j) != (old_s, old_j):
            changed += 1
            log.info("%s (%s): %s/%s -> %s/%s", sid, label, old_s, old_j, new_s, new_j)
        if dry_run:
            continue
        agree_s, agree_j = dbmod.generator_agreement(new_s, new_j, truth_s, truth_j)
        blob = json.loads(raw or "{}")
        blob["mapping"] = mid
        conn.execute("UPDATE generator_verdicts SET mapped_status = ?, mapped_justification = ?, "
                     "agree_status = ?, agree_just = ?, raw_output = ? WHERE gen_verdict_id = ?",
                     (new_s, new_j, agree_s, agree_j, json.dumps(blob), gid))
    if not dry_run:
        conn.commit()
    return {"rows": len(rows), "changed": changed, "mapping": mid}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, action="append", required=True,
                    help="dataset dir with a vexds.db, a COPY (repeatable)")
    ap.add_argument("--generator", required=True, help="registry entry of the tool")
    ap.add_argument("--dry-run", action="store_true", help="report the changes, write nothing")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)-5s %(name)s :: %(message)s")
    spec = load_generator(args.generator)
    mapping = load_mapping(spec.tool)
    for d in args.dataset:
        if not (d / "vexds.db").is_file():                 # connect() would create one
            raise SystemExit(f"no vexds.db in {d}")
        conn = dbmod.connect(d / "vexds.db")
        res = remap(conn, spec, mapping, args.dry_run)
        conn.close()
        print(f"{d}: {res['rows']} {spec.name} rows, {res['changed']} remapped with "
              f"{res['mapping']}" + (" (dry run)" if args.dry_run else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
