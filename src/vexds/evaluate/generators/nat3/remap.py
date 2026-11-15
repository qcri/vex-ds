"""vexds nat3 remap: re-apply the nat3 CISA mapping to stored NAT 3.0.0 verdicts.

NAT's raw answer (status, justification, exploitability verdict) is stored with every
row, so a mapping change is a DB rewrite of mapped_* and agree_*, never a re-run.
Each rewritten row records which mapping scored it in raw_output["mapping"].

Usage:
    vexds nat3 remap --dataset datasets/freeze-2026-11/synthetic-direct [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from vexds.evaluate.generators.nat3.runner import load_mapping, map_verdict, mapping_id
from vexds.store import db as dbmod

log = logging.getLogger("nat3.remap")

NAT3_VERSION_LIKE = "vuln-analysis 3.0.0%"


def remap(conn, mapping: dict, dry_run: bool = False) -> dict:
    """Rewrite mapped_* and agree_* of every NAT 3.0.0 row; return change counts."""
    rows = conn.execute(
        "SELECT gen_verdict_id, sample_id, nat_status_raw, nat_justification_raw, "
        "mapped_status, mapped_justification, truth_status, truth_justification, raw_output "
        "FROM generator_verdicts WHERE nat_version LIKE ?", (NAT3_VERSION_LIKE,)).fetchall()
    changed = 0
    for gid, sid, status, label, old_s, old_j, truth_s, truth_j, raw in rows:
        blob = json.loads(raw or "{}")
        new_s, new_j = map_verdict(mapping, status, label, blob.get("exploitability_verdict"))
        if (new_s, new_j) != (old_s, old_j):
            changed += 1
            log.info("%s (%s, %s, %s): %s/%s -> %s/%s", sid, status, label,
                     blob.get("exploitability_verdict"), old_s, old_j, new_s, new_j)
        if dry_run:
            continue
        agree_s, agree_j = dbmod.generator_agreement(new_s, new_j, truth_s, truth_j)
        blob["mapping"] = mapping_id(mapping)
        conn.execute("UPDATE generator_verdicts SET mapped_status = ?, mapped_justification = ?, "
                     "agree_status = ?, agree_just = ?, raw_output = ? WHERE gen_verdict_id = ?",
                     (new_s, new_j, agree_s, agree_j, json.dumps(blob), gid))
    if not dry_run:
        conn.commit()
    return {"rows": len(rows), "changed": changed}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--dry-run", action="store_true", help="report the changes, write nothing")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)-5s %(name)s :: %(message)s")
    if not (args.dataset / "vexds.db").is_file():          # connect() would create one
        raise SystemExit(f"no vexds.db in {args.dataset}")
    mapping = load_mapping()
    res = remap(dbmod.connect(args.dataset / "vexds.db"), mapping, args.dry_run)
    print(f"{args.dataset}: {res['rows']} NAT 3.0.0 rows, {res['changed']} remapped "
          f"with {mapping_id(mapping)}" + (" (dry run)" if args.dry_run else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
