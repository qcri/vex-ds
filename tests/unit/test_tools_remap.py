"""`vexds tools remap`: a changed row of other_tools_cisa_mapping.json re-maps stored rows from
their raw label (no re-run); agree_* follow; the mapping used is recorded."""

import json

from vexds.evaluate.generators import tools_remap
from vexds.evaluate.generators.registry import GeneratorSpec
from vexds.evaluate.generators.staging import load_mapping
from vexds.store import db as dbmod

SPEC = GeneratorSpec(
    name="owasp-test", tool="owasp_sbomvex", enabled=True, frozen=False,
    generator="owasp_sbomvex", generator_model="m", generator_version="v",
    metrics_suffix="", env={}, nothink_proxy=False, blueprint_commit=None, provenance={},
)
NIEP = "vulnerable_code_not_in_execute_path"

# (sample, raw label, stored mapped status/just (an older mapping), truth status/just)
ROWS = [
    ("s1", "not_affected", "not_affected", "Off", "not_affected", NIEP),
    ("s2", "not_found", "not_affected", "Off", "affected", None),
    ("s3", f"not_affected/{NIEP}", "not_affected", NIEP, "not_affected", NIEP),
    ("s4", "affected", "affected", None, "affected", None),
]


def make_db(tmp_path):
    conn = dbmod.connect(tmp_path / "vexds.db")
    conn.execute("INSERT INTO seeds (seed_id) VALUES ('x')")
    conn.execute("INSERT INTO runs (run_id, seed_id) VALUES ('r', 'x')")
    for sid, label, ms, mj, ts, tj in ROWS:
        conn.execute("INSERT INTO programs (program_id, run_id) VALUES (?, 'r')", (sid,))
        conn.execute("INSERT INTO samples (sample_id, program_id, vex_status, justification, "
                     "held_out) VALUES (?, ?, ?, ?, 0)", (sid, sid, ts, tj))
        agree = dbmod.generator_agreement(ms, mj, ts, tj)
        conn.execute(
            "INSERT INTO generator_verdicts (program_id, sample_id, generator, generator_model, "
            "nat_version, nat_status_raw, nat_justification_raw, mapped_status, "
            "mapped_justification, truth_status, truth_justification, agree_status, agree_just, "
            "raw_output) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (sid, sid, SPEC.generator, SPEC.generator_model, SPEC.generator_version, label, label,
             ms, mj, ts, tj, *agree, json.dumps({"rc": 0})))
    conn.commit()
    return conn


def test_remap_rewrites_from_the_raw_label(tmp_path):
    conn = make_db(tmp_path)
    mapping = load_mapping("owasp_sbomvex")
    assert tools_remap.remap(conn, SPEC, mapping, dry_run=True)["changed"] == 2
    assert conn.execute("SELECT mapped_status FROM generator_verdicts WHERE sample_id='s1'"
                        ).fetchone()[0] == "not_affected"      # dry run writes nothing
    res = tools_remap.remap(conn, SPEC, mapping)
    assert (res["rows"], res["changed"]) == (4, 2)
    got = {r[0]: r[1:] for r in conn.execute(
        "SELECT sample_id, mapped_status, mapped_justification, agree_status, agree_just, "
        "raw_output FROM generator_verdicts")}
    assert got["s1"][:4] == ("Off", "Off", 0, 0)     # bare not_affected: Off, as NAT's rule
    assert got["s2"][:4] == ("Off", "Off", 0, None)  # not_found: Off
    assert got["s3"][:4] == ("not_affected", NIEP, 1, 1)
    assert got["s4"][:4] == ("affected", None, 1, None)
    assert all(json.loads(r[4])["mapping"] == res["mapping"] for r in got.values())
    assert json.loads(got["s1"][4])["rc"] == 0       # the rest of raw_output is kept
