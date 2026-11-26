"""`vexds report rq2/rq3/rq3-flips --skip-form`: score a subset of the samples.

The form is the one `vexds tools run` / `nat3 run` --skip-form match (`synth` or the
mutation form, from repo_path; a twin has its parent's form). Matching samples leave
every scope before any count, and a twin whose own or parent's form matches leaves the
pairs. Without --skip-form the output is the same as before the option existed.
"""

import dataclasses
import json
from pathlib import Path

import pytest

from vexds.evaluate.generators.registry import GeneratorSpec
from vexds.evaluate.metrics import rq2, rq3, rq3_flips
from vexds.store import db as dbmod

SPEC = GeneratorSpec(
    name="nat-test", tool="nat", enabled=True, frozen=False,
    generator="nat", generator_model="test-model", generator_version="v-test",
    metrics_suffix="", env={}, nothink_proxy=False, blueprint_commit=None,
    provenance={"note": "unit-test spec"},
)

NIEP = "vulnerable_code_not_in_execute_path"
CNP = "component_not_present"
VCNP = "vulnerable_code_not_present"

# (program_id, parent_program_id, held_out, repo_path, truth_status, truth_just,
#  mapped_status, mapped_just)
PROGRAMS = [
    ("p1", None, 0, "s/D/synth", "affected", None, "affected", None),
    ("p2", None, 0, "s/D/mut-cnp_uninstall_from_image", "not_affected", CNP, "affected", None),
    ("p3", None, 0, "s/D/mut-vcniep_dead_guard", "not_affected", NIEP, "not_affected", NIEP),
    ("p4", None, 0, "s/D/mut-vcnp_dummy_function", "not_affected", VCNP, "Off", "Off"),
    ("t1", "p1", 1, "s/D_obf/synth.obf-a", "affected", None, "not_affected", NIEP),
    ("t2", "p2", 1, "s/D_obf/mut-cnp_uninstall_from_image.obf-a", "not_affected", CNP,
     "not_affected", CNP),
    ("t3", "p3", 1, "s/D_obf/mut-vcniep_dead_guard.obf-a", "not_affected", NIEP, "affected", None),
    ("t4", "p4", 1, "s/D_obf/mut-vcnp_dummy_function.obf-a", "not_affected", VCNP,
     "not_affected", VCNP),
    # a twin whose own path names a kept form, but whose parent is a skipped CNP program
    ("t5", "p2", 1, "s/D_obf/mut-vcniep_dead_guard.obf-b", "not_affected", CNP, "affected", None),
]
SKIP = ["cnp_*", "vcnp_*"]


def make_dataset(root: Path, name: str = "ds") -> Path:
    ds = root / name
    conn = dbmod.connect(ds / "vexds.db")
    conn.execute("INSERT INTO seeds (seed_id) VALUES ('s')")
    conn.execute("INSERT INTO runs (run_id, seed_id) VALUES ('r1', 's')")
    for pid, parent, held_out, path, ts, tj, ms, mj in PROGRAMS:
        conn.execute("INSERT INTO programs (program_id, run_id, parent_program_id, repo_path) "
                     "VALUES (?, 'r1', ?, ?)", (pid, parent, path))
        sid = f"{name}-{pid}"
        conn.execute("INSERT INTO samples (sample_id, program_id, vex_status, "
                     "justification, held_out) VALUES (?, ?, ?, ?, ?)",
                     (sid, pid, ts, tj, held_out))
        conn.execute(
            "INSERT INTO generator_verdicts (program_id, sample_id, generator, "
            "generator_model, nat_version, mapped_status, mapped_justification, "
            "truth_status, truth_justification, agree_status, agree_just) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (pid, sid, SPEC.generator, SPEC.generator_model, SPEC.generator_version,
             ms, mj, ts, tj, int(ms == ts), None if ts == "affected" else int(mj == tj)))
    conn.commit()
    conn.close()
    return ds


@pytest.fixture(autouse=True)
def _spec(monkeypatch):
    monkeypatch.setattr(rq2, "resolve_spec", lambda name: SPEC)
    monkeypatch.setattr(rq3_flips, "load_generator", lambda name: SPEC)


def test_without_skip_form_the_output_is_the_same_as_before(tmp_path):
    ds = make_dataset(tmp_path)
    old = rq2.write_metrics(ds, mode="both", out=tmp_path / "old.json", spec=SPEC)
    new = rq2.write_metrics(ds, mode="both", out=tmp_path / "new.json", spec=SPEC,
                            skip_forms=[])
    assert old.read_text() == new.read_text()
    got = json.loads(new.read_text())
    assert "skip_forms" not in got
    assert all("n_skipped_form" not in s for s in got["scopes"].values())
    conn = dbmod.connect(ds / "vexds.db")
    assert "n_skipped_form" not in rq3_flips.paired_flips(conn, SPEC)
    conn.close()


def test_skipped_forms_leave_every_scope_before_any_count(tmp_path):
    ds = make_dataset(tmp_path)
    got = json.loads(rq2.write_metrics(ds, mode="both", out=tmp_path / "m.json", spec=SPEC,
                                       skip_forms=SKIP).read_text())
    assert got["skip_forms"] == SKIP
    canon, held = got["scopes"]["canonical"], got["scopes"]["held_out"]
    # canonical: p1 (synth) and p3 (vcniep) kept; p2 (cnp) and p4 (vcnp) skipped
    assert (canon["n"], canon["n_skipped_form"]) == (2, 2)
    assert canon["status_accuracy"]["raw"] == "2/2"
    assert set(canon["per_justification_accuracy"]) == {NIEP}
    # held_out: twins keep their parent's form, so t2 and t4 go; t1, t3 and t5 (own form kept) stay
    assert (held["n"], held["n_skipped_form"]) == (3, 2)
    assert got["scopes"]["combined"]["n"] == 5


def test_pairs_count_only_twins_whose_parent_is_kept(tmp_path):
    ds = make_dataset(tmp_path)
    conn = dbmod.connect(ds / "vexds.db")
    full = rq3_flips.paired_flips(conn, SPEC)
    sub = rq3_flips.flip_stats(rq3_flips.flip_counts(conn, SPEC, SKIP), SPEC)
    conn.close()
    assert full["n_pairs"] == 5
    # t2, t4 (own form skipped) and t5 (parent p2 skipped) leave; t1 and t3 stay
    assert (sub["n_pairs"], sub["n_skipped_form"]) == (2, 3)
    assert sub["masking_flips"] == 1 and sub["false_alarm_flips"] == 1
    assert set(sub["per_label"]) == {"affected", NIEP}


def test_rq3_merged_datasets_with_skip_form(tmp_path, capsys):
    a, b = make_dataset(tmp_path, "dsA"), make_dataset(tmp_path, "dsB")
    out = tmp_path / "merged.json"
    rq3.main(["--dataset", str(a), "--dataset", str(b), "--out", str(out),
              "--skip-form", "cnp_*", "--skip-form", "vcnp_*"])
    got = json.loads(out.read_text())
    assert got["scopes"]["canonical"]["n"] == 4
    assert got["scopes"]["held_out"]["n_skipped_form"] == 4
    pf = got["paired_flips"]
    assert (pf["n_pairs"], pf["n_skipped_form"]) == (4, 6)
    assert [d["n_skipped_form"] for d in pf["per_dataset"]] == [3, 3]
    assert "skipped by --skip-form cnp_* vcnp_* = 4" in capsys.readouterr().out


def test_rule_fallback_share_for_a_tool_that_marks_it(tmp_path):
    ds = make_dataset(tmp_path)
    conn = dbmod.connect(ds / "vexds.db")
    conn.execute("UPDATE generator_verdicts SET raw_output = ? WHERE sample_id IN (?, ?)",
                 (json.dumps({"fallback": "Synthesizing CycloneDX 1.6 VEX verdicts"}),
                  "ds-p1", "ds-p2"))
    conn.commit()
    conn.close()
    owasp = dataclasses.replace(SPEC, tool="owasp_sbomvex")
    got = json.loads(rq2.write_metrics(ds, mode="both", out=tmp_path / "o.json", spec=owasp,
                                       skip_forms=SKIP).read_text())
    assert got["scopes"]["canonical"]["rule_fallback"]["raw"] == "1/2"   # p2 is skipped
    assert got["scopes"]["held_out"]["rule_fallback"]["raw"] == "0/3"
    nat = json.loads(rq2.write_metrics(ds, mode="both", out=tmp_path / "n.json",
                                       spec=SPEC).read_text())
    assert all("rule_fallback" not in s for s in nat["scopes"].values())


def test_status_justification_accuracy_needs_both_right(tmp_path):
    ds = make_dataset(tmp_path)
    got = json.loads(rq2.write_metrics(ds, mode="both", out=tmp_path / "m.json",
                                       spec=SPEC).read_text())
    # canonical: p1 affected/affected right; p2 status wrong; p3 status + VCNIEP right; p4 Off wrong
    assert got["scopes"]["canonical"]["status_justification_accuracy"]["raw"] == "2/4"
    assert got["scopes"]["canonical"]["status_accuracy"]["raw"] == "2/4"
    # held_out: t2 CNP/CNP and t4 VCNP/VCNP right; t1, t3, t5 status wrong
    assert got["scopes"]["held_out"]["status_justification_accuracy"]["raw"] == "2/5"
    rows = [dict(r) for r in _scored(ds)]
    rows[0] = {**rows[0], "truth_status": "not_affected", "truth_justification": NIEP,
               "mapped_status": "not_affected", "mapped_justification": CNP, "agree_status": 1}
    m = rq2.build_metrics(rows)   # status right, justification wrong: not counted
    assert m["status_justification_accuracy"]["raw"] != m["status_accuracy"]["raw"]


def _scored(ds: Path):
    conn = dbmod.connect(ds / "vexds.db")
    rows = dbmod.generator_scored(conn, SPEC.generator, SPEC.generator_model,
                                  SPEC.generator_version, held_out=False)
    conn.close()
    return rows
