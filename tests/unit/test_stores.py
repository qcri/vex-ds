"""The stores D, D_obf and D_rej (wiki/decisions/2026-11-25-separate-stores.md): the
folders, the `programs.store` rows, the rejection record of every D_rej program
(kind, cause, blamed: store/rejection.py, Jawed's change of 2026-11-26), rejected
attempts in the DB, and `vexds migrate-stores`.

Pure Python: no Docker, no LLM.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from pathlib import Path

import pytest

from vexds.build import run
from vexds.spec.models import VexJustification, VexStatus, load_seed
from vexds.store import db as dbmod
from vexds.store import progstore
from vexds.store import rejection
from vexds.store.migrate_stores import _seed_dirs, copied_from, migrate
from vexds.verify.dyn import OldVerdict
from vexds.verify.gate import VerdictBreakdown, VSpecResult, VStatResult
from vdyn_fakes import run_obs, v_dyn as fake_v_dyn

DIRECT_SEED = Path(__file__).resolve().parents[1] / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"


def _verdict(admitted: bool) -> VerdictBreakdown:
    return VerdictBreakdown(
        v_spec=VSpecResult(ok=True, detail="spec", location_calls_found=1),
        v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
        v_dyn=fake_v_dyn(ok=admitted, failed=() if admitted else [("x_a", "Pass_eps")], detail="dyn"))


def _attempt(d: Path, verdict: dict | None, error: str | None = None) -> None:
    (d / "code").mkdir(parents=True)
    (d / "code" / "app.py").write_text("import yaml\n")
    (d / "poc.py").write_text("print('poc')\n")
    (d / "verdict.json").write_text(json.dumps({"verdict": verdict, "error": error}))


# ---- paths ----------------------------------------------------------------------

def test_store_of_a_verified_candidate():
    assert progstore.store_of(True, held_out=False) == "D"
    assert progstore.store_of(True, held_out=True) == "D_obf"
    assert progstore.store_of(False, held_out=False) == progstore.store_of(False, held_out=True) == "D_rej"


def test_seed_dir_and_programs_are_found_in_either_layout(tmp_path):
    seed_dir = tmp_path / "s"
    assert progstore.seed_dir_of(seed_dir / "D_rej" / "mut-x") == seed_dir
    assert progstore.seed_dir_of(seed_dir / "synth") == seed_dir           # before the stores
    assert progstore.find_program_dir(seed_dir, "synth") == seed_dir / "synth"
    (seed_dir / "D" / "synth").mkdir(parents=True)
    assert progstore.find_program_dir(seed_dir, "synth") == seed_dir / "D" / "synth"
    assert progstore.lineage_name("synth", "attempt-2") == "synth.attempt-2"
    with pytest.raises(ValueError, match="unknown store"):
        progstore.store_path(seed_dir, "rejected", "synth")


# ---- the DB ---------------------------------------------------------------------

def test_an_old_db_gains_the_store_and_rejection_columns(tmp_path):
    db = tmp_path / "vexds.db"
    dbmod.connect(db).close()
    conn = sqlite3.connect(db)
    conn.execute("DROP INDEX idx_programs_store")
    for col in ("store", "rej_kind", "rej_cause", "rej_blamed", "rej_reused"):
        conn.execute(f"ALTER TABLE programs DROP COLUMN {col}")
    conn.commit()
    conn.close()
    conn = dbmod.connect(db)
    cols = {r["name"]: r["type"] for r in conn.execute("PRAGMA table_info(programs)")}
    assert {"store", "rej_kind", "rej_cause", "rej_blamed", "rej_reused"} <= set(cols)
    assert cols["rej_reused"] == "INTEGER"


def test_a_d_rej_row_needs_a_rejection_record_and_only_it_has_one(tmp_path):
    seed = load_seed(DIRECT_SEED)
    rec = dbmod.Recorder(dbmod.connect(tmp_path / "vexds.db"), tmp_path)
    run_id = rec.start_run(seed, synth_model="m", synth_backend=None)
    kw = dict(seed=seed, source_sha=None, has_poc=False, expect_affected=True)
    with pytest.raises(ValueError, match="needs rejection"):
        rec.index_program(run_id, "synth", program_dir=tmp_path / "s" / "D_rej" / "x",
                          store="D_rej", **kw)
    with pytest.raises(ValueError, match="has no rejection"):
        rec.index_program(run_id, "synth", program_dir=tmp_path / "s" / "D" / "synth", store="D",
                          rejection=rejection.record("synth_rejected", "v_spec"), **kw)
    with pytest.raises(ValueError, match="unknown store"):
        rec.index_program(run_id, "obfuscate", program_dir=tmp_path / "s" / "refused" / "x",
                          store="refused", **kw)
    with pytest.raises(ValueError, match="unknown rejection kind"):
        rejection.record("refused", "x")


# ---- the rejection record ---------------------------------------------------------

def _summary(*, spec=True, stat=True, dyn=False, causes=(), refused=None):
    return {"v_spec_ok": spec, "v_stat_ok": stat, "v_dyn_ok": dyn,
            "evidence": {"v_dyn": {"detail": "", "runs": [], "causes": list(causes),
                                   "refused": refused}}}


@pytest.mark.parametrize("verdict, error, cause", [
    (_summary(spec=False, stat=False), None, "v_spec"),
    (_summary(causes=["x_a:Pass_eps"]), None, "x_a:Pass_eps"),
    # the first in the row's order, x_a before x_h
    (_summary(causes=["x_h:notEff", "x_a:Pass_F_c"]), None, "x_a:Pass_F_c"),
    # ...but P failing the harmless input decides before a PoC fallback (Jawed, 12-23)
    (_summary(causes=["x_h:Ok", "x_a:Pass_F_c"]), None, "x_h:Ok"),
    (_summary(causes=["x_h:Ok", "x_a:Client"]), None, "x_a:Client"),
    # ...not before the PoC's own fault: its harmless input made the effect
    (_summary(causes=["x_h:notEff", "x_h:Ok"]), None, "x_h:notEff"),
    # refused before any run: V_spec did not run either, the refusal is the cause
    (_summary(spec=False, stat=False, causes=["chain_incomplete"], refused="chain_incomplete"), None,
     "chain_incomplete"),
    # V_stat decided only when V_dyn passed (snorkel-T: 0 paths, the attack worked)
    (_summary(stat=False, dyn=True), None, "v_stat"),
    (_summary(stat=False, dyn=False), None, "other"),        # an advisory V_stat is not named
    (None, "poc: does not handle --benign", "unverified"),
    (None, "verify: RuntimeError: docker", "other"),
])
def test_a_synth_cause_is_the_first_failed_check(verdict, error, cause):
    assert rejection.synth_cause(verdict, error) == cause


def test_a_verdict_stored_before_the_chain_trace_is_not_read():
    old = {"v_spec_ok": True, "v_stat_ok": True, "v_dyn_ok": False,
           "evidence": {"v_dyn": {"detail": "fs_region=False(decides_both)", "probes": [],
                                  "location_reached": False}}}
    with pytest.raises(OldVerdict, match="built before the chain trace; rebuild"):
        rejection.synth_cause(old)


def test_the_synth_checks_are_the_affected_row_of_table_2():
    """V_spec, then V_dyn's refusal and the affected row's causes (x_a, then x_h; Reach by
    the step that failed, 12-22), then V_stat. The store keeps its own copy (it cannot
    import vexds.verify): it must equal Table 2's, in `rows.affected_causes`' order."""
    from vexds.verify.chain import rows
    order = rows.affected_causes()
    assert rejection.V_DYN_CHECKS == ((rejection.CHAIN_INCOMPLETE,)
                                      + tuple(f"x_a:{c}" for c in order["x_a"])
                                      + tuple(f"x_h:{c}" for c in order["x_h"]))
    assert rejection.SYNTH_CHECKS == ("v_spec",) + rejection.V_DYN_CHECKS + ("v_stat",)
    assert (rejection.CHAIN_INCOMPLETE, rejection.NO_ROW) == ("chain_incomplete", rows.NO_ROW)
    assert all(c in rejection.BLAMED_BY_CAUSE for c in rejection.SYNTH_CHECKS)
    # #186: the fixed-release run is no check of V (recorded only)
    assert "fixed_no_effect" not in rejection.BLAMED_BY_CAUSE


@pytest.mark.parametrize("failed, x_a", [
    ([("x_a", "Pass_recv")], {}),
    ([("x_a", "Pass_eps")], {}),                         # no effect at all
    ([("x_a", "Pass_eps_order"), ("x_a", "Client")],     # the PoC acted: named first
     {"eff": ["fs_region"], "client": False, "poc_actions": [{"event": "open", "target": "/w/x"}]}),
    ([("x_a", "Pass_eps_order")], {"eff": ["fs_region"]}),   # P made it itself
    # the chain stopped inside P, with an effect: the consumer's; with none: the PoC's
    ([("x_a", "Pass_F_c")], {}),
    ([("x_a", "Pass_H_c_order")], {}),
    ([("x_a", "Pass_c_P")], {"eff": ["fs_region"]}),
    ([("x_a", "Pass_api_c_order")], {"eff": ["fs_region"]}),
    ([("x_a", "Pass_F_c")], {"eff": ["fs_region"]}),
    ([("x_a", "Pass_H_c")], {"eff": ["fs_region"]}),
    ([("x_h", "Ok")], {}),
    ([("x_h", "notEff")], {}),
])
def test_the_blame_of_a_cause_is_synths(failed, x_a):
    """A cause blames the target SYNTH regenerates (build.run.blame) for the same verdict."""
    from types import SimpleNamespace as NS
    v = NS(v_spec=NS(ok=True), v_stat=NS(ok=True), v_stat_required=True,
           v_dyn=fake_v_dyn(ok=False, failed=failed, x_a=run_obs("x_a", **x_a)))
    summary = _summary(causes=v.v_dyn.causes)
    summary["evidence"]["v_dyn"]["runs"] = v.v_dyn.runs
    cause = rejection.synth_cause(summary)
    assert cause == min(v.v_dyn.causes, key=rejection.V_DYN_CHECKS.index)
    effect = bool(x_a.get("eff"))
    assert rejection.blamed_by(cause, effect) == rejection.blamed(run.blame(v))


def test_blame_follows_blamed_by_cause_for_every_cause_of_the_affected_row():
    """RQ1 rerun 12-22: blame() said the app for x_h:Pass_F_c, BLAMED_BY_CAUSE the PoC.
    blame() reads BLAMED_BY_CAUSE (`blamed_by`: an effect picks a cause's `+effect` entry),
    so every cause of the affected row agrees, effect or not."""
    from types import SimpleNamespace as NS
    from vexds.verify.chain import rows
    for run_name, causes in rows.affected_causes().items():
        for c in causes:
            for eff in ([], ["fs_region"]):
                v = NS(v_spec=NS(ok=True), v_stat=NS(ok=True), v_stat_required=True,
                       v_dyn=fake_v_dyn(ok=False, failed=[(run_name, c)], x_a=run_obs("x_a", eff=eff)))
                assert rejection.blamed_by(f"{run_name}:{c}", bool(eff)) == rejection.blamed(run.blame(v)), \
                    (run_name, c, eff)


def test_a_refused_sample_is_named_by_its_refusal():
    bd = _verdict(False)
    bd.v_dyn = fake_v_dyn(refused="no_row")
    assert rejection.roles_of(bd) == "no_row"


def test_failed_roles_name_an_advisory_v_stat_only_when_it_gates():
    assert rejection.failed_roles(True, False, False) == "v_stat+v_dyn"
    assert rejection.failed_roles(True, False, False, v_stat_required=False) == "v_dyn"
    assert rejection.failed_roles(False, True, True) == "v_spec"
    assert rejection.failed_roles(True, True, True) == "other"
    assert rejection.verified("mutate", _verdict(False)) == \
        {"rej_kind": "mut_rejected", "rej_cause": "v_dyn", "rej_blamed": None, "rej_reused": False}
    assert rejection.refused("not runnable")["rej_cause"] == "not_runnable"
    assert rejection.refused("rename-back: x")["rej_cause"] == "reversal_failed"
    assert [rejection.blamed(t) for t in ("app", "poc", None)] == ["consumer", "poc", None]


def test_an_infrastructure_error_is_not_archived_as_a_rejected_attempt(tmp_path):
    """Rule 3 (2026-11-26): an attempt whose verify errored produced no verdict and is
    not a rejected candidate; a PoC without --benign is (cause unverified)."""
    with pytest.raises(ValueError, match="infrastructure error"):
        progstore.write_rejected(tmp_path, 0, files={"app.py": "a\n"}, verdict=None,
                                 error="verify: RuntimeError: docker build failed")
    assert not (tmp_path / "D_rej").exists()
    d = progstore.write_rejected(tmp_path, 1, files={"app.py": "a\n"}, verdict=None,
                                 error="poc: does not handle --benign", blamed="poc")
    assert json.loads((d / "rejection.json").read_text()) == \
        {"rej_kind": "synth_rejected", "rej_cause": "unverified", "rej_blamed": "poc", "rej_reused": False}


def _loop_stubs(monkeypatch, verdicts):
    from vexds.build.synth import SynthResult, TargetProvenance
    calls = []

    def synthesize(seed, target, given=None, **_):
        calls.append(target)
        if target == "app":
            return SynthResult(app_files={"app.py": "app\n"},
                               per_target={"app": TargetProvenance("p", "m", "b", 1, 1)})
        return SynthResult(poc_py="poc\n", per_target={"poc": TargetProvenance("p", "m", "b", 1, 1)})

    from contextlib import contextmanager

    @contextmanager
    def candidate(app):
        def attempt(pair):
            v = verdicts.pop(0)
            if isinstance(v, Exception):
                raise v
            return v
        yield attempt, None
    monkeypatch.setattr(run, "synthesize", synthesize)
    monkeypatch.setattr(run, "knows_benign_source", lambda src: True)
    return candidate


def test_synth_archives_a_rejected_pair_with_its_blame_and_drops_an_infra_error(tmp_path, monkeypatch):
    """The two-call loop: a pair V rejects goes to D_rej with its cause and blame; a pair
    whose verify errored twice is not archived (it was before 2026-11-26), as OBF drops one."""
    seed = load_seed(DIRECT_SEED)
    candidate = _loop_stubs(monkeypatch, [_verdict(False), RuntimeError("docker"), RuntimeError("docker")])
    out = run.two_call_loop(seed, 1, 2, candidate=candidate, seed_dir=tmp_path)
    assert [a["error"] is None for a in out["attempts"]] == [True, False]
    assert sorted(p.name for p in (tmp_path / "D_rej").iterdir()) == ["synth.attempt-0"]
    assert json.loads((tmp_path / "D_rej" / "synth.attempt-0" / "rejection.json").read_text()) == \
        {"rej_kind": "synth_rejected", "rej_cause": "x_a:Pass_eps", "rej_blamed": "poc", "rej_reused": False}


def test_rejected_attempts_get_a_program_and_a_verdict_row_once(tmp_path):
    seed = load_seed(DIRECT_SEED)
    seed_dir = tmp_path / seed.seed_id
    rec = dbmod.Recorder(dbmod.connect(tmp_path / "vexds.db"), tmp_path)
    run_id = rec.start_run(seed, synth_model="m", synth_backend=None)
    progstore.write_rejected(seed_dir, 0, files={"app.py": "a\n"}, poc_py="p\n",
                             verdict=dbmod.verdict_summary(_verdict(False)))
    progstore.write_rejected(seed_dir, 1, files={"app.py": "b\n"}, verdict=None,
                             error="the PoC does not take --benign")
    first = rec.record_attempts(run_id, seed, seed_dir)
    assert len(first) == 2 and rec.record_attempts(run_id, seed, seed_dir) == []
    rows = rec.conn.execute(
        "SELECT p.step, p.transform, p.store, p.repo_path, p.poc_path, p.source_sha, "
        "v.admitted, v.v_dyn_ok, v.evidence FROM programs p JOIN verdicts v USING (program_id) "
        "ORDER BY p.transform").fetchall()
    assert [(r["step"], r["transform"], r["store"]) for r in rows] == \
        [("synth", "attempt-0", "D_rej"), ("synth", "attempt-1", "D_rej")]
    assert rows[0]["repo_path"] == f"{seed.seed_id}/D_rej/synth.attempt-0"
    assert rows[0]["poc_path"] == f"{seed.seed_id}/D_rej/synth.attempt-0/poc.py"
    assert rows[0]["source_sha"] == progstore.content_sha("a\n")
    assert rows[1]["poc_path"] is None
    assert (rows[0]["admitted"], rows[0]["v_dyn_ok"]) == (0, 0)
    assert json.loads(rows[1]["evidence"]) == {"error": "the PoC does not take --benign"}
    assert dbmod.stats(rec.conn)["programs_by_store"] == {"D_rej": 2}
    kinds = rec.conn.execute("SELECT rej_kind, rej_cause, rej_blamed FROM programs "
                             "ORDER BY transform").fetchall()
    assert [tuple(r) for r in kinds] == [("synth_rejected", "x_a:Pass_eps", None),
                                         ("synth_rejected", "unverified", None)]


def test_an_attempt_copied_without_a_record_gets_one_and_an_infra_error_none(tmp_path):
    """record_attempts types an attempt with no rejection.json (from an older build) from
    its verdict.json, and skips one whose verify errored."""
    seed = load_seed(DIRECT_SEED)
    seed_dir = tmp_path / seed.seed_id
    _attempt(seed_dir / "D_rej" / "synth.attempt-0", _summary(spec=False))
    _attempt(seed_dir / "D_rej" / "synth.attempt-1", None, "verify: timeout")
    rec = dbmod.Recorder(dbmod.connect(tmp_path / "vexds.db"), tmp_path)
    run_id = rec.start_run(seed, synth_model="m", synth_backend=None)
    assert len(rec.record_attempts(run_id, seed, seed_dir)) == 1
    assert rejection.read(seed_dir / "D_rej" / "synth.attempt-0")["rej_cause"] == "v_spec"
    assert rec.conn.execute("SELECT rej_cause FROM programs").fetchone()[0] == "v_spec"


def test_a_seed_synth_never_admitted_gets_a_rejected_run_for_its_attempts(tmp_path):
    seed = load_seed(DIRECT_SEED)
    out = tmp_path / seed.seed_id
    rec = dbmod.Recorder(dbmod.connect(tmp_path / "vexds.db"), tmp_path)
    run._record_rejected_attempts(rec, None, seed, out, {"synth": {}})     # no attempt: no run
    assert rec.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0
    progstore.write_rejected(out, 0, files={"app.py": "a\n"},
                             verdict=dbmod.verdict_summary(_verdict(False)))
    run._record_rejected_attempts(rec, None, seed, out, {"synth": {"model": "m"}})
    (r,) = rec.conn.execute("SELECT run_id, status, synth_model FROM runs").fetchall()
    assert (r["status"], r["synth_model"]) == ("rejected", "m")
    assert rec.conn.execute("SELECT run_id, store FROM programs").fetchone()[:] == (r["run_id"], "D_rej")


def test_a_refused_rewrite_is_in_d_rej_and_is_not_a_sample(tmp_path):
    seed = load_seed(DIRECT_SEED)
    out = tmp_path / seed.seed_id
    rec = dbmod.Recorder(dbmod.connect(tmp_path / "vexds.db"), tmp_path)
    run_id = rec.start_run(seed, synth_model="m", synth_backend=None)
    pid = run._refuse_variant(rec, run_id, out, seed=seed, obf_id="rename_locals",
                              parent_name="mut-cnp", source="import yaml as y\n",
                              reason="not runnable", detail="boom", verdict=_verdict(False),
                              poc_py=None, expect_affected=False,
                              justification=VexJustification.component_not_present)
    pdir = out / "D_rej" / "mut-cnp.obf-rename_locals"
    assert (pdir / "code" / "app.py").read_text() == "import yaml as y\n"
    assert json.loads((pdir / "rejection.json").read_text()) == {
        "rej_kind": "obf_refused", "rej_cause": "not_runnable", "rej_blamed": None,
        "rej_reused": False, "detail": "not runnable: boom"}
    assert not (pdir / "sample.json").exists() and not (out / "refused").exists()
    row = dbmod.get_program(rec.conn, pid)
    assert (row["store"], row["step"], row["justification"], row["rej_kind"], row["rej_cause"]) == \
        ("D_rej", "obfuscate", "component_not_present", "obf_refused", "not_runnable")
    assert rec.conn.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0] == 1
    assert rec.conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 0
    # A refusal that made no code produced no program: nothing is recorded (rule 3).
    assert run._refuse_variant(rec, run_id, out, seed=seed, obf_id="alias_imports",
                               parent_name="synth", source=None, reason="rename-back: x",
                               poc_py=None, expect_affected=True) is None
    assert not (out / "D_rej" / "synth.obf-alias_imports").exists()


# ---- vexds migrate-stores -----------------------------------------------------------

def _old_dataset(root: Path) -> Path:
    """A small dataset in the layout before the stores: a built seed (parent, an
    admitted and a rejected mutant, an admitted and a rejected variant, a rejected
    attempt blamed on the app, a refused rewrite and an infrastructure error in
    metrics.json) and a seed SYNTH never admitted (no seed.json, a rejected attempt and
    one whose verify errored)."""
    seed = load_seed(DIRECT_SEED)
    sd = root / seed.seed_id
    progstore.write_shared(sd, seed, poc_py="print('poc')\n")
    conn = dbmod.connect(root / "vexds.db")
    rec = dbmod.Recorder(conn, root)
    run_id = rec.start_run(seed, synth_model="m", synth_backend=None)
    cnp = VexJustification.component_not_present

    def prog(step, lineage, admitted, *, parent=None, transform=None, held_out=False):
        expect = step == "synth" or (step == "obfuscate" and lineage.startswith("synth."))
        just = None if expect else cnp
        pid = rec.record_program(run_id, step, seed=seed, source=f"# {lineage}\n",
                                 program_dir=sd / lineage, poc_py="p", expect_affected=expect,
                                 justification=just, parent_program_id=parent, transform=transform)
        vid = rec.record_verdict(pid, expect_affected=expect, breakdown=_verdict(admitted))
        sid = f"s-{lineage}"
        (sd / lineage / "sample.json").write_text(json.dumps({"sample_id": sid}))
        status = (VexStatus.affected if expect else VexStatus.not_affected) if admitted \
            else VexStatus.under_investigation
        rec.record_sample(sid, program_id=pid, verdict_id=vid, status=status,
                          justification=just if admitted else None, held_out=held_out,
                          json_path=sd / lineage / "sample.json")
        return pid

    synth = prog("synth", "synth", True)
    mut = prog("mutate", "mut-cnp", True, parent=synth, transform="cnp")
    prog("mutate", "mut-vcca", False, parent=synth, transform="vcca")
    prog("obfuscate", "synth.obf-alias_imports", True, parent=synth, transform="alias_imports",
         held_out=True)
    prog("obfuscate", "mut-cnp.obf-alias_imports", False, parent=mut, transform="alias_imports",
         held_out=True)
    conn.execute("UPDATE programs SET store = NULL")
    conn.commit()
    conn.close()
    _attempt(sd / "rejected" / "attempt-0", dbmod.verdict_summary(_verdict(False)))
    (sd / "metrics.json").write_text(json.dumps({
        "synth": {"attempts": [{"attempt": 0, "admitted": False, "blame": "app"},
                               {"attempt": 1, "admitted": True}]},
        "obfuscations": [
        {"parent": "s-mut-cnp", "obfuscator": "rename_locals", "refused": "rename-back: x"},
        {"parent": "s-synth", "obfuscator": "rename_locals", "refused": "infrastructure error"}]}))
    failed = root / "failed-seed"
    _attempt(failed / "rejected" / "attempt-0", dbmod.verdict_summary(_verdict(False)))
    _attempt(failed / "rejected" / "attempt-1", None, "timeout")
    (failed / "metrics.json").write_text(json.dumps({"synth": {"admitted": False}}))
    return sd


KINDS = {"synth_rejected": 2, "mut_rejected": 1, "obf_rejected": 1, "obf_refused": 1}


def test_migrate_moves_every_candidate_to_its_store(tmp_path):
    old = tmp_path / "old"
    sd = _old_dataset(old)
    counts = migrate(old, tmp_path / "new")
    assert counts == {"D": 2, "D_obf": 1, "D_rej": 5, "by_kind": KINDS, "infra_dropped": 1}
    new = tmp_path / "new" / sd.name
    assert {p.relative_to(new).as_posix() for p in new.glob("*/*")
            if p.is_dir() and p.parent.name in progstore.STORES} == {
        "D/synth", "D/mut-cnp", "D_obf/synth.obf-alias_imports",
        "D_rej/mut-vcca", "D_rej/mut-cnp.obf-alias_imports", "D_rej/synth.attempt-0",
        "D_rej/mut-cnp.obf-rename_locals"}
    assert not (new / "rejected").exists() and not (new / "refused").exists()
    # Every D_rej folder has its rejection.json, the same as its row.
    conn = dbmod.connect(tmp_path / "new" / "vexds.db")
    rows = {r["repo_path"]: r for r in conn.execute("SELECT * FROM programs")}
    for d in (tmp_path / "new").glob("*/D_rej/*"):
        row = rows[d.relative_to(tmp_path / "new").as_posix()]
        assert rejection.read(d) == {k: row[k] for k in dbmod.REJ_COLUMNS}
    assert json.loads((new / "D_rej" / "mut-cnp.obf-rename_locals" / "rejection.json").read_text()) \
        == {"rej_kind": "obf_refused", "rej_cause": "reversal_failed", "rej_blamed": None,
            "rej_reused": False, "detail": "rename-back: x"}
    assert not list((new / "D_rej" / "mut-cnp.obf-rename_locals").glob("code"))   # reason only
    assert {k: tuple(rows[f"{sd.name}/D_rej/{k}"][c] for c in dbmod.REJ_COLUMNS) for k in
            ("mut-vcca", "mut-cnp.obf-alias_imports", "synth.attempt-0")} == {
        "mut-vcca": ("mut_rejected", "v_dyn", None, 0),
        "mut-cnp.obf-alias_imports": ("obf_rejected", "v_dyn", None, 0),
        "synth.attempt-0": ("synth_rejected", "x_a:Pass_eps", "consumer", 0)}   # metrics.json's blame
    assert all(rows[p]["rej_kind"] is None for p in rows if "/D_rej/" not in p)
    refused = rows[f"{sd.name}/D_rej/mut-cnp.obf-rename_locals"]
    assert refused["parent_program_id"] == rows[f"{sd.name}/D/mut-cnp"]["program_id"]
    assert refused["justification"] == "component_not_present"
    (jp,) = conn.execute("SELECT json_path FROM samples WHERE sample_id = 's-mut-vcca'").fetchone()
    assert jp == str(new / "D_rej" / "mut-vcca" / "sample.json")
    # The seed SYNTH never admitted: a run closed as rejected, with its rejected attempt;
    # the one whose verify errored is left out (rule 3).
    failed = conn.execute("SELECT run_id, status FROM runs WHERE seed_id = 'failed-seed'").fetchall()
    assert [r["status"] for r in failed] == ["rejected"]
    assert conn.execute("SELECT COUNT(*) FROM programs WHERE run_id = ?",
                        (failed[0]["run_id"],)).fetchone()[0] == 1
    assert sorted(p.name for p in (tmp_path / "new" / "failed-seed" / "D_rej").iterdir()) == \
        ["synth.attempt-0"]
    # OLD is left as it was.
    assert (sd / "mut-vcca").is_dir() and (sd / "rejected" / "attempt-0").is_dir()
    assert sorted(p.name for p in old.glob("vexds.db*")) == ["vexds.db"]     # no -wal/-shm made
    assert sqlite3.connect(old / "vexds.db").execute(
        "SELECT COUNT(*) FROM programs WHERE store IS NOT NULL").fetchone()[0] == 0


def test_migrate_refuses_a_non_empty_out_and_a_store_dataset_without_attempts(tmp_path):
    old = tmp_path / "old"
    _old_dataset(old)
    migrate(old, tmp_path / "new")
    with pytest.raises(SystemExit, match="already in the store layout"):
        migrate(tmp_path / "new", tmp_path / "again")
    with pytest.raises(SystemExit, match="not empty"):
        migrate(old, tmp_path / "new")
    with pytest.raises(SystemExit, match="is inside"):              # would write into OLD
        migrate(old, old / "out")


def _tree_modes(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): (os.lstat(p).st_mode, os.lstat(p).st_size)
            for p in [root, *root.rglob("*")]}


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores the read-only modes")
def test_migrate_reads_a_read_only_old_and_writes_a_writable_new(tmp_path):
    """#169 review point 2: an extracted archive with `dr-x` folders and `r--` files.
    NEW is writable (the DB opens, folders move), OLD is unchanged."""
    old = tmp_path / "old"
    _old_dataset(old)
    for p in sorted(old.rglob("*"), reverse=True):
        os.chmod(p, 0o555 if p.is_dir() else 0o444)
    os.chmod(old, 0o555)
    before = _tree_modes(old)
    try:
        counts = migrate(old, tmp_path / "new")
        assert counts["by_kind"] == KINDS
        new = tmp_path / "new"
        assert all(os.stat(p).st_mode & 0o200 for p in [new, *new.rglob("*")] if not p.is_symlink())
        assert _tree_modes(old) == before
    finally:
        for p in [old, *old.rglob("*")]:
            os.chmod(p, 0o755 if p.is_dir() else 0o644)


def test_a_failed_migration_removes_its_partial_new_and_says_so(tmp_path, monkeypatch):
    """A migration that fails after the copy leaves no partial NEW behind (a rerun would
    refuse it as not empty); an empty NEW that existed before is kept, emptied."""
    from vexds.store import migrate_stores
    old = tmp_path / "old"
    _old_dataset(old)

    def boom(conn, new):
        raise sqlite3.OperationalError("unable to open database file")
    monkeypatch.setattr(migrate_stores, "_store_programs", boom)
    with pytest.raises(SystemExit, match=r"OperationalError: unable to open.*\n.*partial .*new.* was removed"):
        migrate(old, tmp_path / "new")
    assert not (tmp_path / "new").exists()
    (tmp_path / "empty").mkdir()
    with pytest.raises(SystemExit, match="was removed"):
        migrate(old, tmp_path / "empty")
    assert (tmp_path / "empty").is_dir() and not any((tmp_path / "empty").iterdir())
    monkeypatch.undo()
    assert migrate(old, tmp_path / "new")["by_kind"] == KINDS       # a rerun then works


def test_a_store_dataset_built_with_reuse_gets_its_attempts_from_the_freeze(tmp_path):
    """A --reuse-app build on the current code is in stores already but made no
    attempts: --attempts-from adds them, programs stay where they are."""
    old = tmp_path / "old"
    sd = _old_dataset(old)
    shutil.rmtree(sd / "rejected")
    shutil.rmtree(old / "failed-seed")
    migrate(old, tmp_path / "built")                          # stands for the store-layout build
    freeze = tmp_path / "freeze"
    _attempt(freeze / sd.name / "rejected" / "attempt-0", dbmod.verdict_summary(_verdict(False)))
    counts = migrate(tmp_path / "built", tmp_path / "new", freeze)
    # The refused rewrite is not imported a second time from metrics.json.
    assert counts == {"D": 2, "D_obf": 1, "D_rej": 4, "infra_dropped": 0,
                      "by_kind": {**KINDS, "synth_rejected": 1}}
    assert (tmp_path / "new" / sd.name / "D_rej" / "synth.attempt-0" / "origin.json").is_file()
    # The samples point into NEW, not into the store-layout build they were copied from.
    paths = [p for (p,) in sqlite3.connect(tmp_path / "new" / "vexds.db").execute(
        "SELECT json_path FROM samples")]
    assert paths and all(Path(p).is_relative_to(tmp_path / "new") and Path(p).is_file()
                         for p in paths)


def test_attempts_from_a_freeze_fill_a_rebuild_that_reused_its_apps(tmp_path):
    old = tmp_path / "old"
    sd = _old_dataset(old)
    freeze = tmp_path / "freeze"
    _attempt(freeze / "failed-seed" / "rejected" / "attempt-0", dbmod.verdict_summary(_verdict(False)))
    with pytest.raises(SystemExit, match="both here and in"):        # failed-seed has its own
        migrate(old, tmp_path / "new1", freeze)
    assert not (tmp_path / "new1").exists()                          # the partial copy is removed
    shutil.rmtree(old / "failed-seed")
    shutil.rmtree(sd / "rejected")
    _attempt(freeze / sd.name / "rejected" / "attempt-3", dbmod.verdict_summary(_verdict(False)))
    (freeze / "failed-seed" / "metrics.json").write_text("{}")    # SYNTH never admitted it
    _attempt(freeze / "rebuilt-elsewhere" / "rejected" / "attempt-0", None, "x")
    (freeze / "rebuilt-elsewhere" / "metrics.json").write_text("{}")
    assert migrate(old, tmp_path / "plain", freeze)["D_rej"] == 4    # no --add-unbuilt
    counts = migrate(old, tmp_path / "new2", freeze, add_unbuilt=True,
                     skip=("rebuilt-*",))
    # 2 rejected programs + 1 refused + 1 copied attempt + the attempt of the seed only FREEZE has
    assert counts["D_rej"] == 5
    copied = tmp_path / "new2" / sd.name / "D_rej" / "synth.attempt-3"
    # relative to the attempt's folder: no host path in the dataset (2026-12-03, M7)
    rel = json.loads((copied / "origin.json").read_text())["copied_from"]
    assert not Path(rel).is_absolute()
    assert copied_from(copied).resolve() == (freeze / sd.name / "rejected" / "attempt-3").resolve()
    failed = tmp_path / "new2" / "failed-seed"
    assert sorted(p.name for p in failed.iterdir()) == ["D_rej"]      # no metrics.json
    assert (failed / "D_rej" / "synth.attempt-0" / "origin.json").is_file()
    assert not (tmp_path / "new2" / "rebuilt-elsewhere").exists()
    # NEW can itself be a later --attempts-from: its D_rej-only seed is still a seed.
    assert failed in _seed_dirs(tmp_path / "new2")


def test_migrate_copies_symlinks_as_links_and_skips_pipes(tmp_path):
    """A NAT run's container rootfs inside a dataset links to absolute host paths and
    holds pipes: the copy must neither follow the links nor block on a pipe."""
    old = tmp_path / "old"
    _old_dataset(old)
    rootfs = old / "nat3_runs" / "run" / "rootfs"
    rootfs.mkdir(parents=True)
    outside = tmp_path / "host"
    (outside / "big").mkdir(parents=True)
    (rootfs / "lib").symlink_to(outside)
    os.mkfifo(rootfs / "initctl")
    migrate(old, tmp_path / "new")
    copied = tmp_path / "new" / "nat3_runs" / "run" / "rootfs"
    assert (copied / "lib").is_symlink() and os.readlink(copied / "lib") == str(outside)
    assert not (copied / "initctl").exists()


def test_migrate_types_attempts_from_the_build_that_made_them(tmp_path):
    """An attempt's cause and blame come from the metrics.json of the build it was copied
    from: the fixed run on the admitted attempt, a reused parent the gate rejected
    (its failed check, rej_reused; Jawed dropped `reuse_gate`), else its verdict and `blame`. One whose verify
    errored is left out and counted."""
    old = tmp_path / "old"
    sd = _old_dataset(old)
    shutil.rmtree(sd / "rejected")
    shutil.rmtree(old / "failed-seed")
    freeze = tmp_path / "freeze"
    fs = freeze / sd.name / "rejected"
    _attempt(fs / "attempt-0", dbmod.verdict_summary(_verdict(False)))
    _attempt(fs / "attempt-1", None, "verify: RuntimeError: docker")
    _attempt(fs / "attempt-2", dbmod.verdict_summary(_verdict(True)))
    (freeze / sd.name / "metrics.json").write_text(json.dumps({"synth": {
        "rejected_by": "fixed_run", "attempts": [
            {"attempt": 0, "admitted": False, "blame": "poc"},
            {"attempt": 1, "admitted": False, "error": "verify: RuntimeError: docker"},
            {"attempt": 2, "admitted": True}]}}))
    _attempt(freeze / "reused" / "rejected" / "attempt-0", _summary(stat=False, dyn=True))
    (freeze / "reused" / "metrics.json").write_text(json.dumps({"synth": {"attempts": [
        {"attempt": 0, "admitted": False, "reused_from": "freeze/reused/synth/code"}]}}))
    # a reused parent the gate admitted and the fixed run then rejected
    _attempt(freeze / "reused-fixed" / "rejected" / "attempt-0", _summary(dyn=True))
    (freeze / "reused-fixed" / "metrics.json").write_text(json.dumps({"synth": {
        "rejected_by": "fixed_run", "attempts": [
            {"attempt": 0, "admitted": True, "reused_from": "freeze/reused-fixed/synth/code"}]}}))
    counts = migrate(old, tmp_path / "new", freeze, add_unbuilt=True)
    assert counts["infra_dropped"] == 1
    new = tmp_path / "new"
    assert sorted(p.name for p in (new / sd.name / "D_rej").glob("synth.*")) == \
        ["synth.attempt-0", "synth.attempt-2"]
    assert rejection.read(new / sd.name / "D_rej" / "synth.attempt-0") == \
        {"rej_kind": "synth_rejected", "rej_cause": "x_a:Pass_eps", "rej_blamed": "poc", "rej_reused": False}
    # The fixed run blames the seed (#169 review: it was left NULL).
    assert rejection.read(new / sd.name / "D_rej" / "synth.attempt-2") == \
        {"rej_kind": "synth_rejected", "rej_cause": "fixed_run", "rej_blamed": "seed", "rej_reused": False}
    reused = json.loads((new / "reused" / "D_rej" / "synth.attempt-0" / "rejection.json").read_text())
    assert (reused["rej_cause"], reused["rej_reused"], "detail" in reused) == ("v_stat", True, False)
    assert reused["rej_blamed"] == "consumer"         # no blame in its metrics: its cause's
    assert rejection.read(new / "reused-fixed" / "D_rej" / "synth.attempt-0") == \
        {"rej_kind": "synth_rejected", "rej_cause": "fixed_run", "rej_blamed": "seed", "rej_reused": True}
    rows = set(sqlite3.connect(new / "vexds.db").execute(
        "SELECT repo_path, rej_cause, rej_blamed, rej_reused FROM programs WHERE rej_kind = 'synth_rejected'"))
    for path, cause, blamed, reused_ in rows:       # every row as its rejection.json
        assert rejection.read(new / path) == {"rej_kind": "synth_rejected", "rej_cause": cause,
                                              "rej_blamed": blamed, "rej_reused": bool(reused_)}
    assert {r[1:] for r in rows} == {("x_a:Pass_eps", "poc", 0), ("fixed_run", "seed", 0),
                                     ("v_stat", "consumer", 1), ("fixed_run", "seed", 1)}


def test_migrating_again_fills_the_blame_a_typed_dataset_left_out(tmp_path):
    """A store dataset typed before #169's review fix (the fixed run and a reused parent
    with rej_blamed NULL, a fixed-run parent with rej_reused 0): migrating it again fills
    them from the build that made each attempt (origin.json for one copied from a
    freeze, the seed's own metrics.json otherwise), and nothing else changes."""
    old = tmp_path / "old"
    sd = _old_dataset(old)
    shutil.rmtree(old / "failed-seed")
    freeze = tmp_path / "freeze"
    _attempt(freeze / sd.name / "rejected" / "attempt-3", _summary(dyn=True))
    (freeze / sd.name / "metrics.json").write_text(json.dumps({"synth": {
        "rejected_by": "fixed_run", "attempts": [{"attempt": 3, "admitted": True}]}}))
    shutil.rmtree(sd / "rejected")
    migrate(old, tmp_path / "typed", freeze)
    typed = tmp_path / "typed"
    own = typed / sd.name / "D_rej" / "synth.attempt-0"           # the rebuild's reused parent
    _attempt(own, _summary(stat=False, dyn=True))
    rejection.write(own, rejection.record("synth_rejected", "v_stat", None, True))
    metrics = json.loads((typed / sd.name / "metrics.json").read_text())
    metrics["synth"]["attempts"] = [{"attempt": 0, "admitted": False, "reused_from": "x/synth/code"}]
    (typed / sd.name / "metrics.json").write_text(json.dumps(metrics))
    conn = dbmod.connect(typed / "vexds.db")
    dbmod.Recorder(conn, typed).record_attempts(
        conn.execute("SELECT run_id FROM runs").fetchone()[0], load_seed(DIRECT_SEED), typed / sd.name)
    copied = typed / sd.name / "D_rej" / "synth.attempt-3"
    rejection.write(copied, rejection.record("synth_rejected", "fixed_run", None, False))   # as before
    conn.execute("UPDATE programs SET rej_blamed = NULL WHERE transform IN ('attempt-0', 'attempt-3')")
    conn.commit()
    before = {r[0]: r[1:] for r in conn.execute(
        "SELECT repo_path, rej_kind, rej_cause, rej_blamed, rej_reused FROM programs WHERE store = 'D_rej'")}
    conn.close()
    migrate(typed, tmp_path / "again")                # typed: no --attempts-from needed
    again = tmp_path / "again"
    after = {r[0]: r[1:] for r in sqlite3.connect(again / "vexds.db").execute(
        "SELECT repo_path, rej_kind, rej_cause, rej_blamed, rej_reused FROM programs WHERE store = 'D_rej'")}
    changed = {k: (before[k], after[k]) for k in before if before[k] != after[k]}
    assert changed == {
        f"{sd.name}/D_rej/synth.attempt-0": (("synth_rejected", "v_stat", None, 1),
                                             ("synth_rejected", "v_stat", "consumer", 1)),
        f"{sd.name}/D_rej/synth.attempt-3": (("synth_rejected", "fixed_run", None, 0),
                                             ("synth_rejected", "fixed_run", "seed", 0))}
    for path, (kind, cause, blamed, reused) in after.items():
        assert rejection.read(again / path) == {"rej_kind": kind, "rej_cause": cause,
                                                "rej_blamed": blamed, "rej_reused": bool(reused)}
    with pytest.raises(SystemExit, match="already in the store layout"):   # nothing left to fill
        migrate(again, tmp_path / "third")


def test_migrate_types_a_store_dataset_written_before_the_rejection_kinds(tmp_path):
    """A dataset migrated by this branch before 2026-11-26: refused rewrites in a
    `refused/` store with reason.json, D_rej rows without rej_kind. Migrating it again
    (no --attempts-from needed) moves them into D_rej and types every row; report rq1
    stops on it until then."""
    from vexds.evaluate.metrics import rq1
    old = tmp_path / "old"
    sd = _old_dataset(old)
    migrate(old, tmp_path / "typed")
    legacy = tmp_path / "legacy"
    shutil.copytree(tmp_path / "typed", legacy)
    lin = "mut-cnp.obf-rename_locals"
    (legacy / sd.name / "refused").mkdir()
    (legacy / sd.name / "D_rej" / lin).rename(legacy / sd.name / "refused" / lin)
    (legacy / sd.name / "refused" / lin / "rejection.json").unlink()
    (legacy / sd.name / "refused" / lin / "reason.json").write_text(json.dumps({"refused": "rename-back: x"}))
    for d in (legacy).glob("*/D_rej/*"):
        (d / "rejection.json").unlink()
    conn = sqlite3.connect(legacy / "vexds.db")
    conn.execute("UPDATE programs SET store = 'refused', repo_path = ? WHERE repo_path = ?",
                 (f"{sd.name}/refused/{lin}", f"{sd.name}/D_rej/{lin}"))
    conn.execute("UPDATE programs SET rej_kind = NULL, rej_cause = NULL, rej_blamed = NULL")
    conn.commit()
    conn.close()
    with pytest.raises(SystemExit, match="migrate-stores"):
        rq1.store_counts(legacy)
    counts = migrate(legacy, tmp_path / "again")
    assert (counts["D_rej"], counts["by_kind"]) == (5, KINDS)
    again = tmp_path / "again" / sd.name
    assert not (again / "refused").exists()
    assert rejection.read(again / "D_rej" / lin)["rej_cause"] == "reversal_failed"
    assert rejection.read(again / "D_rej" / "mut-vcca") == rejection.read(
        tmp_path / "typed" / sd.name / "D_rej" / "mut-vcca")
    assert rq1.store_counts(tmp_path / "again")["D_rej_by_kind"] == KINDS


# ---- vexds run (cli) follows the same rules ---------------------------------------------

def test_vexds_run_types_its_rejected_and_refused_twins(tmp_path, monkeypatch):
    """A twin V rejects goes to D_rej as obf_rejected, one whose app did not run as
    obf_refused, each with its rejection.json, without a DB too."""
    from types import SimpleNamespace
    from vexds import cli
    seed = load_seed(DIRECT_SEED)
    dead = _verdict(False)
    dead.v_dyn = fake_v_dyn(ok=False, failed=[("x_a", "Pass_recv")], x_a=run_obs("x_a", started=False))
    queue = [_verdict(False), dead]
    monkeypatch.setattr(cli, "supported_obfuscators", lambda: ["alias_imports", "rename_locals"])
    monkeypatch.setattr(cli, "apply_obfuscator", lambda src, oid, **kw: SimpleNamespace(
        new_source=src + f"# {oid}\n", obfuscator_id=oid, description="d"))
    monkeypatch.setattr(cli, "verify", lambda *a, **kw: queue.pop(0))
    synth = SimpleNamespace(provenance=lambda: {"app": {"prompt_id": "staged", "model": None}},
                            poc_py=None)
    cli._emit_obfuscations(seed=seed, sandbox=None, parent_sample_id="parent-id",
                           program_source="import yaml\n", poc_py=None,
                           status=VexStatus.affected, justification=None, synth=synth,
                           out_dir=tmp_path)
    rej = tmp_path / "D_rej"
    assert rejection.read(rej / "synth.obf-alias_imports") == \
        {"rej_kind": "obf_rejected", "rej_cause": "v_dyn", "rej_blamed": None, "rej_reused": False}
    assert (rej / "synth.obf-alias_imports" / "sample.json").is_file()
    assert rejection.read(rej / "synth.obf-rename_locals")["rej_kind"] == "obf_refused"
    assert not (rej / "synth.obf-rename_locals" / "sample.json").exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["D_rej"]


@pytest.mark.parametrize("case, store, record", [
    # V rejects it: no call to the sink, blamed on the app
    ("v_spec", "D_rej", ("synth_rejected", "v_spec", "consumer", 0)),
    # V admits it, the fixed run (--fixed-run) shows the effect: recorded only (#186), admitted
    ("fixed_run", "D", (None, None, None, None)),
    ("admitted", "D", (None, None, None, None)),
])
def test_vexds_run_archives_its_parent_with_the_record_of_its_store(tmp_path, monkeypatch,
                                                                   case, store, record):
    """`vexds run`'s parent: in D_rej/synth/ with its rejection record (row and
    rejection.json) when V rejects it, in D/synth/ with none when admitted, whatever the
    fixed run read (#186). Model, verifier and fixed run are stubbed: no Docker, no LLM."""
    from types import SimpleNamespace
    from vexds import cli
    from vexds.build.synth import SynthResult, TargetProvenance
    seed = load_seed(DIRECT_SEED)
    verdict = _verdict(case != "v_spec")
    if case == "v_spec":
        verdict.v_spec.ok = False
    monkeypatch.setattr(cli, "synthesize", lambda seed, target, given=None, **_: (
        SynthResult(app_files={"app.py": "import yaml\n"},
                    per_target={"app": TargetProvenance("p", "m", "b", 1, 1)}) if target == "app"
        else SynthResult(poc_py="print('poc')\n", per_target={"poc": TargetProvenance("p", "m", "b", 1, 1)})))
    monkeypatch.setattr(cli, "verify", lambda *a, **kw: verdict)
    from vexds.verify import gate
    fires = {"state": "fires", "reason": None, "fixed_version": "6.0.1", "eff": True, "harmless_ok": True}
    monkeypatch.setattr(cli, "fixed_run", lambda *a, **kw: fires)
    recorded = []
    monkeypatch.setattr(cli, "record_fixed_reading",
                        lambda v, r: recorded.append(r) or gate.record_fixed_reading(v, r))
    monkeypatch.setattr(cli, "_emit_obfuscations", lambda **kw: None)
    monkeypatch.setattr(cli, "vcnp_installed", lambda *a: {"site": ""})

    def no_mutation(*a, **kw):
        raise ValueError("not built in this test")
    monkeypatch.setattr(cli, "apply_mutation", no_mutation)
    (tmp_path / "work").mkdir()
    rec = dbmod.Recorder(dbmod.connect(tmp_path / "out" / "vexds.db"), tmp_path / "out")
    try:
        cli._run_pipeline(seed, SimpleNamespace(workdir=tmp_path / "work"), tmp_path / "out", rec,
                          fixed_run_on=case == "fixed_run")
    except SystemExit as exc:                       # a rejected parent exits 1
        assert case == "v_spec" and exc.code == 1
    assert recorded == ([fires] if case == "fixed_run" else [])       # off by default
    pdir = tmp_path / "out" / seed.seed_id / store / "synth"
    assert (pdir / "code" / "app.py").read_text() == "import yaml\n"
    assert (pdir / "sample.json").is_file()
    (row,) = rec.conn.execute("SELECT store, step, rej_kind, rej_cause, rej_blamed, rej_reused "
                              "FROM programs WHERE step = 'synth'").fetchall()
    assert (row["store"], tuple(row)[2:]) == (store, record)
    found = rejection.read(pdir)
    assert (tuple(found.values()) if found else (None, None, None, None)) == record


def test_a_reused_parent_has_the_cause_of_its_failed_check_and_rej_reused(tmp_path):
    """Jawed, 2026-11-26: no `reuse_gate` cause. A --reuse-app parent the gate rejects
    gets the check that failed, as in a fresh run (snorkel-T: v_stat), and rej_reused 1;
    a fresh attempt rej_reused 0."""
    seed = load_seed(DIRECT_SEED)
    seed_dir = tmp_path / seed.seed_id
    progstore.write_rejected(seed_dir, 0, files={"app.py": "a\n"},
                             verdict=_summary(stat=False, dyn=True), reused=True)
    progstore.write_rejected(seed_dir, 1, files={"app.py": "b\n"}, verdict=_summary(spec=False))
    stored = json.loads((seed_dir / "D_rej" / "synth.attempt-0" / "rejection.json").read_text())
    assert stored == {"rej_kind": "synth_rejected", "rej_cause": "v_stat", "rej_blamed": None,
                      "rej_reused": True}
    rec = dbmod.Recorder(dbmod.connect(tmp_path / "vexds.db"), tmp_path)
    rec.record_attempts(rec.start_run(seed, synth_model="m", synth_backend=None), seed, seed_dir)
    assert [tuple(r) for r in rec.conn.execute(
        "SELECT rej_cause, rej_reused FROM programs ORDER BY transform")] == [("v_stat", 1), ("v_spec", 0)]
    assert not hasattr(rejection, "REUSE_GATE")


def test_migrate_retypes_a_dataset_typed_with_reuse_gate(tmp_path):
    """A dataset typed before 2026-11-26 has `reuse_gate` causes (the check in `detail`)
    and no rej_reused: migrating it again gives the failed check (from verdict.json, else
    from the detail) and rej_reused 1, and every other D_rej row rej_reused 0."""
    old = tmp_path / "old"
    sd = _old_dataset(old)
    migrate(old, tmp_path / "typed")
    typed = tmp_path / "typed"
    rej_dir = typed / sd.name / "D_rej"
    # attempt-0's verdict names no check: the detail gives it
    for n, verdict, detail in ((5, _summary(stat=False, dyn=True), "v_stat"), (6, _verdict_dict(), "x_a:Pass_eps")):
        d = rej_dir / f"synth.attempt-{n}"
        _attempt(d, verdict)
        (d / "rejection.json").write_text(json.dumps({
            "rej_kind": "synth_rejected", "rej_cause": "reuse_gate", "rej_blamed": None, "detail": detail}))
    for d in typed.glob("*/D_rej/*"):                     # written before rej_reused
        stored = json.loads((d / "rejection.json").read_text())
        stored.pop("rej_reused", None)
        (d / "rejection.json").write_text(json.dumps(stored))
    conn = dbmod.connect(typed / "vexds.db")
    rec = dbmod.Recorder(conn, typed)
    rec.record_attempts(conn.execute("SELECT run_id FROM runs").fetchone()[0], load_seed(DIRECT_SEED),
                        typed / sd.name)
    conn.execute("UPDATE programs SET rej_cause = 'reuse_gate' WHERE transform IN ('attempt-5', 'attempt-6')")
    conn.execute("UPDATE programs SET rej_reused = NULL")
    conn.commit()
    conn.close()
    migrate(typed, tmp_path / "again")
    rows = {r[0].rsplit("/", 1)[1]: r[1:] for r in sqlite3.connect(tmp_path / "again" / "vexds.db").execute(
        "SELECT repo_path, rej_cause, rej_reused, rej_blamed FROM programs WHERE store = 'D_rej'")}
    # A reused parent with no blame of its own takes its cause's (#169 review fix).
    assert rows["synth.attempt-5"] == ("v_stat", 1, "consumer")
    assert rows["synth.attempt-6"] == ("x_a:Pass_eps", 1, "poc")
    assert all(r[1] == 0 for k, r in rows.items() if k not in ("synth.attempt-5", "synth.attempt-6"))
    again = tmp_path / "again" / sd.name / "D_rej"
    assert json.loads((again / "synth.attempt-5" / "rejection.json").read_text()) == {
        "rej_kind": "synth_rejected", "rej_cause": "v_stat", "rej_blamed": "consumer", "rej_reused": True}
    # A detail that was more than the check name is kept.
    assert json.loads((again / "mut-cnp.obf-rename_locals" / "rejection.json").read_text())["detail"] == \
        "rename-back: x"


def _verdict_dict():
    """A stored verdict whose failed check cannot be named (V_dyn failed, no cause stored)."""
    return _summary(dyn=False)


# ---- readers of #151 and #165 on the store layout -------------------------------------

def test_report_rejections_reads_the_attempts_of_a_migrated_dataset(tmp_path):
    """#169 review point 4: `report rejections` finds the attempts in D_rej, an attempt
    copied with --attempts-from read with the metrics.json of the build that made it
    (blame, consistency), and an attempt-only seed (--add-unbuilt) too; an infra-error
    attempt, left out of D_rej, is not reported as missing."""
    from vexds.evaluate.metrics import rejections as rj
    old = tmp_path / "old"
    sd = _old_dataset(old)
    shutil.rmtree(old / "failed-seed")
    shutil.rmtree(sd / "rejected")
    freeze = tmp_path / "freeze"
    fs = freeze / sd.name / "rejected"
    _attempt(fs / "attempt-0", dbmod.verdict_summary(_verdict(False)))
    _attempt(fs / "attempt-1", None, "verify: RuntimeError: docker")
    (freeze / sd.name / "metrics.json").write_text(json.dumps({"seed_id": sd.name, "synth": {
        "admitted": True, "attempts": [
            {"attempt": 0, "admitted": False, "blame": "poc"},
            {"attempt": 1, "admitted": False, "error": "verify: RuntimeError: docker"},
            {"attempt": 2, "admitted": True}]}}))
    _attempt(freeze / "unbuilt" / "rejected" / "attempt-0", dbmod.verdict_summary(_verdict(False)))
    (freeze / "unbuilt" / "metrics.json").write_text(json.dumps({"seed_id": "unbuilt", "synth": {
        "admitted": False, "attempts": [{"attempt": 0, "admitted": False, "blame": "app"}]}}))
    migrate(old, tmp_path / "new", freeze, add_unbuilt=True)
    seeds = {s["seed_id"]: s for s in rj.load([("synthetic-direct", tmp_path / "new", False)], {})}
    assert [(a["attempt"], a["blame"]) for a in seeds[sd.name]["attempts"]] == [(0, "poc")]
    assert [(a["attempt"], a["blame"]) for a in seeds["unbuilt"]["attempts"]] == [(0, "app")]
    assert seeds[sd.name]["synth_from"] == str(freeze)
    assert rj.consistency(list(seeds.values())) == []
    # the old layout, read with --synth-from, gives the same attempts
    old_seeds = {s["seed_id"]: s for s in rj.load([("synthetic-direct", old, False)], {},
                                                     sources=rj.synth_sources([freeze]))}
    assert [a["attempt"] for a in old_seeds[sd.name]["attempts"]] == [0, 1]   # the infra error too


def test_dataset_merge_keeps_the_stores_and_rejection_records(tmp_path):
    """`vexds dataset merge` (#165) of two store-layout datasets: every program keeps its
    store and rejection record, every folder is where its repo_path says."""
    from vexds.store import merge as mergemod
    for name in ("a", "b"):
        _old_dataset(tmp_path / f"old-{name}")
        migrate(tmp_path / f"old-{name}", tmp_path / name)
    sd = load_seed(DIRECT_SEED).seed_id
    mergemod.merge([tmp_path / "a", tmp_path / "b"], tmp_path / "all", ["a:failed-seed", f"b:{sd}"])

    def rows(ds):
        return sorted(tuple(r) for r in sqlite3.connect(ds / "vexds.db").execute(
            "SELECT repo_path, store, rej_kind, rej_cause, rej_blamed, rej_reused FROM programs"))
    want = [r for r in rows(tmp_path / "a") if not r[0].startswith("failed-seed/")] + \
        [r for r in rows(tmp_path / "b") if r[0].startswith("failed-seed/")]
    assert rows(tmp_path / "all") == sorted(want)
    for path, store, kind, *_ in want:
        if (tmp_path / "a" / path).exists() or (tmp_path / "b" / path).exists():
            assert (tmp_path / "all" / path).exists(), path
        assert rejection.read(tmp_path / "all" / path) == (rejection.read(tmp_path / "a" / path)
                                                           or rejection.read(tmp_path / "b" / path))
