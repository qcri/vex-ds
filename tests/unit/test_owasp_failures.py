"""vexds report owasp-failures (vexds.evaluate.metrics.owasp_failures) on hand-made runs.

Fixture: tests/fixtures/owasp-failures/{released,fixes}/<part>/ (seed.json per seed; agent_runs/owasp-gen/<sample>/ with
owasp.log, io/out.vex.json, io/sbom.json, work/app.py), verdicts.json (the generator_verdicts rows the test puts into
a vexds.db per version and part) and aliases.json. One run per cause detector (see make-up below), the same eight
samples in both versions, plus a CNP-form row and an unadmitted row that are not scored.

  sample      released                                          fixes
  s-yaml      name defect (pyyaml searched, yaml imported)      the fixed search finds 'yaml'
  s-foo-na    not_affected called affected, the name found      same
  s-cop-fb    writer JSON cut twice -> fallback (target #6)     check takes the reasoner's JSON twice -> fallback
  s-cop-5     first-five rule (no statement)                    no agent names the target (no statement)
  s-foo-cut   prompt cut before the library (no statement)      OSV lookup failed (no statement)
  s-foo-join  target under a joined id (no statement)           answered
  s-foo-drop  (twin) briefing names it, reasoner drops it       answered
  s-rw        real-world, live undisclosed app 'App Z'          same
"""
from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from vexds.evaluate.metrics import owasp_failures as of
from vexds.paths import REPO_ROOT

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "owasp-failures"
NATV = {"released": "owasp test (as shipped)", "fixes": "owasp test + p1-p5"}


def _make_dbs(tmp: Path, verdicts: dict | None = None) -> Path:
    verdicts = verdicts or json.loads((FIX / "verdicts.json").read_text())
    for v, rows in verdicts.items():
        for part in sorted({r["part"] for r in rows}):
            db = tmp / "db" / v / part / "vexds.db"
            db.parent.mkdir(parents=True)
            c = sqlite3.connect(db)
            c.executescript(
                "CREATE TABLE generator_verdicts (generator TEXT, nat_version TEXT, sample_id TEXT, program_id TEXT,"
                " raw_output TEXT, truth_status TEXT, truth_justification TEXT, nat_status_raw TEXT,"
                " mapped_status TEXT, mapped_justification TEXT);"
                "CREATE TABLE programs (program_id TEXT, repo_path TEXT, run_id TEXT);"
                "CREATE TABLE samples (sample_id TEXT, held_out INTEGER);"
                "CREATE TABLE runs (run_id TEXT PRIMARY KEY, seed_id TEXT);"
                "CREATE TABLE seeds (seed_id TEXT PRIMARY KEY, cve_id TEXT);")
            for r in rows:
                if r["part"] != part:
                    continue
                c.execute("INSERT INTO generator_verdicts VALUES (?,?,?,?,?,?,?,?,?,?)",
                          ("owasp_sbomvex", NATV[v], r["sample_id"], r["program_id"], r["raw_output"],
                           r["truth_status"], r["truth_justification"], r["nat_status_raw"], r["mapped_status"],
                           r["mapped_justification"]))
                c.execute("INSERT INTO programs VALUES (?,?,?)", (r["program_id"], r["repo_path"], "run-" + r["seed_id"]))
                c.execute("INSERT INTO samples VALUES (?,?)", (r["sample_id"], r["held_out"]))
                c.execute("INSERT OR IGNORE INTO runs VALUES (?,?)", ("run-" + r["seed_id"], r["seed_id"]))
                c.execute("INSERT OR IGNORE INTO seeds VALUES (?,?)", (r["seed_id"], r["cve_id"]))
            c.commit()
            c.close()
    return tmp / "db"


def _run(tmp: Path, parts=("synthetic-direct", "realworld-direct"), extra=(), runs: Path = FIX,
         verdicts: dict | None = None) -> dict:
    db = _make_dbs(tmp, verdicts)
    argv = ["--released-runs", str(runs / "released"), "--released-db", str(db / "released"),
            "--fixes-runs", str(runs / "fixes"), "--fixes-db", str(db / "fixes"),
            "--aliases", str(FIX / "aliases.json"),
            "--out-released", str(tmp / "out" / "released.json"), "--out-fixes", str(tmp / "out" / "fixes.json"),
            *extra]
    for p in parts:
        argv += ["--part", p]
    assert of.main(argv) == 0
    return {v: json.loads((tmp / "out" / f"{v}.json").read_text()) for v in of.VERSIONS}


@pytest.fixture(scope="module")
def docs(tmp_path_factory):
    return _run(tmp_path_factory.mktemp("of"))


def _runs(doc):
    return {r["sample_id"]: r for r in doc["runs"]}


def test_scored_set_skips_forms_and_unadmitted(docs):
    for v in of.VERSIONS:
        d = docs[v]
        assert d["n_runs"] == 8 and d["n_real_world_runs"] == 1
        assert d["n_skipped_form"] == 1 and d["n_unadmitted"] == 1
        assert d["inventory"]["synthetic-direct"]["nat_version"] == NATV[v]
        assert d["generator_dirs"] == {"synthetic-direct": "owasp-gen", "realworld-direct": "owasp-gen"}


def test_cause_counts_released(docs):
    c = docs["released"]["groups"]["pooled"]["causes"]
    assert c == {"name_found_called_affected": "1/2", "no_agent_names_target": "0/8", "named_then_dropped": "1/8",
                 "name_defect": "1/1", "prompt_cut_before_library": "1/8", "first_five": "1/2",
                 "writer_json_cut": "1/8", "check_took_other_text": "0/8", "joined_id": "1/8", "fallback": "1/8"}


def test_cause_counts_fixes(docs):
    c = docs["fixes"]["groups"]["pooled"]["causes"]
    assert c == {"name_found_called_affected": "1/2", "no_agent_names_target": "1/8", "named_then_dropped": "0/8",
                 "name_defect": "0/1", "prompt_cut_before_library": "0/8", "first_five": "0/2",
                 "writer_json_cut": "0/8", "check_took_other_text": "1/8", "joined_id": "0/8", "fallback": "1/8"}


def test_no_statement_readings(docs):
    rel, fix = _runs(docs["released"]), _runs(docs["fixes"])
    assert {k: r["no_statement"] for k, r in rel.items() if r["no_statement"]} == {
        "s-cop-5": "first_five", "s-foo-cut": "prompt_cut_before_library", "s-foo-join": "joined_id",
        "s-foo-drop": "named_then_dropped"}
    assert {k: r["no_statement"] for k, r in fix.items() if r["no_statement"]} == {
        "s-cop-5": "no_agent_names_target", "s-foo-cut": "osv_lookup_failed"}
    assert rel["s-cop-5"]["target_lost_at"] == "prompt (first five per component: target is #6 in the lookup)"
    assert rel["s-cop-5"]["no_statement_reading"] == ("library briefed, target #6 in the lookup (fallback runs): "
                                                      "cut by the first-five rule")
    assert rel["s-foo-drop"]["target_lost_at"] == "reasoner"
    # the place in the lookup comes from the released fallback run and holds for both versions
    assert rel["s-cop-fb"]["target_lookup_pos"] == 6 and fix["s-cop-5"]["target_place_in_lookup"] == 6


def test_per_run_detectors(docs):
    rel, fix = _runs(docs["released"]), _runs(docs["fixes"])
    assert rel["s-yaml"]["name_defect"] and rel["s-yaml"]["search_terms"] == "pkg:pypi | pyyaml"
    assert not fix["s-yaml"]["name_defect"] and fix["s-yaml"]["search_terms"] == "pyyaml | yaml"
    assert rel["s-yaml"]["in_final_vex"]                     # through the alias GHSA-yaml-0001-0001
    assert rel["s-cop-fb"]["writer_cut_any"] and rel["s-cop-fb"]["fallback_log"] and rel["s-cop-fb"]["fallback_db"]
    assert rel["s-cop-fb"]["fallback_rule_consistent"] is True
    assert fix["s-cop-fb"]["wrong_block_any"] and not fix["s-cop-fb"]["writer_cut_any"]
    assert rel["s-foo-cut"]["prompt_cut"] and not rel["s-foo-cut"]["lib_in_briefing"]
    assert fix["s-foo-cut"]["no_vulns_found"] and fix["s-foo-cut"]["in_lookup"] == "no (OSV lookup failed)"
    assert rel["s-foo-join"]["target_in_joined_id"]
    att = {(a["sample_id"], a["attempt"]): a for a in docs["fixes"]["attempts"]}
    assert att[("s-cop-fb", 1)]["fail_cause"] == "check took another agent's text"
    assert docs["released"]["attempts_summary"]["failed_by_cause"] == {"writer JSON cut off": 2}
    for v in of.VERSIONS:
        assert docs[v]["attempts_summary"]["check_reimpl_agrees_with_validator"] == "9/9"


def test_groups_by_build_and_scope(docs):
    g = docs["released"]["groups"]
    assert g["synthetic"]["n_runs"] == 7 and g["real-world"]["n_runs"] == 1
    assert g["twins"]["n_runs"] == 1 and g["synthetic/twins"]["causes"]["named_then_dropped"] == "1/1"
    assert g["direct/canonical"]["n_runs"] == 6
    assert g["pooled"]["5_verdict"]["not_found"] == "4/8"
    assert docs["released"]["lookup_places"][0]["target_place"] == [6]


def test_hidden_app_is_never_named(docs, tmp_path):
    for v in of.VERSIONS:
        text = json.dumps(docs[v])
        assert "secretapp" not in text
        rw = _runs(docs[v])["s-rw"]
        assert rw["seed"] == rw["seed_public"] == "App Z" and rw["entry_detail"] == ""
    assert _runs(docs["released"])["s-foo-na"]["entry_detail"] == "x"   # other runs keep their detail


RW_SPEC = REPO_ROOT / "datasets" / "realworld-transitive" / "spec" / "seeds"
ATS = "ats-resume-analyzer-d9700a1-ghsa-wf5f-4jwr-ppcp-transitive"     # pending, alias App B


def test_the_repo_spec_hides_a_live_app_its_build_did_not_mark(tmp_path):
    """s-rw as ats-resume-analyzer built before 2026-11-23: its seed.json has no app.disclosure (nor alias), its
    spec in the repo says pending (App B). The app's name is in the seed id, the run paths and the VEX detail."""
    if not (RW_SPEC / ATS).is_dir():
        pytest.skip("real-world specs not in this checkout")
    runs = tmp_path / "runs"
    for v in of.VERSIONS:
        shutil.copytree(FIX / v, runs / v)
        old = runs / v / "realworld-direct" / "secretapp-abc-ghsa"
        seed = json.loads((old / "seed.json").read_text())
        seed["app"] = {"consumer": "provided"}
        (old / "seed.json").write_text(json.dumps(seed))
        old.rename(old.with_name(ATS))
    verdicts = json.loads((FIX / "verdicts.json").read_text().replace("secretapp-abc-ghsa", ATS)
                          .replace("secretapp/", "ats-resume-analyzer/"))
    docs = _run(tmp_path, runs=runs, verdicts=verdicts, extra=("--seeds", str(RW_SPEC)))
    for v in of.VERSIONS:
        assert "ats-resume-analyzer" not in json.dumps(docs[v])
        rw = _runs(docs[v])["s-rw"]
        assert rw["seed"] == rw["seed_public"] == "App B" and rw["entry_detail"] == ""


def test_synthetic_parts_only_give_the_same_synthetic_counts(docs, tmp_path):
    syn = _run(tmp_path, parts=("synthetic-direct",))
    for v in of.VERSIONS:
        assert syn[v]["n_real_world_runs"] == 0
        assert syn[v]["groups"]["pooled"]["causes"] == docs[v]["groups"]["synthetic"]["causes"]


def test_a_merged_part_takes_each_run_s_build_from_its_seed(tmp_path):
    """A `vexds dataset merge` folder (`all`) of synthetic direct seeds, a synthetic transitive one (yamlseed) and a
    real-world one (secretapp, app.consumer: provided): each run's build comes from its seed.json, not from the
    folder's name, which says direct."""
    runs = tmp_path / "runs"
    for v in of.VERSIONS:
        for part in ("synthetic-direct", "realworld-direct"):
            shutil.copytree(FIX / v / part, runs / v / "all", dirs_exist_ok=True)
        for seed_id, transitive in (("yamlseed", True), ("fooseed", False)):
            sj = runs / v / "all" / seed_id / "seed.json"
            seed = json.loads(sj.read_text())
            seed["cve"]["location"]["transitive"] = transitive
            sj.write_text(json.dumps(seed))
    verdicts = {v: [{**r, "part": "all"} for r in rows]
                for v, rows in json.loads((FIX / "verdicts.json").read_text()).items()}
    docs = _run(tmp_path, parts=("all",), runs=runs, verdicts=verdicts)
    for v in of.VERSIONS:
        d = docs[v]
        assert d["n_runs"] == 8 and d["n_real_world_runs"] == 1
        assert {g: d["groups"][g]["n_runs"] for g in ("direct", "transitive", "real-world", "synthetic")} == {
            "direct": 6, "transitive": 1, "real-world": 1, "synthetic": 7}
        r = _runs(d)
        assert (r["s-yaml"]["group"], r["s-foo-na"]["group"], r["s-cop-5"]["group"], r["s-rw"]["group"]) == (
            "transitive", "direct", "direct", "real-world")
        assert r["s-rw"]["seed"] == "App Z" and "secretapp" not in json.dumps(d)


def test_two_nat_versions_need_the_option(tmp_path):
    db = _make_dbs(tmp_path)
    c = sqlite3.connect(db / "fixes" / "synthetic-direct" / "vexds.db")
    c.execute("UPDATE generator_verdicts SET nat_version = 'other' WHERE sample_id = 's-cnp'")
    c.commit()
    c.close()
    with pytest.raises(SystemExit, match="2 nat_version values"):
        of.nat_version_of(db / "fixes" / "synthetic-direct" / "vexds.db", "owasp_sbomvex")


def test_unit_rules():
    assert of.build_of({}, "transitive10") == "transitive" and of.build_of({}, "realworld-transitive") == "real-world"
    assert of.build_of({}, "synthetic-direct") == "direct"
    assert of.build_of({"cve": {"location": {"transitive": True}}}, "all") == "transitive"
    assert of.build_of({"cve": {"location": {"transitive": False}}}, "synthetic-transitive") == "direct"
    assert of.build_of({"app": {"consumer": "provided"}}, "all") == "real-world"
    assert of.writer_alone('```json\n{"bomFormat": "CycloneDX", "vulnerabilities": [')[2] is True
    ok = json.dumps({"bomFormat": "CycloneDX", "vulnerabilities": [{"id": "X-1", "analysis": {"state": "affected"}}]})
    assert of.check_released("```json\n{}\n```\n" + ok) == (False, "not_cyclonedx")
    assert of.check_fixes("```json\n{}\n```\n```json\n" + ok + "\n```") == (True, "ok")
    assert of.one_vex(json.dumps({"bomFormat": "CycloneDX", "vulnerabilities": [
        {"id": "X", "analysis": {"state": "exploitable"}}]})) == (False, "state:exploitable")
    rx = of.id_regex({"CVE-2024-1"})
    assert rx.search("see CVE-2024-1.") and not rx.search("CVE-2024-12")


def test_registered_as_a_report_command():
    from vexds.cli.commands import COMMANDS
    assert ("owasp-failures", "vexds.evaluate.metrics.owasp_failures:main") in [e[:2] for e in COMMANDS["report"]]
