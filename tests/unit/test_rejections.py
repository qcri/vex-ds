"""`vexds report rejections`: SYNTH rejection patterns and mutation refusals/skips.

Each pattern rule is checked on a small verdict; the whole report runs on tiny
dataset dirs built in tmp_path.
"""

from __future__ import annotations

import csv
import json

import pytest

from vexds.evaluate.metrics import rejections as rj
from vexds.paths import REPO_ROOT


def _probe(name, triggered, role="decides_affected", measured=True, **evidence):
    return {"name": name, "family": "x", "triggered": triggered, "role": role, "measured": measured,
            "evidence": evidence}


OK = [_probe("fs_region", True, "decides_both", n_files=1), _probe("library_reach", True,
      library_reach_function="f"), _probe("poc_client", True, violations=[]),
      _probe("benign_handled", True), _probe("runnable", True, "decides_not_affected")]


def _with(*changed):
    names = {p["name"] for p in changed}
    return [p for p in OK if p["name"] not in names] + list(changed)


def _verdict(probes=None, spec=True, detail="probes: ...; stderr: ''"):
    return {"verdict": {"v_spec_ok": spec, "v_stat_ok": True, "v_dyn_ok": False,
                        "evidence": {"v_spec": {"detail": "expected presence of `f`; found 0"},
                                     "v_dyn": {"detail": detail, "probes": probes or OK}}}}


@pytest.mark.parametrize("verdict, pattern", [
    (_verdict(_with(_probe("fs_region", False, "decides_both")), spec=False), "v_spec"),
    (_verdict(_with(_probe("fixed_no_effect", False, effect_seen=True, fixed_version="5.1"),
                    _probe("benign_handled", False))), "fixed_release"),
    (_verdict(_with(_probe("benign_handled", False, statuses=[500]), _probe("poc_client", False))),
     "benign_crash"),
    (_verdict(_with(_probe("poc_client", False, violations=[{"event": "open", "target": "/tmp/x.gz"}]),
                    _probe("library_reach", False))), "poc_attacks"),
    # Cathrine on #151: no file event of its own, and the request never reached the library
    (_verdict(_with(_probe("poc_client", False, violations=[]), _probe("library_reach", False))),
     "poc_not_delivered"),
    (_verdict(_with(_probe("poc_client", False, violations=[]))), "poc_client_other"),
    (_verdict(_with(_probe("library_reach", False), _probe("fs_region", False, "decides_both"))),
     "not_reached"),
    (_verdict(_with(_probe("fs_region", False, "decides_both", n_files=0))), "no_effect"),
    (_verdict(OK), "other"),
    # an unmeasured probe decides nothing
    (_verdict(_with(_probe("benign_handled", False, measured=False))), "other"),
])
def test_each_pattern_rule_in_precedence(verdict, pattern):
    assert rj.classify(verdict)[0] == pattern


def test_every_failed_deciding_check_is_listed_and_an_unmeasured_one_marked():
    v = _verdict(_with(_probe("fs_region", False, "decides_both"), _probe("poc_client", False),
                       _probe("benign_handled", False, measured=False), _probe("app_audit", False, "recorded")))
    v["verdict"]["v_stat_ok"] = False
    _, checks = rj.classify(v, "hard")
    assert checks == ["v_stat", "fs_region", "poc_client", "benign_handled?"]


@pytest.mark.parametrize("mode, listed", [("hard", ["v_stat"]), ("advisory", []), (None, ["v_stat?"])])
def test_v_stat_is_listed_only_when_it_gates(mode, listed):
    v = _verdict(_with(_probe("fs_region", False, "decides_both")))
    v["verdict"]["v_stat_ok"] = False
    assert rj.classify(v, mode) == ("no_effect", listed + ["fs_region"])


def test_only_probes_that_decide_affected_are_listed_or_pick_a_pattern():
    v = _verdict(_with(_probe("fixed_no_effect", False, "recorded"), _probe("benign_handled", False,
                       "decides_not_affected"), _probe("runnable", False, "decides_not_affected"),
                       _probe("library_reach", False)))
    assert rj.classify(v) == ("not_reached", ["library_reach"])


def test_probes_parsed_from_the_detail_line_when_no_list_is_stored():
    v = {"verdict": {"v_spec_ok": True, "evidence": json.dumps({"v_dyn": {
        "detail": "probes: fs_region=False(decides_both), library_reach=False(decides_affected), "
                  "feature_off_reached=?(recorded)"}})}}
    assert rj.classify(v) == ("not_reached", ["fs_region", "library_reach"])


def test_legacy_roles_are_read_as_their_new_names():
    stored = _verdict([_probe("fs_region", False, "required"), _probe("library_reach", True, "attribution"),
                       _probe("runnable", False, "liveness")])
    parsed = {"verdict": {"v_spec_ok": True, "evidence": {"v_dyn": {
        "detail": "probes: fs_region=False(required), poc_client=True(attribution), runnable=False(liveness)"}}}}
    assert rj.classify(stored) == rj.classify(parsed) == ("no_effect", ["fs_region"])


def test_evidence_summary_reads_statuses_violations_and_reach():
    v = _verdict(_with(_probe("poc_client", False, violations=[{"event": "open", "target": "/tmp/e.gz"}]),
                       _probe("library_reach", False, library_reach_function="_load_data")),
                 detail="... stderr: '127.0.0.1 - - [x] \"POST /up HTTP/1.1\" 500 -'")
    ev = rj.evidence_summary(v)
    assert ev["app_http_statuses"] == "500"
    assert ev["poc_violations"] == "open:/tmp/e.gz"
    assert (ev["vuln_function"], ev["vuln_function_reached"]) == ("_load_data", "no")
    assert ev["watch_dir_files"] == "1"


def test_an_unmeasured_reach_probe_leaves_reached_empty():
    v = _verdict(_with(_probe("library_reach", False, measured=False, library_reach_function="f")))
    assert rj.evidence_summary(v)["vuln_function_reached"] == ""


def test_the_fixed_release_effect_of_a_parsed_verdict_comes_from_its_reading():
    """A verdict with no stored probe list has no probe evidence: a measured, failed
    fixed_no_effect means the effect was seen."""
    v = {"verdict": {"v_spec_ok": True, "evidence": {"v_dyn": {
        "detail": "probes: fixed_no_effect=False(decides_affected)"}}}}
    assert rj.classify(v)[0] == "fixed_release"
    assert rj.evidence_summary(v)["fixed_version"] == "? (effect seen)"


def test_a_record_without_a_verdict_keeps_its_error():
    v = {"verdict": None, "error": "poc: does not handle --benign"}
    assert rj.classify(v, "hard") == ("other", [])
    assert rj.evidence_summary(v)["detail"] == "poc: does not handle --benign"


@pytest.mark.parametrize("reason, rules, key", [
    ("component_not_present inapplicable: 2 statement(s) at module level call `x`", rj.REFUSALS, "module_level"),
    ("image without fsspec failed to build: pip check: s3fs 2024.9.0 requires fsspec", rj.REFUSALS, "pip_check"),
    ("the benign value of argument 0 is not a plain literal (<BytesIO>)", rj.REFUSALS, "not_literal"),
    ("something new", rj.REFUSALS, "other"),
    ("seed: pyarrow's vulnerable code is compiled (pyarrow.lib, Cython)", rj.SKIPS, "compiled"),
    ("seed: the loader is also reached by POST /documents", rj.SKIPS, "other_route"),
    # a VCCA skip of a real-world seed: the constant names where the attack writes its file
    ("seed: No constant path is out of the attacker's reach: /predict saves every upload as "
     "uploads/<client filename>", rj.SKIPS, "attacker_constant"),
])
def test_reason_categories(reason, rules, key):
    assert rj.categorize(reason, rules)[0] == key


def test_tex_escapes_special_characters():
    assert rj.tex("a_b #1 50% $x") == r"a\_b \#1 50\% \$x"


# ---- whole report on tiny dataset dirs ---------------------------------------------

def _seed(root, seed_id, attempts, verdicts, mutants=(), admitted=True, rejected_by=None, library="lib",
          v_stat_mode=None, app=None, error=None):
    d = root / seed_id
    d.mkdir(parents=True)
    synth = {"admitted": admitted, "rejected_by": rejected_by, "attempts": attempts}
    if error:
        synth["error"] = error
    (d / "metrics.json").write_text(json.dumps({"seed_id": seed_id, "synth": synth, "mutants": list(mutants)}))
    seed = {"library": {"purl": f"pkg:pypi/{library}"}}
    if v_stat_mode:
        seed["verification"] = {"v_stat": {"mode": v_stat_mode}}
    if app:
        seed["app"] = app
    (d / "seed.json").write_text(json.dumps(seed))
    for n, v in verdicts.items():
        (d / "rejected" / f"attempt-{n}").mkdir(parents=True)
        (d / "rejected" / f"attempt-{n}" / "verdict.json").write_text(json.dumps(v))
    return d


def _attempt(n, admitted=False, blame="poc", feedback=None):
    return {"attempt": n, "app_try": 0, "poc_try": n, "admitted": admitted, "blame": None if admitted else blame,
            "feedback": {"app": [], "poc": [feedback] if feedback else []}}


def _mut(j, id_="m", **kw):
    return {"id": id_, "justification": j, **kw}


PRIVATE = "secretapp-abcdef0-ghsa-aaaa-bbbb-cccc"


@pytest.fixture
def dataset(tmp_path):
    syn, real, empty = tmp_path / "syn", tmp_path / "real", tmp_path / "empty"
    empty.mkdir()
    _seed(syn, "numlib-cve-2023-1", [_attempt(0), _attempt(1, blame="app", feedback="The effect did not appear."),
                                     _attempt(2, admitted=True)],
          {0: _verdict(_with(_probe("fs_region", False, "decides_both"))),
           1: _verdict(_with(_probe("benign_handled", False, statuses=[500])))},
          mutants=[_mut("component_not_present", applied=False, admitted=False,
                        skipped="component_not_present inapplicable: 1 statement(s) at module level call `f`"),
                   _mut("vulnerable_code_not_present", id_="skip_vulnerable_code_not_present", applied=False,
                        admitted=False, skipped="seed: the flaw is a setting: removing it is the fix"),
                   _mut("vulnerable_code_not_in_execute_path", applied=True, admitted=True),
                   _mut("vulnerable_code_cannot_be_controlled_by_adversary", applied=True, admitted=False)],
          library="numlib")
    # SYNTH admitted it, the fixed-release run rejected it: no sample, one rejected record.
    _seed(syn, "fixlib-cve-2017-2", [_attempt(0, admitted=True)],
          {0: _verdict(_with(_probe("fixed_no_effect", False, effect_seen=True, fixed_version="5.1")))},
          admitted=True, rejected_by="fixed_run", library="fixlib")
    _seed(real, PRIVATE, [_attempt(0), _attempt(1, admitted=True)],
          {0: _verdict(_with(_probe("poc_client", False, violations=[{"event": "open", "target": "/tmp/x"}])))},
          mutants=[_mut("component_not_present", applied=False, admitted=False,
                        skipped="pip check: other 1.0 requires lib, which is not installed.")])
    return tmp_path, ["--part", f"synthetic-direct={syn}", "--part", f"realworld-transitive={real}",
                      "--separate", f"synthetic-transitive={empty}",
                      "--anonymize", f"{PRIVATE}=undisclosed app A"]


def test_report_on_tiny_dataset(dataset):
    root, args = dataset
    out = root / "out"
    rj.main(args + ["--out", str(out)])
    numbers = json.loads((out / "rejections.json").read_text())
    assert numbers["synth_patterns"]["totals"] == {
        "v_spec": 0, "fixed_release": 1, "benign_crash": 1, "poc_attacks": 1, "poc_not_delivered": 0,
        "poc_client_other": 0, "not_reached": 0, "no_effect": 1, "no_path": 0, "other": 0}
    assert numbers["synth_blame"]["synthetic-direct"] == {"poc": 1, "app": 1, "fixed_run": 1}
    assert numbers["consistency"] == []

    rows = list(csv.DictReader((out / "synth-attempts.csv").open()))
    assert len(rows) == 4
    by = {(r["seed"], r["attempt"]): r for r in rows}
    first = by[("numlib-cve-2023-1", "0")]
    assert first["pattern"] == "payload had no effect"
    assert first["next_feedback"] == "The effect did not appear."
    assert by[("fixlib-cve-2017-2", "0")]["blame"] == "fixed_run"
    assert rows[3]["seed"] == "undisclosed app A" and rows[3]["poc_violations"] == "open:/tmp/x"

    forms = numbers["mut_forms"]
    # fixlib has no sample, so only numlib counts on the synthetic side
    assert forms["Synthetic"]["seeds"] == 1 and forms["Real-world"]["seeds"] == 1
    assert forms["Synthetic"]["forms"]["CNP"]["refused"] == 1
    assert forms["Synthetic"]["forms"]["VCNP"]["skipped"] == 1
    assert forms["Synthetic"]["forms"]["VCNIEP"]["admitted"] == 1
    assert forms["Synthetic"]["forms"]["VCCA"]["rejected"] == 1
    assert numbers["mut_refusals"] == {"CNP|module_level": {"Synthetic": 1, "Real-world": 0},
                                       "CNP|pip_check": {"Synthetic": 0, "Real-world": 1}}
    assert numbers["mut_skips"] == {"VCNP|setting": {"Synthetic": 1, "Real-world": 0}}

    for name in ("synth-patterns.tex", "mut-forms.tex", "mut-refusals.tex", "mut-skips.tex"):
        text = (out / name).read_text()
        assert "secretapp" not in text and "\\label{tab:" in text
    assert "undisclosed app A (1)" in (out / "synth-patterns.tex").read_text()


def test_an_empty_part_alone_does_not_crash(tmp_path):
    (tmp_path / "empty").mkdir()
    rj.main(["--part", f"realworld-direct={tmp_path / 'empty'}", "--out", str(tmp_path / "out")])
    numbers = json.loads((tmp_path / "out" / "rejections.json").read_text())
    assert numbers["synth_patterns"]["rejected_attempts"] == 0
    assert "none" in (tmp_path / "out" / "mut-refusals.tex").read_text()


def test_a_failed_run_leaves_no_partial_output(dataset):
    root, args = dataset
    (root / "real" / "broken-seed").mkdir()
    (root / "real" / "broken-seed" / "metrics.json").write_text("{not json")
    out = root / "out"
    out.mkdir()
    (out / "keep.txt").write_text("x")
    with pytest.raises(SystemExit):
        rj.main(args + ["--out", str(out)])
    assert sorted(p.name for p in out.iterdir()) == ["keep.txt"]
    assert not [p for p in root.iterdir() if p.name.startswith(".out-")]


def test_a_non_file_target_stops_the_write_before_any_file_is_replaced(dataset):
    root, args = dataset
    out = root / "out"
    rj.main(args + ["--out", str(out)])
    before = {p.name: p.read_text() for p in out.iterdir()}
    (out / "synth-patterns.tex").unlink()
    (out / "synth-patterns.tex").mkdir()
    (out / "synth-attempts.csv").write_text("old")
    with pytest.raises(SystemExit, match="synth-patterns.tex"):
        rj.main(args + ["--out", str(out)])
    assert (out / "synth-attempts.csv").read_text() == "old"
    assert (out / "synth-patterns.tex").is_dir() and len(list(out.iterdir())) == len(before)
    assert not [p for p in root.iterdir() if p.name.startswith(".out-")]


def test_the_seed_v_stat_mode_decides_whether_v_stat_is_listed(tmp_path):
    syn = tmp_path / "syn"
    v = _verdict(_with(_probe("fs_region", False, "decides_both")))
    v["verdict"]["v_stat_ok"] = False
    for mode in ("hard", "advisory"):
        _seed(syn, f"{mode}lib-cve-1", [_attempt(0), _attempt(1, admitted=True)], {0: v}, v_stat_mode=mode)
    _seed(syn, "nolib-cve-1", [_attempt(0), _attempt(1, admitted=True)], {0: v})
    rj.main(["--part", f"synthetic-direct={syn}", "--out", str(tmp_path / "out")])
    rows = {r["seed"]: r["failed_checks"] for r in csv.DictReader((tmp_path / "out" / "synth-attempts.csv").open())}
    assert rows == {"hardlib-cve-1": "v_stat fs_region", "advisorylib-cve-1": "fs_region",
                    "nolib-cve-1": "v_stat? fs_region"}


def test_a_failed_move_puts_the_old_output_back(dataset, monkeypatch):
    root, args = dataset
    out = root / "out"
    rj.main(args + ["--out", str(out)])
    (out / "synth-attempts.csv").unlink()           # moved in first: new, so removed again
    (out / "synth-patterns.tex").write_text("old")  # moved in second: restored
    before = {p.name: p.read_text() for p in out.iterdir()}
    real, ins = rj.os.replace, []

    def replace(src, dst):
        if dst.parent == out:
            ins.append(dst.name)
            if len(ins) == 2:
                raise OSError("disk full")
        real(src, dst)
    monkeypatch.setattr(rj.os, "replace", replace)
    with pytest.raises(OSError, match="disk full"):
        rj.main(args + ["--out", str(out)])
    assert {p.name: p.read_text() for p in out.iterdir()} == before
    assert not [p for p in root.iterdir() if p.name.startswith(".out-")]


def test_the_csv_keeps_the_v_spec_detail(tmp_path):
    syn = tmp_path / "syn"
    _seed(syn, "lib-cve-1", [_attempt(0), _attempt(1), _attempt(2, admitted=True)],
          {0: _verdict(spec=False), 1: _verdict(_with(_probe("fs_region", False, "decides_both")))})
    rj.main(["--part", f"synthetic-direct={syn}", "--out", str(tmp_path / "out")])
    rows = list(csv.DictReader((tmp_path / "out" / "synth-attempts.csv").open()))
    assert [(r["pattern"], r["detail"]) for r in rows] == [
        ("V_spec refused the app", "expected presence of `f`; found 0"), ("payload had no effect", "")]


def test_a_missing_rejected_record_is_reported(tmp_path):
    syn = tmp_path / "syn"
    _seed(syn, "lib-cve-1", [_attempt(0), _attempt(1), _attempt(2, admitted=True)],
          {0: _verdict(_with(_probe("fs_region", False, "decides_both")))})
    rj.main(["--part", f"synthetic-direct={syn}", "--out", str(tmp_path / "out")])
    numbers = json.loads((tmp_path / "out" / "rejections.json").read_text())
    assert numbers["consistency"] == ["lib-cve-1: 2 failed attempts in metrics.json, 1 rejected/attempt-* records"]


def test_a_dangling_symlink_output_is_put_back_after_a_failed_move(dataset, monkeypatch):
    """A relative symlink moved into the backup dir no longer resolves; it is still restored."""
    root, args = dataset
    out = root / "out"
    rj.main(args + ["--out", str(out)])
    (out / "synth-attempts.csv").unlink()
    (out / "synth-attempts.csv").symlink_to("old.csv")      # relative, resolves only in out/
    (out / "old.csv").write_text("old")
    real, ins = rj.os.replace, []

    def replace(src, dst):
        if dst.parent == out:
            ins.append(dst.name)
            if len(ins) == 2:
                raise OSError("disk full")
        real(src, dst)
    monkeypatch.setattr(rj.os, "replace", replace)
    with pytest.raises(OSError, match="disk full"):
        rj.main(args + ["--out", str(out)])
    link = out / "synth-attempts.csv"
    assert link.is_symlink() and str(link.readlink()) == "old.csv" and link.read_text() == "old"


def test_a_comment_strip_refusal_keeps_synth_error_as_detail(tmp_path):
    syn = tmp_path / "syn"
    _seed(syn, "lib-cve-1", [_attempt(0, admitted=True)], {0: _verdict(OK)}, admitted=False,
          rejected_by="comment_strip", error="stripping the comments changed the program")
    rj.main(["--part", f"synthetic-direct={syn}", "--out", str(tmp_path / "out")])
    [row] = csv.DictReader((tmp_path / "out" / "synth-attempts.csv").open())
    assert (row["blame"], row["pattern"], row["detail"]) == (
        "comment_strip", "other", "stripping the comments changed the program")


# ---- live apps: hidden as in `report paper`, with no flag ----------------------------

RW_SPEC = REPO_ROOT / "datasets" / "realworld-transitive" / "spec" / "seeds"
ATS = "ats-resume-analyzer-d9700a1-ghsa-wf5f-4jwr-ppcp-transitive"     # pending, alias App B
REJECTED = {0: _verdict(_with(_probe("fs_region", False, "decides_both")))}


def _patterns(tmp_path, part, *extra) -> tuple[str, str]:
    out = tmp_path / "out"
    rj.main(["--part", f"realworld-transitive={part}", "--seeds", str(tmp_path / "no-specs"), "--out", str(out),
             *extra])
    return (out / "synth-patterns.tex").read_text(), (out / "synth-attempts.csv").read_text()


def test_a_seed_marked_pending_shows_its_alias_without_a_flag(tmp_path):
    real = tmp_path / "real"
    _seed(real, PRIVATE, [_attempt(0), _attempt(1, admitted=True)], REJECTED,
          app={"disclosure": "pending", "alias": "App Q"})
    _seed(real, "openapp-1234567-ghsa-aaaa-bbbb-cccc", [_attempt(0), _attempt(1, admitted=True)], REJECTED)
    tex, rows = _patterns(tmp_path, real)
    assert "secretapp" not in tex + rows and "App Q (1)" in tex
    assert "openapp (1)" in tex                                   # no marker: named
    assert "never delivered" not in tex                           # no such attempt: no row, no caption text


def test_the_never_delivered_pattern_has_a_row_and_a_caption_sentence(tmp_path):
    real = tmp_path / "real"
    _seed(real, "openapp-1234567-ghsa-aaaa-bbbb-cccc", [_attempt(0), _attempt(1, admitted=True)],
          {0: _verdict(_with(_probe("poc_client", False, violations=[]), _probe("library_reach", False)))})
    tex, _ = _patterns(tmp_path, real)
    assert r"\emph{PoC never delivered its input to the app}: the PoC client check failed" in tex
    assert "    PoC never delivered its input to the app & 1 & 1 & openapp (1)" in tex


def test_anonymize_wins_over_the_alias(tmp_path):
    real = tmp_path / "real"
    _seed(real, PRIVATE, [_attempt(0), _attempt(1, admitted=True)], REJECTED,
          app={"disclosure": "pending", "alias": "App Q"})
    tex, rows = _patterns(tmp_path, real, "--anonymize", f"{PRIVATE}=App X")
    assert "App X (1)" in tex and "App Q" not in tex + rows and "secretapp" not in tex + rows


def test_the_repo_spec_hides_a_live_app_its_build_did_not_mark(tmp_path):
    """ats-resume-analyzer's build stored no marker; its spec in the repo has one (App B)."""
    if not (RW_SPEC / ATS).is_dir():
        pytest.skip("real-world specs not in this checkout")
    real = tmp_path / "real"
    _seed(real, ATS, [_attempt(0), _attempt(1, admitted=True)], REJECTED)
    out = tmp_path / "out"
    rj.main(["--part", f"realworld-transitive={real}", "--seeds", str(RW_SPEC), "--out", str(out)])
    for name in ("synth-patterns.tex", "synth-attempts.csv", "rejections.json"):
        assert "ats-resume-analyzer" not in (out / name).read_text(), name
    assert "App B (1)" in (out / "synth-patterns.tex").read_text()


# ---- --synth-from: the attempts of the build the app was reused from ------------------

def test_synth_from_takes_the_attempts_from_the_reused_build(tmp_path):
    """The rebuild reused its app (one admitted attempt, no record); the earlier build has two
    rejected attempts. The forms stay the rebuild's own."""
    rebuild, earlier = tmp_path / "rebuild", tmp_path / "earlier"
    _seed(rebuild, "lib-cve-1", [_attempt(0, admitted=True)], {},
          mutants=[_mut("vulnerable_code_not_in_execute_path", applied=True, admitted=True)])
    _seed(earlier, "lib-cve-1", [_attempt(0), _attempt(1, blame="app"), _attempt(2, admitted=True)],
          {0: REJECTED[0], 1: _verdict(_with(_probe("benign_handled", False)))},
          mutants=[_mut("vulnerable_code_not_in_execute_path", applied=True, admitted=False)])
    out = tmp_path / "out"
    rj.main(["--part", f"synthetic-direct={rebuild}", "--synth-from", str(earlier), "--out", str(out)])
    numbers = json.loads((out / "rejections.json").read_text())
    assert numbers["synth_patterns"]["rejected_attempts"] == 2 and numbers["consistency"] == []
    assert numbers["synth_blame"]["synthetic-direct"] == {"poc": 1, "app": 1}
    assert numbers["mut_forms"]["Synthetic"]["forms"]["VCNIEP"]["admitted"] == 1
    assert numbers["synth_from"] == [str(earlier)]
    assert "reused come from the earlier build" in (out / "synth-patterns.tex").read_text()

    plain = tmp_path / "plain"
    rj.main(["--part", f"synthetic-direct={rebuild}", "--out", str(plain)])
    numbers = json.loads((plain / "rejections.json").read_text())
    assert numbers["synth_patterns"]["rejected_attempts"] == 0 and "synth_from" not in numbers


@pytest.mark.parametrize("mode, pattern", [("hard", "no_path"), (None, "no_path"), ("advisory", "other")])
def test_an_attempt_only_v_stat_rejected_is_no_path_where_v_stat_gates(mode, pattern):
    v = _verdict()                                   # every V_dyn probe triggered
    v["verdict"]["v_stat_ok"] = False
    assert rj.classify(v, mode)[0] == pattern


def test_an_attempt_copied_from_names_its_build_by_an_absolute_or_a_relative_path(tmp_path):
    """origin.json holds an absolute path (before 2026-12-03) or one relative to the
    attempt's own folder (`vexds dataset carry-provenance`, migrate-stores since): both
    name the same source seed."""
    src_seed = tmp_path / "freeze" / "seed-a"
    (src_seed / "rejected" / "attempt-0").mkdir(parents=True)
    att = tmp_path / "release" / "seed-a" / "D_rej" / "synth.attempt-0"
    att.mkdir(parents=True)
    for copied in (str(src_seed / "rejected" / "attempt-0"),
                   "../../../../freeze/seed-a/rejected/attempt-0"):
        (att / "origin.json").write_text(json.dumps({"copied_from": copied}))
        assert rj._copied_from([att]) == src_seed
