"""`vexds report fixed-audit`: the RQ's table and counts from `vexds audit fixed` outputs (#186)."""

from __future__ import annotations

import csv
import json

from vexds.cli.commands import COMMANDS
from vexds.evaluate.metrics import fixed_audit
from vexds.verify import audit


def _row(seed, outcome=None, cause=None, flags=(), **ev):
    return {"seed_id": seed, "sample_id": f"s-{seed}", "affected_version": "1.0",
            "fixed_install": None if cause == "no_fixed_release" else "2.0",
            "outcome": outcome, "cause": cause, "stopped_at": "step 2", "flags": list(flags),
            "evidence": ev}


def _write(tmp_path, name, rows):
    p = tmp_path / f"{name}.json"
    p.write_text(json.dumps({"rows": rows}))
    return p


def test_the_command_is_registered():
    assert ("fixed-audit", "vexds.evaluate.metrics.fixed_audit:main") in [c[:2] for c in COMMANDS["report"]]


def test_rows_counts_per_kind_and_the_csv(tmp_path, capsys):
    syn = _write(tmp_path, "syn", [
        _row("pyyaml", "effect_persists", attack={"ran": True, "eff": True, "recv": True,
                                                   "api_c_executed": True, "not_measured": {}}),
        _row("banks", "blocked", flags=["answer_differs"], same_answer=False, admission_answer="id=1",
             affected_harmless={"ok": True, "reason": None, "answer": "id=1"},
             fixed_harmless={"ok": True, "reason": None, "answer": "id=2"},
             attack={"ran": True, "eff": False, "recv": True, "api_c_executed": True, "not_measured": {}}),
        _row("linuxfabrik", cause="program_broken",
             fixed_harmless={"ok": False, "reason": "an error escaped P: TypeError at /app/app.py:9",
                             "statuses": [500]}),
        _row("snorkel", cause="no_fixed_release")])
    real = _write(tmp_path, "real", [
        _row("dtale", cause="attack_not_delivered"),
        {**_row("timeout", cause="no_reading"), "no_reading_image": "affected"},
        _row("rebuilt", cause="affected_run_failed",
             affected_harmless={"ok": False, "reason": "an error escaped P: ImportError at /app/app.py:1"}),
        _row("ssrf-seed", cause="effect_not_reproduced",
             affected_attack={"ran": True, "eff": False, "exploit": False,
                              "exploit_failure": "no effect event"}),
        {"seed_id": "broken", "outcome": None, "cause": None, "error": "RuntimeError: docker went away"}])
    out = tmp_path / "out"
    assert fixed_audit.main(["--part", f"synthetic-direct={syn}", "--part", f"realworld-direct={real}",
                             "--out", str(out)]) == 0
    rep = json.loads((out / "fixed-audit.json").read_text())
    c = rep["counts"]
    assert (c["seeds"], c["with_verdict"], c["errors"]) == (9, 2, 1)
    assert c["outcomes"] == {"blocked": 1, "effect_persists": 1}
    assert set(c["no_verdict"]) == set(audit.CAUSES)               # every cause, zero included
    assert {k: v for k, v in c["no_verdict"].items() if v} == {
        "program_broken": 1, "no_fixed_release": 1, "attack_not_delivered": 1,
        "effect_not_reproduced": 1, "affected_run_failed": 1, "no_reading": 1}
    assert c["flags"] == {"answer_differs": 1}
    assert rep["by_kind"]["synthetic-direct"]["seeds"] == 4 and rep["by_kind"]["realworld-direct"]["errors"] == 1
    rows = {r["seed_id"]: r for r in csv.DictReader((out / "fixed-audit.csv").open())}
    assert rows["linuxfabrik"]["fixed_harmless"] == "not ok"
    assert rows["linuxfabrik"]["fixed_not_ok"].startswith("an error escaped P: TypeError")
    assert rows["linuxfabrik"]["fixed_statuses"] == "500" and rows["linuxfabrik"]["cause"] == "program_broken"
    assert (rows["banks"]["outcome"], rows["banks"]["same_answer"], rows["banks"]["flags"]) == \
        ("blocked", "False", "answer_differs")
    assert (rows["banks"]["admission_answer"], rows["banks"]["affected_answer"], rows["banks"]["fixed_answer"]) == \
        ("id=1", "id=1", "id=2")
    assert rows["pyyaml"]["eff"] == "True" and rows["pyyaml"]["api_c_executed"] == "True"
    assert rows["snorkel"]["fixed_install"] == "" and rows["broken"]["cause"] == "error"
    assert (rows["ssrf-seed"]["cause"], rows["ssrf-seed"]["affected_exploit"],
            rows["ssrf-seed"]["detail"]) == ("effect_not_reproduced", "False", "no effect event")
    printed = capsys.readouterr().out
    assert rows["rebuilt"]["affected_harmless"] == "not ok"
    assert (rows["timeout"]["cause"], rows["timeout"]["no_reading_image"]) == ("no_reading", "affected")
    assert printed.startswith("all: 9 seeds, 2 with a verdict (blocked 1, effect_persists 1); no verdict: ")
    assert "effect_not_reproduced 1" in printed and "realworld-direct: 5 seeds" in printed


def test_an_audit_written_before_the_chain_trace_is_refused(tmp_path):
    old = _write(tmp_path, "old", [_row("x", "blocked", affected_harmless={"measured": True, "handled": True})])
    import pytest
    with pytest.raises(SystemExit, match="rerun `vexds audit fixed`"):
        fixed_audit.main(["--part", f"synthetic-direct={old}", "--out", str(tmp_path / "out")])
