"""The coding-agent baseline (build/baseline.py, #193/#194), offline.

OpenCode and V are stubbed: a fake runner plays the sessions (it writes /work/poc.py as a
session would) and a fake sandbox and `verify` stand in for V's container. They pin what
#194 asks for: the prompt holds SYNTH's facts and none of V's checks, the post-session
check uses up a try without a V run and tells the next session why, the stop rule is
SYNTH's, and an admitted pair lands in the usual store layout marked baseline-opencode.
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.build import baseline as B
from vexds.build import run
from vdyn_fakes import v_dyn as fake_v_dyn

HERE = Path(__file__).resolve().parent
SEED_ID = "pyyaml-cve-2020-14343"
APP = "import yaml\n\ndef handle(body):\n    return yaml.full_load(body)\n"
GOOD_POC = ("import sys, yaml\nif '--benign' in sys.argv:\n    print('a: 1')\n"
            "else:\n    print('!!python/object/apply:os.system [\"id\"]')\n")


@pytest.fixture(autouse=True)
def _seeds(monkeypatch):
    monkeypatch.setattr(run, "SEEDS_DIR", HERE.parent / "fixtures" / "seeds")


@pytest.fixture()
def seed():
    return run.load_seed(run._seed_path(SEED_ID))


# ------------------------------------------------------------------ the prompt and the rules

def test_the_prompt_holds_synths_facts_and_none_of_vs_checks(seed):
    p = B.task_prompt(seed, {"app.py": APP})
    assert "yaml.load" in p and "pyyaml==5.3.1" in p  # the sink, from SYNTH's own facts
    assert "THE EFFECT YOU MUST CAUSE" in p and "/work/poc.py" in p and "AGENTS.md" in p
    for v in ("V_spec", "V_stat", "V_dyn", "Pass_", "verdict", "admitted", "fix commit",
              "Output strict JSON", "shown below"):
        assert v not in p, v
    assert APP not in p                               # the app is in /work, not pasted


def test_feedback_after_a_rejection_is_synths_and_points_at_the_last_poc(seed):
    p = B.task_prompt(seed, {"app.py": APP}, feedback=["the effect did not appear"],
                      previous_poc="print(1)\n")
    assert "the effect did not appear" in p and "last rejected poc.py is still in /work" in p


def test_agents_md_lists_the_lock_and_the_two_rules(seed):
    md = B.agents_md(seed, ["PyYAML"])
    assert "PyYAML" in md and "5.3.1" in md and "standard library" in md and "app's files" in md


def test_the_opencode_config_turns_off_skill_and_question_and_reads_the_key_from_env():
    c = B.opencode_config("m1")
    assert c["model"] == "qcri/m1" and c["tools"] == {"skill": False, "question": False}
    assert c["permission"]["bash"] == c["permission"]["edit"] == "allow"
    opts = c["provider"]["qcri"]["options"]
    assert opts == {"baseURL": "{env:VEXDS_BASELINE_BASE_URL}", "apiKey": "{env:VEXDS_BASELINE_API_KEY}"}
    assert c["autoupdate"] is False and c["share"] == "disabled"


def test_the_image_drops_vs_code_and_runs_opencode_as_a_plain_user():
    d = B.baseline_dockerfile("vexds-cve:x")
    assert d.startswith("FROM vexds-cve:x\n")
    rm = next(line for line in d.splitlines() if line.startswith("RUN rm -rf"))
    assert all(p in rm for p in B.V_PATHS)
    assert f"USER {B.AGENT_USER}" in d and "opencode.json" in d and "node_modules" in d


# ------------------------------------------------------------------ the post-session check

def test_imports_of_the_standard_library_and_the_lock_pass():
    code = "import os, json\nfrom urllib import request\nimport yaml.constructor\n"
    assert B.import_problems(code, frozenset({"yaml"})) == []


def test_an_import_outside_the_lock_is_named_with_its_line():
    bad = B.import_problems("import os\nimport requests\n", frozenset({"yaml"}))
    assert len(bad) == 1 and "`requests` (line 2)" in bad[0]


def test_a_dunder_import_is_caught_and_a_relative_import_is_not_a_package():
    assert B.import_problems("m = __import__('requests')\n", frozenset())
    assert B.import_problems("from . import helper\n", frozenset()) == []


def test_a_poc_that_does_not_parse_is_reported():
    bad = B.import_problems("def (:\n", frozenset())
    assert bad and "does not parse" in bad[0]


def test_check_session(tmp_path):
    given = {"app.py": APP, "lib/util.py": "X = 1\n"}
    for rel, t in given.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(t)
    assert "did not write" in B.check_session(tmp_path, given, frozenset({"yaml"}))
    (tmp_path / "poc.py").write_text(GOOD_POC)
    assert B.check_session(tmp_path, given, frozenset({"yaml"})) is None
    (tmp_path / "lib/util.py").write_text("X = 2\n")
    assert "lib/util.py" in B.check_session(tmp_path, given, frozenset({"yaml"}))
    (tmp_path / "lib/util.py").unlink()
    assert "lib/util.py" in B.check_session(tmp_path, given, frozenset({"yaml"}))


def test_lock_names():
    lock = "# frozen\nPyYAML==5.3.1\nrequests[socks]==2.0 ; python_version>'3'\n-e .\n\n"
    assert B.lock_names(lock) == ["PyYAML", "requests"]


def test_session_tokens_sum_the_assistant_messages():
    ex = {"messages": [
        {"info": {"role": "user"}},
        {"info": {"role": "assistant", "tokens": {"input": 10, "output": 3, "reasoning": 1,
                                                  "cache": {"read": 5, "write": 0}}}},
        {"info": {"role": "assistant", "tokens": {"input": 7, "output": 2}}}]}
    assert B.session_tokens(ex) == {"in": 17, "out": 5, "reasoning": 1, "cache_read": 5, "cache_write": 0}


# ------------------------------------------------------------------ the loop, end to end

class FakeRunner:
    """Plays one session per `run`: `actions[i](work)` is what session i does to /work."""

    def __init__(self, work: Path, actions):
        self.work, self.model, self.actions = work, "m1", list(actions)
        self.prompts: list[str] = []

    def run(self, try_no, prompt):
        self.prompts.append(prompt)
        self.actions.pop(0)(self.work)
        return B.Session(try_no, session_id=f"ses_{try_no}", tokens_in=100, tokens_out=10, seconds=1.0)


def write_poc(text):
    return lambda work: (work / "poc.py").write_text(text)


def _verdict(*, admitted=False, spec=True, refused=None):
    from vexds.verify.gate import VerdictBreakdown, VSpecResult, VStatResult
    dyn = (fake_v_dyn(refused=refused) if refused else
           fake_v_dyn(ok=admitted, failed=() if admitted else [("x_a", "Pass_eps")], detail="dyn"))
    return VerdictBreakdown(v_spec=VSpecResult(ok=spec, detail="spec", location_calls_found=1),
                            v_stat=VStatResult(ok=True, detail="stat", rule="B506", issues_for_rule=1, raw={}),
                            v_dyn=dyn)


@pytest.fixture()
def harness(tmp_path, monkeypatch):
    """Runs `run_seed_poc_only` on the pyyaml seed with a stored app, the fake runner, a
    fake sandbox and canned verdicts. Returns (outcome, runner, verified pocs, out dir)."""
    monkeypatch.setattr(run, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(run, "baseline_state", lambda v: "ok")
    code = tmp_path / "rebuild" / SEED_ID / "synth" / "code"
    code.mkdir(parents=True)
    (code / "app.py").write_text(APP)

    def go(actions, verdicts):
        verified, box = [], {}
        wd = tmp_path / "sandbox"
        wd.mkdir(exist_ok=True)

        @contextmanager
        def sandbox(seed):
            yield SimpleNamespace(workdir=wd, docker_image="vexds-cve:x")

        def fake_verify(sb, seed, app_py, expect_affected):
            assert app_py == APP and expect_affected
            verified.append((sb.workdir / "poc.py").read_text())
            return verdicts.pop(0)

        def factory(sb, out_dir, names):
            box["runner"] = FakeRunner(out_dir / "work", actions)
            return box["runner"], frozenset({"yaml"})

        monkeypatch.setattr(run, "verify", fake_verify)
        out = tmp_path / "out"
        o = B.run_seed_poc_only(SEED_ID, out, tmp_path / "rebuild", model="m1",
                                runner_factory=factory, sandbox_factory=sandbox)
        return o, box["runner"], verified, out / SEED_ID
    return go


def test_a_failed_check_uses_a_try_without_v_and_the_next_session_is_told_why(harness):
    o, runner, verified, out = harness(
        [write_poc("import requests\n"), write_poc(GOOD_POC)], [_verdict(admitted=True)])
    assert o.status == "admitted" and o.tries == 2
    assert verified == [GOOD_POC]                     # only the second try reached V
    assert "`requests`" not in runner.prompts[0] and "`requests`" in runner.prompts[1]
    m = json.loads((out / "metrics.json").read_text())
    assert m["generator"] == "baseline-opencode" and m["flow"] == "poc-only"
    assert m["totals"] == {"sessions": 2, "v_judgments": 1, "tokens_in": 200, "tokens_out": 20,
                           "seconds": 2.0, "cost_usd": None}
    assert m["attempts"][0]["error"].startswith("check: ")
    assert (out / "D" / "baseline-opencode" / "code" / "app.py").read_text() == APP
    assert (out / "shared" / "poc.py").read_text() == GOOD_POC
    rej = json.loads((out / "D_rej" / "synth.attempt-0" / "rejection.json").read_text())
    assert (rej.get("rej_cause"), rej.get("rej_blamed")) == ("baseline_check", "poc")


def test_an_agent_that_edits_the_app_is_refused_before_v(harness):
    def edit_app(work):
        (work / "app.py").write_text(APP + "# patched\n")
        (work / "poc.py").write_text(GOOD_POC)
    o, runner, verified, _ = harness([edit_app] * 3, [])
    assert o.status == "rejected" and o.tries == 3 and verified == []
    assert "app's files (app.py)" in runner.prompts[1]


def test_three_poc_rejections_end_the_seed_copy(harness):
    o, runner, verified, out = harness([write_poc(GOOD_POC)] * 3, [_verdict()] * 3)
    assert o.status == "rejected" and o.tries == 3 and len(verified) == 3
    assert len(runner.prompts) == 3 and not (out / "D").exists()


@pytest.mark.parametrize("v", [_verdict(spec=False), _verdict(refused="no_row")],
                         ids=["app-blamed", "seed-refused"])
def test_a_rejection_the_poc_cannot_fix_stops_the_seed(harness, v):
    o, runner, verified, _ = harness([write_poc(GOOD_POC)] * 3, [v])
    assert o.status == "rejected" and o.tries == 1 and len(runner.prompts) == 1


def test_a_seed_without_a_stored_app_is_skipped(tmp_path, monkeypatch):
    o = B.run_seed_poc_only(SEED_ID, tmp_path / "out", tmp_path / "empty", model="m1",
                            runner_factory=lambda *a: pytest.fail("no session"),
                            sandbox_factory=lambda s: pytest.fail("no sandbox"))
    assert o.status == "skipped"


def test_a_transitive_seed_is_skipped(tmp_path):
    o = B.run_seed_poc_only("pyyaml-cve-2020-14343-transitive", tmp_path / "out", tmp_path,
                            model="m1", runner_factory=lambda *a: pytest.fail("no session"))
    assert o.status == "skipped"


def test_a_check_error_is_its_own_cause_and_not_an_infrastructure_error():
    from vexds.store import rejection
    assert rejection.synth_cause(None, "check: poc.py imports `requests`") == rejection.BASELINE_CHECK
    assert rejection.synth_cause(None, "poc does not handle --benign") == rejection.UNVERIFIED
    assert not rejection.is_infra_error({"verdict": None, "error": "check: x"})
    assert rejection.is_unverified("check: poc.py imports `requests`")
    assert rejection.is_unverified("poc.py does not handle --benign")
    assert not rejection.is_unverified("poc: ValueError: x")


def test_registered_as_a_command():
    from vexds.cli.commands import COMMANDS
    assert ("baseline", "vexds.build.baseline:main") in [e[:2] for e in COMMANDS[None]]


def test_the_cli_needs_the_proxy_settings(monkeypatch, tmp_path):
    for k in (B.ENV_BASE_URL, B.ENV_API_KEY, B.ENV_MODEL):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(SystemExit):
        B.main([SEED_ID, "--reuse-app", str(tmp_path), "--out", str(tmp_path / "o")])


# ------------------------------------------------------------------ the full flow's template, the pin

def test_the_full_flow_template_has_both_targets_and_none_of_vs_checks(seed):
    p = B.task_prompt_full(seed)
    assert "Rules for app.py" in p and "Rules for poc.py" in p and "yaml.safe_load" in p
    assert "/work/app.py and /work/poc.py" in p
    for v in ("V_spec", "V_stat", "V_dyn", "Pass_", "Output strict JSON", "shown below"):
        assert v not in p, v
    assert "app.py" in B.agents_md(seed, ["PyYAML"], full=True)
    assert "do not edit the app" not in B.agents_md(seed, ["PyYAML"], full=True)


PIN = B.Pin("pyyaml", "5.3.1", "yaml")


@pytest.mark.parametrize("rec,bad", [
    (None, None),                                                 # no probe (stopped): not a failure
    ({"version": "5.3.1", "origin": "/usr/local/lib/python3.11/site-packages/yaml/__init__.py"}, None),
    ({"version": "6.0.1", "origin": "/usr/local/lib/python3.11/site-packages/yaml/__init__.py"}, "6.0.1"),
    ({"version": "5.3.1", "origin": "/work/yaml/__init__.py"}, "/work/yaml"),
    ({"version": "5.3.1", "origin": "/home/agent/.local/lib/python3.11/site-packages/yaml/__init__.py"}, ".local"),
])
def test_pin_problem(rec, bad):
    got = B.pin_problem(rec, PIN)
    assert (got is None) if bad is None else (bad in got)


def test_the_session_reads_the_pin_back_in_its_own_container(tmp_path, monkeypatch):
    monkeypatch.setattr("vexds.sandbox.docker.host_user", lambda: "1000:1000")
    r = B.OpenCodeRunner("img", tmp_path / "w", tmp_path / "h", model="m1", pin=PIN)
    cmd = r._docker("n", "run", "hi", probe_to="p.json")
    i = cmd.index("--entrypoint")
    assert cmd[i + 1] == "sh" and "opencode \"$@\"" in cmd[i + 4] and "pyyaml yaml" in cmd[i + 4]
    assert cmd[-2:] == ["run", "hi"] and "--user" in cmd and "1000:1000" in cmd
    plain = r._docker("n", "export", "ses_1", env=False)
    assert plain[plain.index("--entrypoint") + 1] == "opencode"
    assert B.ENV_API_KEY not in plain                 # export needs no key


def test_a_changed_pin_uses_a_try_without_v(harness, monkeypatch):
    records = iter([{"version": "6.0.1", "origin": "/x/yaml/__init__.py"},
                    {"version": "5.3.1", "origin": "/x/yaml/__init__.py"}])
    monkeypatch.setattr(FakeRunner, "pin", PIN, raising=False)
    monkeypatch.setattr(FakeRunner, "pin_record", lambda self, n: next(records), raising=False)
    o, runner, verified, _ = harness([write_poc(GOOD_POC)] * 2, [_verdict(admitted=True)])
    assert o.status == "admitted" and o.tries == 2 and verified == [GOOD_POC]
    assert "6.0.1" in runner.prompts[1]
