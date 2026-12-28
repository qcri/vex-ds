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
T_SEED_ID = "pyyaml-cve-2020-14343-transitive"
T_VIA = "config_ingest.parse_config"
T_APP = "import config_ingest\n\ndef handle(body):\n    return config_ingest.parse_config(body)\n"
T_M = "import yaml\n\ndef parse_config(body):\n    return yaml.full_load(body)\n"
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


def test_the_opencode_config_turns_off_skill_question_and_task_and_reads_the_key_from_env():
    c = B.opencode_config("m1")
    assert c["enabled_providers"] == ["qcri"]         # not OpenCode's own openai provider
    # task: a subagent's tokens are in a session of its own, which the totals would miss
    assert c["model"] == "qcri/m1" and c["tools"] == {"skill": False, "question": False, "task": False}
    assert c["permission"]["bash"] == c["permission"]["edit"] == "allow"
    opts = c["provider"]["qcri"]["options"]
    assert opts == {"baseURL": "{env:OPENAI_BASE_URL}", "apiKey": "{env:OPENAI_API_KEY}"}
    assert c["autoupdate"] is False and c["share"] == "disabled"


def test_the_image_drops_vs_code_and_runs_opencode_as_a_plain_user():
    d = B.baseline_dockerfile("vexds-cve:x")
    assert d.startswith("FROM vexds-cve:x\n")
    rm = next(line for line in d.splitlines() if line.startswith("RUN rm -rf"))
    assert all(p in rm for p in B.V_PATHS)
    assert f"USER {B.AGENT_USER}" in d and "opencode.json" in d and "models.json" in d
    assert "procps" in d                              # pkill, so agents need no /proc scans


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
    assert B.session_tokens(ex) == {"in": 22, "out": 6, "reasoning": 1, "cache_read": 5, "cache_write": 0}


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

    def freeze(seed, stage):                          # V's image, frozen
        lock = Path(stage) / "requirements.lock"
        lock.write_text("pyyaml==5.3.1\n")
        return lock
    monkeypatch.setattr(run, "_freeze_dependencies", freeze)
    monkeypatch.setattr(run, "_write_closure_manifests", lambda seed, out_dir: None)
    # The transitive copy: the app, the packaged wrapper M and the closure's lock.
    frozen = tmp_path / "rebuild" / T_SEED_ID
    for rel, text in {"D/synth/code/app.py": T_APP, "shared/requirements.lock": "pyyaml==5.3.1\n",
                      "shared/poc.py": "STORED_POC = 1\n",
                      "shared/deps/config-ingest/pyproject.toml": "[project]\nname='config-ingest'\n",
                      "shared/deps/config-ingest/config_ingest/__init__.py": T_M,
                      "seed.json": json.dumps({"cve": {"location": {"reach_via": [T_VIA]}}})}.items():
        (frozen / rel).parent.mkdir(parents=True, exist_ok=True)
        (frozen / rel).write_text(text)

    def go(actions, verdicts, seed_id=SEED_ID, **kw):
        verified, box = [], {}
        wd = tmp_path / "sandbox"
        wd.mkdir(exist_ok=True)

        @contextmanager
        def sandbox(seed):
            box["seed"] = seed
            yield SimpleNamespace(workdir=wd, docker_image="vexds-cve:x")

        def fake_verify(sb, seed, app_py, expect_affected):
            assert app_py == (APP if seed_id == SEED_ID else T_APP) and expect_affected
            verified.append((sb.workdir / "poc.py").read_text())
            return verdicts.pop(0)

        def factory(sb, out_dir, names):
            box["runner"] = FakeRunner(out_dir / "work", actions)
            box["runner"].names, box["runner"].judged = names, box["seed"]
            return box["runner"], frozenset({"yaml"})

        monkeypatch.setattr(run, "verify", fake_verify)
        out = tmp_path / "out"
        o = B.run_seed_poc_only(seed_id, out, tmp_path / "rebuild", model="m1",
                                runner_factory=factory, sandbox_factory=sandbox, **kw)
        return o, box.get("runner"), verified, out / seed_id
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
                           "tokens_reasoning": 0, "tokens_cache_read": 0, "tokens_cache_write": 0,
                           "seconds": 2.0, "cost_usd": None}
    assert m["synth"]["attempts"][0]["error"].startswith("check: ") and m["synth"]["admitted"]
    assert (out / "D" / "synth" / "code" / "app.py").read_text() == APP
    assert (out / "shared" / "requirements.lock").read_text() == "pyyaml==5.3.1\n"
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
    o, runner, verified, out = harness([write_poc(GOOD_POC + f"# {i}\n") for i in range(3)],
                                       [_verdict()] * 3)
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


def test_a_transitive_seed_runs_over_its_stored_closure(harness):
    seen = {}

    def session(work):
        seen.update({p.relative_to(work).as_posix(): p.read_text() for p in work.rglob("*") if p.is_file()})
        write_poc(GOOD_POC)(work)
    o, runner, verified, out = harness([session], [_verdict(admitted=True)], T_SEED_ID)
    assert o.status == "admitted" and verified == [GOOD_POC]
    # the agent sees the app and M's source, never the stored PoC
    assert seen["app.py"] == T_APP and seen["config_ingest/__init__.py"] == T_M
    assert not any("STORED_POC" in t for t in seen.values()) and "poc.py" not in seen
    assert "config_ingest/__init__.py" in runner.prompts[0]
    assert runner.names == ["pyyaml", "config-ingest"]          # the lock, and M beside it
    # V judged the stored closure, M installed as a dependency
    app = runner.judged.app
    assert app.source.endswith("D/synth/code/") and app.deps.endswith("shared/deps/")
    assert app.library_pin == "pyyaml==5.3.1"
    assert (out / "D/synth/code/app.py").read_text() == T_APP
    assert not (out / "D/synth/code/config_ingest").exists()
    assert (out / "shared/deps/config-ingest/config_ingest/__init__.py").read_text() == T_M
    assert (out / "D/synth/sample.json").is_file()


def test_a_direct_seed_uses_the_lock_stored_with_its_app(harness, monkeypatch, tmp_path):
    """V's image installs the versions the app was admitted with, not today's: both the sandbox
    and the freeze get the stored lock. Without one, the seed resolves as before."""
    frozen = []
    real = run._freeze_dependencies

    def freeze(seed, stage):
        frozen.append(seed.library.lockfile)
        return real(seed, stage)
    monkeypatch.setattr(run, "_freeze_dependencies", freeze)
    stored = tmp_path / "rebuild" / SEED_ID / "shared" / "requirements.lock"
    stored.parent.mkdir()
    stored.write_text("pyyaml==5.3.1\n")
    o, runner, _, _ = harness([write_poc(GOOD_POC)], [_verdict(admitted=True)])
    assert o.status == "admitted"
    assert runner.judged.library.lockfile == str(stored.resolve()) and frozen == [str(stored.resolve())]


def test_a_direct_seed_without_a_stored_lock_resolves_as_before(harness):
    _, runner, _, _ = harness([write_poc(GOOD_POC)], [_verdict(admitted=True)])
    assert runner.judged.library.lockfile is None


@pytest.mark.parametrize("recorded", [True, False], ids=["recorded", "no-record"])
def test_the_app_keeps_the_record_of_the_build_that_wrote_it(harness, tmp_path, recorded):
    """As --reuse-app does (#182): the sample says which model and prompt wrote the given app;
    every field is null when that build kept no record."""
    record = {"prompt_id": "rho_app_v1", "model": "claude-opus-4-6", "version": 3,
              "prompt_sha": "ab12", "temperature": None}
    if recorded:
        (tmp_path / "rebuild" / SEED_ID / "synth" / "sample.json").write_text(
            json.dumps({"provenance": {"synth": {"app": record}}}))
    o, _, _, out = harness([write_poc(GOOD_POC)], [_verdict(admitted=True)])
    assert o.status == "admitted" and o.metrics["app_from"] == "rebuild"
    synth = json.loads((out / "D" / "synth" / "sample.json").read_text())["provenance"]["synth"]
    assert synth["app"] == (record if recorded else dict.fromkeys(record))
    assert synth["poc"]["prompt_id"] == "baseline-opencode" and synth["poc"]["model"] == "m1"


def test_an_agent_that_edits_the_wrapper_is_refused_before_v(harness):
    def edit(work):
        (work / "config_ingest" / "__init__.py").write_text(T_M + "# x\n")
        write_poc(GOOD_POC)(work)
    o, runner, verified, _ = harness([edit] * 3, [], T_SEED_ID)
    assert o.status == "rejected" and verified == []
    assert "config_ingest/__init__.py" in runner.prompts[1]


def test_a_seed_v_cannot_check_is_refused_before_any_session(harness, monkeypatch):
    monkeypatch.setattr(run, "chain_problem", lambda seed: "no harmful_calls")
    o, runner, verified, out = harness([], [])
    assert o.status == "refused" and runner is None and not out.exists()


def test_the_reports_read_an_admitted_seed(harness, tmp_path):
    """The parent is stored as `vexds build` stores one: paper.py and rq1.py read it."""
    from vexds.evaluate.metrics import paper
    from vexds.store import db
    (tmp_path / "out").mkdir()
    conn = db.connect(tmp_path / "out" / "vexds.db")
    o, _, _, out = harness([write_poc(GOOD_POC + "# 1\n"), write_poc(GOOD_POC)],
                           [_verdict(), _verdict(admitted=True)],
                           recorder=db.Recorder(conn, tmp_path / "out"), cost_in=1.0, cost_out=2.0)
    assert o.status == "admitted"
    sample = json.loads((out / "D" / "synth" / "sample.json").read_text())
    assert sample["vex"]["statements"][0]["status"] == "affected"
    assert sample["provenance"]["synth"]["poc"]["prompt_id"] == "baseline-opencode"
    assert [paper._label(x) for x in paper._samples(out)] == ["affected"]
    facts = paper.synth_facts(out)
    assert facts["pocs"] == 2 and facts["failed_attempts"] == 1 and not facts["synth_crashed"]
    assert facts["cost_usd"] == pytest.approx(0.0002, abs=1e-4)
    rows = conn.execute("SELECT store, step, COUNT(*) FROM programs GROUP BY store, step").fetchall()
    assert {tuple(r) for r in rows} == {("D", "synth", 1), ("D_rej", "synth", 1)}
    assert conn.execute("SELECT status FROM runs").fetchone()[0] == "ok"
    conn.close()
    agg = run.aggregate([o.metrics], 1.0, 2.0)
    assert agg["n_seeds_synth_admitted"] == 1 and agg["yields"]["synth_attempts"] == 2


# ------------------------------------------------------------------ the model service fails

@pytest.mark.parametrize("problems,sessions", [(["down"], 0), ([None, "down"], 1)],
                         ids=["before-a-session", "found-after-a-timeout"])
def test_a_dead_model_service_is_not_a_rejection(harness, monkeypatch, problems, sessions):
    left = list(problems)
    monkeypatch.setattr(FakeRunner, "service_problem", lambda self: left.pop(0), raising=False)
    real = FakeRunner.run

    def run_(self, n, prompt):
        s = real(self, n, prompt)
        s.status = "timeout"
        return s
    monkeypatch.setattr(FakeRunner, "run", run_)
    o, runner, verified, out = harness([lambda w: None], [])
    assert o.status == "error" and len(o.sessions) == sessions and verified == []
    assert (out / "error.json").is_file() and not (out / "metrics.json").exists()
    assert not (out / "D_rej").exists()


def test_a_session_the_service_ended_stops_the_seed(harness, monkeypatch):
    monkeypatch.setattr(FakeRunner, "log_problem", lambda self, n: "the model never answered" if n else None,
                        raising=False)
    o, runner, verified, _ = harness([write_poc(GOOD_POC), lambda w: None], [_verdict()])
    assert o.status == "error" and len(verified) == 1            # the old poc.py is not judged again


def test_a_timeout_with_the_service_up_is_the_agents(harness, monkeypatch):
    monkeypatch.setattr(FakeRunner, "service_problem", lambda self: None, raising=False)
    real = FakeRunner.run

    def run_(self, n, prompt):
        s = real(self, n, prompt)
        s.status = "timeout"
        return s
    monkeypatch.setattr(FakeRunner, "run", run_)
    o, runner, verified, _ = harness([lambda w: None, write_poc(GOOD_POC)], [_verdict(admitted=True)])
    assert o.status == "admitted" and o.tries == 2 and "did not write" in runner.prompts[1]


def test_an_unchanged_poc_is_not_judged_twice(harness):
    o, runner, verified, _ = harness([write_poc(GOOD_POC), lambda w: None, lambda w: None], [_verdict()])
    assert o.status == "rejected" and o.tries == 3 and len(verified) == 1
    assert "did not change poc.py" in runner.prompts[2]


@pytest.mark.parametrize("events,bad", [
    ([{"type": "step_start"}, {"type": "text"}, {"type": "step_finish"}], None),
    ([{"type": "text"}, {"type": "error", "error": {"name": "APIError"}}], "APIError"),
    ([{"type": "error", "error": {}}, {"type": "text"}], None),          # it recovered
    ([{"type": "step_start"}], "never answered"),
    ([], "never answered"),
])
def test_session_problem(tmp_path, events, bad):
    log = tmp_path / "s.jsonl"
    log.write_text("".join(json.dumps(e) + "\n" for e in events) + "not json\n")
    got = B.session_problem(log)
    assert got is None if bad is None else bad in got


def _record(error=None, parts=(), earlier=()):
    return {"messages": [{"info": {"role": "user"}}, *earlier,
                         {"info": {"role": "assistant", "error": error}, "parts": list(parts)}]}


ANSWER = {"type": "text", "text": "hi"}


@pytest.mark.parametrize("error,service", [
    ({"name": "ProviderAuthError", "data": {"message": "no key"}}, True),
    ({"name": "APIError", "data": {"message": "Connection reset by server"}}, True),
    ({"name": "APIError", "data": {"message": "bad key", "statusCode": 401}}, True),
    ({"name": "APIError", "data": {"message": "slow down", "statusCode": 429}}, True),
    ({"name": "APIError", "data": {"message": "oops", "statusCode": 503}}, True),
    ({"name": "APIError", "data": {"message": "Budget has been exceeded!", "statusCode": 400}}, True),
    ({"name": "UnknownError", "data": {"message": "The socket connection was closed"}}, True),
    ({"name": "ContextOverflowError", "data": {"message": "too long"}}, False),
    ({"name": "MessageOutputLengthError", "data": {}}, False),
    ({"name": "APIError", "data": {"message": "invalid request", "statusCode": 400}}, False),
    ({"name": "UnknownError", "data": {"message": "bad tool call"}}, False),
])
def test_only_the_services_errors_end_the_seed(tmp_path, error, service):
    """Read from the session's record: the event log lost its last events (here, all)."""
    got = B.session_problem(tmp_path / "none.jsonl", _record(error, [ANSWER]))
    assert (got is not None and error["name"] in got) if service else got is None


def test_a_session_that_recovered_or_never_answered(tmp_path):
    log = tmp_path / "none.jsonl"
    down = {"name": "APIError", "data": {"statusCode": 503}}
    earlier = [{"info": {"role": "assistant", "error": down}, "parts": []}]
    assert B.session_problem(log, _record(None, [ANSWER], earlier)) is None
    assert "never answered" in B.session_problem(log, _record())
    refused = {"name": "APIError", "data": {"message": "no such model", "statusCode": 400}}
    assert "no such model" in B.session_problem(log, _record(refused))    # and never answered


def test_a_recorded_error_never_shows_the_key(monkeypatch):
    monkeypatch.setenv(B.ENV_API_KEY, "sk-secret")
    got = B.error_text({"name": "APIError", "data": {
        "message": "key sk-secret refused", "statusCode": 401, "responseBody": "BODY"}})
    assert got == "APIError 401: key *** refused"


def test_the_runner_reads_errors_and_tokens_from_the_export(tmp_path, monkeypatch):
    record = _record({"name": "APIError", "data": {"message": "down", "statusCode": 502}}, [ANSWER])
    record["messages"][-1]["info"]["tokens"] = {"input": 100, "output": 8, "reasoning": 2,
                                                "cache": {"read": 50, "write": 0}}

    class Proc:
        returncode = 0

        def __init__(self, cmd, stdout, **kw):
            stdout.write(json.dumps({"type": "text", "sessionID": "ses_1"}) + "\n")

        def communicate(self, input=None, timeout=None):
            return None, ""
    monkeypatch.setattr(B.subprocess, "Popen", Proc)
    monkeypatch.setattr(B.OpenCodeRunner, "export", lambda self, sid: record)
    (tmp_path / "h").mkdir()
    r = B.OpenCodeRunner("img", tmp_path / "w", tmp_path / "h", model="m1")
    s = r.run(0, "go")
    assert (s.tokens_in, s.tokens_out, s.tokens_cache_read, s.tokens_reasoning) == (150, 10, 50, 2)
    assert s.error == "APIError 502: down" and "502" in r.log_problem(0)


@pytest.mark.parametrize("cache,cost", [(None, 0.00022), (0.1, 0.000175)], ids=["upper-bound", "cache-price"])
def test_one_token_count_and_one_cost_in_the_metrics(harness, monkeypatch, cache, cost):
    monkeypatch.setattr(FakeRunner, "run", lambda self, n, prompt: (
        self.actions.pop(0)(self.work),
        B.Session(n, tokens_in=200, tokens_out=10, tokens_cache_read=50))[1])
    o, *_ = harness([write_poc(GOOD_POC)], [_verdict(admitted=True)], cost_in=1.0, cost_out=2.0,
                    cost_cache=cache)
    synth, tot = o.metrics["synth"], o.metrics["totals"]
    assert synth["prompt_tokens"] == tot["tokens_in"] == 200 and tot["tokens_cache_read"] == 50
    assert synth["completion_tokens"] == tot["tokens_out"] == 10
    assert synth["cost_usd"] == synth["by_target"]["poc"]["cost_usd"] == tot["cost_usd"] == pytest.approx(cost)
    assert o.metrics["cost_rate"]["usd_per_mtok_cache_read"] == cache


def test_proxy_problem_never_shows_the_key(monkeypatch):
    monkeypatch.setenv(B.ENV_BASE_URL, "http://127.0.0.1:9/v1")
    monkeypatch.setenv(B.ENV_API_KEY, "sk-secret")
    got = B.proxy_problem(timeout_s=2)
    assert got and "sk-secret" not in got


@pytest.mark.parametrize("code,names", [
    ("import importlib\nimportlib.import_module('requests.adapters')\n", {"requests"}),
    ("from importlib import import_module as im\nim('requests')\n", {"requests"}),
    ("import importlib as i\ni.import_module(name='requests')\n", {"requests"}),
    ("import importlib\nimportlib.import_module('json')\n", set()),
    ("import importlib\nn = input()\nimportlib.import_module(n)\n", set()),       # not readable here
])
def test_dynamic_imports_are_checked(code, names):
    problems = B.import_problems(code, frozenset())
    assert len(problems) == len(names) and all(f"`{n}`" in p for n, p in zip(names, problems))


def test_lock_modules_matches_distribution_names(monkeypatch):
    monkeypatch.setattr("vexds.build.manifests.installed", lambda image: (
        {}, {"yaml": ["PyYAML"], "ruamel": ["ruamel.yaml"], "pip": ["pip"]}, "3.8.1"))
    assert B.lock_modules("img", ["pyyaml", "ruamel_yaml"]) == {"yaml", "ruamel"}


def test_the_runner_mounts_absolute_paths(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r = B.OpenCodeRunner("img", Path("out/w"), Path("out/h"), model="m1")
    assert f"{tmp_path}/out/w:/work" in r._docker("n", "run")


@pytest.mark.parametrize("extra,uid", [(["--cost-in", "1"], 1000), (["--cost-cache", "1"], 1000), ([], 0)],
                         ids=["one-price", "cache-price-alone", "root"])
def test_the_cli_refuses(monkeypatch, tmp_path, extra, uid):
    for k in (B.ENV_BASE_URL, B.ENV_API_KEY, B.ENV_MODEL):
        monkeypatch.setenv(k, "x")
    monkeypatch.setattr(B.os, "getuid", lambda: uid)
    with pytest.raises(SystemExit):
        B.main([SEED_ID, "--reuse-app", str(tmp_path), "--out", str(tmp_path / "o"), *extra])
    assert not (tmp_path / "o").exists()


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


def test_the_export_is_read_from_a_file_and_removed(tmp_path, monkeypatch):
    """A pipe cuts the record at 64 KB (seen on 8 of 30 sessions, 2026-12-24)."""
    share = tmp_path / "h" / "share"
    share.mkdir(parents=True)
    record = {"messages": [{"info": {"role": "user"}, "parts": [{"type": "text", "text": "x" * 70000}]}]}
    seen = {}

    def fake(cmd, **kw):
        seen["cmd"] = cmd
        (share / ".vexds-export-ses_1.json").write_text("Exporting\n" + json.dumps(record))
        return SimpleNamespace(returncode=seen.get("rc", 0), stderr="boom")
    monkeypatch.setattr(B.subprocess, "run", fake)
    r = B.OpenCodeRunner("img", tmp_path / "w", tmp_path / "h", model="m1")
    assert r.export("ses_1") == record and not list(share.iterdir())
    assert seen["cmd"][-1] == "ses_1" and ".vexds-export-ses_1.json" in seen["cmd"][-3]
    assert B.ENV_API_KEY not in seen["cmd"]
    seen["rc"] = 1
    with pytest.raises(RuntimeError, match="boom"):
        r.export("ses_1")
    assert not list(share.iterdir())


def test_a_changed_pin_uses_a_try_without_v(harness, monkeypatch):
    records = iter([{"version": "6.0.1", "origin": "/x/yaml/__init__.py"},
                    {"version": "5.3.1", "origin": "/x/yaml/__init__.py"}])
    monkeypatch.setattr(FakeRunner, "pin", PIN, raising=False)
    monkeypatch.setattr(FakeRunner, "pin_record", lambda self, n: next(records), raising=False)
    o, runner, verified, _ = harness([write_poc(GOOD_POC)] * 2, [_verdict(admitted=True)])
    assert o.status == "admitted" and o.tries == 2 and verified == [GOOD_POC]
    assert "6.0.1" in runner.prompts[1]


def test_the_session_image_tag_follows_the_cve_image_id_not_only_its_name():
    a = B.baseline_image_tag("vexds-cve:x", "m1", "id1")
    assert a == B.baseline_image_tag("vexds-cve:x", "m1", "id1")
    assert a != B.baseline_image_tag("vexds-cve:x", "m1", "id2")      # rebuilt under the same name
    assert a != B.baseline_image_tag("vexds-cve:x", "m2", "id1")
    assert a.startswith("vexds-baseline:opencode")


# ------------------------------------------------------------------ the full flow (#198)

F_APP = "import yaml\nfrom http.server import HTTPServer\n\ndef handle(body):\n    return yaml.load(body)\n"
F_T_APP = "import config_ingest\n\ndef handle(body):\n    return config_ingest.parse_config(body)\n"
F_M = "import yaml\n\ndef parse_config(body):\n    return yaml.load(body)\n"


def write_files(files):
    """A session that writes these files into /work."""
    def act(work):
        for rel, text in files.items():
            (work / rel).parent.mkdir(parents=True, exist_ok=True)
            (work / rel).write_text(text)
    return act


def _synthetic_transitive(seed):
    """The fixture transitive seed as RQ1's synthetic ones are: no wrapper named, no app."""
    s = seed.model_copy(deep=True)
    s.cve.location.reach_via = []
    s.app = None
    return s


@pytest.fixture()
def full(tmp_path, monkeypatch):
    """Runs `run_seed_full` with the fake runner, a fake sandbox, canned verdicts and a fake
    naming step. Returns (outcome, runner, V's calls, out dir, box)."""
    monkeypatch.setattr(run, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(run, "baseline_state", lambda v: "ok")
    monkeypatch.setattr(run, "_write_closure_manifests", lambda seed, out_dir: None)
    bases = []
    monkeypatch.setattr(B, "_session_base_image", lambda seed, lock: bases.append(
        (seed.app.deps, lock.read_text())) or "vexds-app:lock-only")
    published = []
    monkeypatch.setattr(run, "_refuse_a_published_wrapper_name",
                        lambda seed: published.append(seed.cve.location.reach_via))

    def freeze(seed, stage):
        Path(stage).mkdir(parents=True, exist_ok=True)
        lock = Path(stage) / "requirements.lock"
        lock.write_text("pyyaml==5.3.1\n")
        return lock
    monkeypatch.setattr(run, "_freeze_dependencies", freeze)
    real_load = run.load_seed

    def load(path):
        s = real_load(path)
        return _synthetic_transitive(s) if s.seed_id == T_SEED_ID else s
    monkeypatch.setattr(run, "load_seed", load)

    def go(actions, verdicts, seed_id=SEED_ID, name=None, sandbox_error=None, control_error=None, **kw):
        # sandbox_error: raised by each build of the agent's closure (a list: one per build,
        # None builds); control_error: by the build without the agent's code
        errors = sandbox_error if isinstance(sandbox_error, list) else None
        verified, box = [], {"sandboxes": [], "named": [], "published": published, "bases": bases}
        wd = tmp_path / "sandbox"
        wd.mkdir(exist_ok=True)

        @contextmanager
        def sandbox(seed):
            box["sandboxes"].append(seed)
            if seed.app is not None and seed.app.deps:
                if "/control/" in str(seed.app.source):
                    box.setdefault("controls", 0)
                    box["controls"] += 1
                    d = Path(seed.app.deps)
                    d = d if d.is_absolute() else tmp_path / d
                    box.setdefault("control_deps", []).append(
                        {p.relative_to(d).as_posix(): p.read_text() for p in d.rglob("*") if p.is_file()})
                    if control_error:
                        raise control_error
                elif errors is not None:
                    if errors and (e := errors.pop(0)):
                        raise e
                elif sandbox_error:
                    raise sandbox_error
            yield SimpleNamespace(workdir=wd, docker_image="vexds-cve:x")

        def fake_verify(sb, seed, app_py, expect_affected):
            assert expect_affected
            deps = None
            if seed.app is not None and seed.app.deps:
                d = Path(seed.app.deps)
                d = d if d.is_absolute() else tmp_path / d
                deps = {p.relative_to(d).as_posix(): p.read_text() for p in d.rglob("*") if p.is_file()}
            verified.append({"app": app_py, "poc": (sb.workdir / "poc.py").read_text(), "deps": deps})
            return verdicts.pop(0)

        def factory(base, out_dir, names):
            box["base"], box["names"] = base, names
            box["runner"] = FakeRunner(out_dir / "work", actions)
            return box["runner"], frozenset({"yaml"})

        def namer(seed):
            box["named"].append(seed.seed_id)
            if isinstance(name, Exception):
                raise name
            return {"reach_via": T_VIA, "tries": [{"name": T_VIA, "refused": None}],
                    "model": "m1", "backend": "openai", "prompt_tokens": 7, "completion_tokens": 3}

        monkeypatch.setattr(run, "verify", fake_verify)
        out = tmp_path / "out"
        o = B.run_seed_full(seed_id, out, model="m1", runner_factory=factory, sandbox_factory=sandbox,
                            name_wrapper=namer, **kw)
        return o, box.get("runner"), verified, out / seed_id, box
    return go


def test_full_direct_the_loop_goes_on_after_an_app_rejection_and_admits(full):
    seen = []

    def again(work):                       # the last try's files are still there
        seen.append(sorted(p.name for p in work.iterdir()))
        write_files({"app.py": F_APP + "# 2\n", "poc.py": GOOD_POC})(work)
    o, runner, verified, out, box = full(
        [write_files({"app.py": "import requests\n" + F_APP, "poc.py": GOOD_POC}),
         write_files({"app.py": F_APP, "poc.py": GOOD_POC, "scratch.py": "import requests\n"}),
         again],
        [_verdict(spec=False), _verdict(admitted=True)])
    assert o.status == "admitted" and o.tries == 3
    # the check refused try 0 (the app's import) without V; V judged tries 1 and 2
    assert [v["app"] for v in verified] == [F_APP, F_APP + "# 2\n"]
    assert "app.py imports `requests`" in runner.prompts[1]
    assert "The app was at fault." in runner.prompts[2] and "still in /work" in runner.prompts[2]
    assert seen == [["AGENTS.md", "app.py", "poc.py", "scratch.py"]]
    assert box["base"] == "vexds-cve:x" and box["names"] == ["pyyaml"] and not box["named"]
    m = json.loads((out / "metrics.json").read_text())
    assert m["generator"] == "baseline-opencode" and m["flow"] == "full" and m["tries"] == B.TRIES_FULL
    assert "app_from" not in m and "wrapper_name" not in m
    assert list(m["synth"]["by_target"]) == ["app+poc"]
    assert m["synth"]["prompt_tokens"] == m["synth"]["by_target"]["app+poc"]["prompt_tokens"] == 300
    assert m["totals"]["sessions"] == 3 and m["totals"]["v_judgments"] == 2
    assert [a["blame"] for a in m["synth"]["attempts"]] == ["app", "app", None]
    assert [a["app_try"] for a in m["synth"]["attempts"]] == [0, 1, 2]
    assert (out / "D/synth/code/app.py").read_text() == F_APP + "# 2\n"
    assert not (out / "D/synth/code/scratch.py").exists()        # only the program is kept
    assert (out / "shared/poc.py").read_text() == GOOD_POC
    assert (out / "shared/requirements.lock").read_text() == "pyyaml==5.3.1\n"
    rej0 = json.loads((out / "D_rej/synth.attempt-0/rejection.json").read_text())
    assert (rej0["rej_cause"], rej0["rej_blamed"]) == ("baseline_check", "consumer")
    assert (out / "D_rej/synth.attempt-1/code/app.py").read_text() == F_APP
    agents = (out / "work" / "AGENTS.md").read_text()
    assert "/work/app.py and /work/poc.py are kept" in agents and "do not edit the app" not in agents


def test_full_direct_the_tries_run_out(full):
    o, runner, verified, out, _ = full(
        [write_files({"app.py": F_APP + f"# {i}\n", "poc.py": GOOD_POC}) for i in range(4)],
        [_verdict()] * 4, tries=4)
    assert o.status == "rejected" and o.tries == 4 and len(verified) == 4
    assert not (out / "D").exists() and len(list((out / "D_rej").iterdir())) == 4
    assert "poc.py was at fault." in runner.prompts[1]


def test_full_a_seed_v_refuses_stops_at_once(full):
    o, runner, verified, _, _ = full([write_files({"app.py": F_APP, "poc.py": GOOD_POC})] * 3,
                                     [_verdict(refused="no_row")])
    assert o.status == "rejected" and o.tries == 1 and len(runner.prompts) == 1


def test_full_checks_before_v(full):
    o, runner, verified, out, _ = full(
        [write_files({"poc.py": GOOD_POC}),                          # no app
         write_files({"app.py": F_APP}),                              # poc.py from try 0: judged
         lambda w: (w / "poc.py").write_text("print(1)\n"),           # no --benign
         write_files({"poc.py": GOOD_POC})],                          # the judged pair again
        [_verdict()], tries=4)
    assert o.status == "rejected" and len(verified) == 1
    assert "did not write /work/app.py" in runner.prompts[1]
    assert "--benign" in runner.prompts[3]
    errs = [a["error"] for a in o.metrics["synth"]["attempts"]]
    assert errs[1] is None and errs[3].startswith("check: You changed neither the program nor poc.py")
    assert not (out / "D_rej" / "synth.attempt-0").exists()          # no program to archive
    assert (out / "D_rej" / "synth.attempt-2").is_dir()


def test_full_transitive_names_the_wrapper_first_and_packages_it(full):
    o, runner, verified, out, box = full(
        [write_files({"app.py": F_T_APP, "config_ingest/__init__.py": F_M, "poc.py": GOOD_POC,
                      "config_ingest/__pycache__/x.pyc": "junk"})],
        [_verdict(admitted=True)], seed_id=T_SEED_ID)
    assert o.status == "admitted", o.detail
    assert box["named"] == [T_SEED_ID] and box["published"] == [[T_VIA]]
    # the agent is told the name, in SYNTH's own topology paragraph
    p = runner.prompts[0]
    assert "importable as `config_ingest`" in p and "config_ingest.parse_config" in p
    assert "/work/config_ingest/" in p
    assert "your wrapper `config_ingest`" in (runner.work / "AGENTS.md").read_text()
    assert box["names"] == ["pyyaml"]                                # M is not in the lock
    # the session image: V's image for the lock, without M (the agent's to write)
    assert box["base"] == "vexds-app:lock-only" and box["bases"] == [(None, "pyyaml==5.3.1\n")]
    # V judged the closure packaged as SYNTH packages it: M a dependency with its pyproject
    v = verified[0]
    assert v["app"] == F_T_APP and v["poc"] == GOOD_POC
    assert v["deps"]["config-ingest/config_ingest/__init__.py"] == F_M
    assert 'name = "config-ingest"' in v["deps"]["config-ingest/pyproject.toml"]
    assert not any("__pycache__" in k for k in v["deps"])
    assert (out / "D/synth/code/app.py").read_text() == F_T_APP
    assert not (out / "D/synth/code/config_ingest").exists()
    assert (out / "shared/deps/config-ingest/config_ingest/__init__.py").read_text() == F_M
    assert (out / "shared/requirements.lock").read_text() == "pyyaml==5.3.1\n"
    assert (out / "D/synth/sample.json").is_file()
    m = json.loads((out / "metrics.json").read_text())
    assert m["flow"] == "full" and m["wrapper_name"]["reach_via"] == T_VIA
    assert m["wrapper_name"]["prompt_tokens"] == 7
    assert json.loads((out / "seed.json").read_text())["cve"]["location"]["reach_via"] == [T_VIA]


def test_full_transitive_the_wrapper_must_be_written_and_import_only_the_lock(full):
    bad_m = "import requests, yaml\n\ndef parse_config(body):\n    return yaml.load(body)\n"
    o, runner, verified, out, _ = full(
        [write_files({"app.py": F_T_APP, "poc.py": GOOD_POC}),
         write_files({"config_ingest/__init__.py": bad_m})],
        [], seed_id=T_SEED_ID, tries=2)
    assert o.status == "rejected" and verified == []
    assert "did not write the wrapper package /work/config_ingest/" in runner.prompts[1]
    err = o.metrics["synth"]["attempts"][1]["error"]
    assert "config_ingest/__init__.py imports `requests`" in err and "nor your wrapper `config_ingest`" in err


def test_full_transitive_a_closure_that_does_not_install_uses_the_try(full):
    o, runner, verified, out, box = full(
        [write_files({"app.py": F_T_APP, "config_ingest/__init__.py": F_M, "poc.py": GOOD_POC}),
         write_files({"config_ingest/__init__.py": F_M + "# 2\n"})],
        [], seed_id=T_SEED_ID, tries=2, sandbox_error=RuntimeError("image build failed: V's log"))
    assert o.status == "rejected" and verified == []
    assert B.NOT_INSTALLABLE in runner.prompts[1] and "pip said:\nimage build failed" in runner.prompts[1]
    assert o.metrics["synth"]["attempts"][0]["error"].startswith("stage: ")
    assert box["controls"] == 2                        # one control per uninstallable try


def test_full_transitive_each_control_build_stages_a_new_stand_in(full):
    """#200 review follow-up: the stand-in wrapper changes on every control build, so its
    image (keyed on the wrapper's hash) is built each time, not found from an earlier one."""
    o, runner, verified, out, box = full(
        [write_files({"app.py": F_T_APP, "config_ingest/__init__.py": F_M, "poc.py": GOOD_POC}),
         write_files({"config_ingest/__init__.py": F_M + "# 2\n"})],
        [], seed_id=T_SEED_ID, tries=2, sandbox_error=RuntimeError("image build failed: V's log"))
    a, b = box["control_deps"]
    assert a.keys() == b.keys() and a != b


def test_full_a_failed_naming_step_ends_the_seed_as_error(full):
    o, runner, verified, out, box = full([], [], seed_id=T_SEED_ID, name=ValueError("no usable name"))
    assert o.status == "error" and runner is None and "wrapper name" in o.detail
    assert (out / "error.json").is_file() and not (out / "metrics.json").exists()


def test_full_a_published_wrapper_name_refuses_the_seed(full, monkeypatch):
    def refuse(seed):
        raise ValueError("the wrapper package `config-ingest` is a project on PyPI")
    monkeypatch.setattr(run, "_refuse_a_published_wrapper_name", refuse)
    o, runner, *_ = full([], [], seed_id=T_SEED_ID)
    assert o.status == "refused" and runner is None


def test_full_a_dead_model_service_is_not_a_rejection(full, monkeypatch):
    monkeypatch.setattr(FakeRunner, "log_problem", lambda self, n: "the model never answered" if n else None,
                        raising=False)
    o, runner, verified, out, _ = full(
        [write_files({"app.py": F_APP, "poc.py": GOOD_POC}), lambda w: None], [_verdict()])
    assert o.status == "error" and len(verified) == 1 and len(o.sessions) == 2
    assert (out / "error.json").is_file() and not (out / "metrics.json").exists()


def test_full_a_changed_pin_uses_a_try_without_v(full, monkeypatch):
    records = iter([{"version": "6.0.1", "origin": "/x/yaml/__init__.py"},
                    {"version": "5.3.1", "origin": "/x/yaml/__init__.py"}])
    monkeypatch.setattr(FakeRunner, "pin", PIN, raising=False)
    monkeypatch.setattr(FakeRunner, "pin_record", lambda self, n: next(records), raising=False)
    o, runner, verified, _, _ = full([write_files({"app.py": F_APP, "poc.py": GOOD_POC})] * 2,
                                     [_verdict(admitted=True)])
    assert o.status == "admitted" and o.tries == 2 and len(verified) == 1
    assert "6.0.1" in runner.prompts[1]


def test_full_the_reports_read_an_admitted_seed(full, tmp_path):
    from vexds.evaluate.metrics import paper
    from vexds.store import db
    (tmp_path / "out").mkdir()
    conn = db.connect(tmp_path / "out" / "vexds.db")
    o, _, _, out, _ = full([write_files({"app.py": F_APP + "# 1\n", "poc.py": GOOD_POC}),
                            write_files({"app.py": F_APP, "poc.py": GOOD_POC})],
                           [_verdict(), _verdict(admitted=True)],
                           recorder=db.Recorder(conn, tmp_path / "out"), cost_in=1.0, cost_out=2.0)
    assert o.status == "admitted"
    sample = json.loads((out / "D" / "synth" / "sample.json").read_text())
    assert sample["provenance"]["synth"]["app"]["prompt_id"] == "baseline-opencode"
    assert sample["provenance"]["synth"]["poc"]["prompt_id"] == "baseline-opencode"
    assert [paper._label(x) for x in paper._samples(out)] == ["affected"]
    facts = paper.synth_facts(out)
    assert facts["pocs"] == 2 and facts["apps"] == 2 and facts["failed_attempts"] == 1
    assert facts["cost_usd"] == pytest.approx(0.0002, abs=1e-4)
    rows = conn.execute("SELECT store, step, COUNT(*) FROM programs GROUP BY store, step").fetchall()
    assert {tuple(r) for r in rows} == {("D", "synth", 1), ("D_rej", "synth", 1)}
    conn.close()
    agg = run.aggregate([o.metrics], 1.0, 2.0)
    assert agg["n_seeds_synth_admitted"] == 1 and agg["yields"]["synth_attempts"] == 2


def test_the_transitive_session_image_is_vs_image_for_the_lock_without_m(tmp_path, monkeypatch):
    seed = run.load_seed(run._seed_path(T_SEED_ID))
    lock = tmp_path / "requirements.lock"
    lock.write_text("pyyaml==5.3.1\nflask==2.2.5\n")
    seen = {}

    def ensure(spec, python_version=None):
        src = Path(spec.source)
        seen.update(name=src.name, files=sorted(p.name for p in src.iterdir()), deps=spec.deps,
                    lock=Path(spec.lockfile).read_text(), pin=spec.library_pin)
        return "vexds-app:x"
    monkeypatch.setattr("vexds.sandbox.docker.ensure_app_image", ensure)
    assert B._session_base_image(seed, lock) == "vexds-app:x"
    assert seen == {"name": "session-base", "files": ["requirements.lock"], "deps": None,
                    "lock": lock.read_text(), "pin": "pyyaml==5.3.1"}


def test_check_full_session_reads_only_the_program(tmp_path):
    write_files({"app.py": F_T_APP, "config_ingest.py": "import yaml\n", "poc.py": GOOD_POC,
                 "notes/helper.py": "import requests\n", "AGENTS.md": "x"})(tmp_path)
    files, poc, problem, target = B.check_full_session(tmp_path, "config_ingest", frozenset({"yaml"}))
    assert problem is None and sorted(files) == ["app.py", "config_ingest.py"] and poc == GOOD_POC
    files, _, problem, target = B.check_full_session(tmp_path, None, frozenset({"yaml"}))
    assert "`config_ingest`" in problem and target == "app"      # a direct app may not import it
    (tmp_path / "poc.py").write_text("import requests\n")
    _, _, problem, target = B.check_full_session(tmp_path, "config_ingest", frozenset({"yaml"}))
    assert "poc.py imports `requests`" in problem and target == "poc"


def test_the_full_prompt_for_a_transitive_seed_is_synths_topology():
    seed = run._with_reach_via(_synthetic_transitive(run.load_seed(run._seed_path(T_SEED_ID))), [T_VIA])
    p = B.task_prompt_full(seed)
    assert B.synth_topology(seed) in p and "TOPOLOGY -- P -> M -> L" in p
    assert "/work/app.py, the wrapper package /work/config_ingest/ and /work/poc.py" in p
    for v in ("V_spec", "V_stat", "V_dyn", "Pass_", "Output strict JSON", "shown below", "wrapper_files"):
        assert v not in p, v


@pytest.mark.parametrize("argv,ok", [
    (["--flow", "full"], True),
    (["--flow", "full", "--reuse-app", "x"], False),
    (["--flow", "poc"], False),                       # PoC-only needs a stored build
], ids=["full", "full-with-reuse-app", "poc-without-reuse-app"])
def test_the_cli_flow_full_needs_no_reuse_app(monkeypatch, tmp_path, argv, ok):
    for k in (B.ENV_BASE_URL, B.ENV_API_KEY, B.ENV_MODEL):
        monkeypatch.setenv(k, "x")
    monkeypatch.setattr(B.os, "getuid", lambda: 1000)
    calls = []

    def fake(sid, out, **kw):
        calls.append(kw)
        return B.SeedOutcome(sid, "skipped")
    monkeypatch.setattr(B, "run_seed_full", fake)
    if not ok:
        with pytest.raises(SystemExit):
            B.main([SEED_ID, "--out", str(tmp_path / "o"), *argv])
        return
    assert B.main([SEED_ID, "--out", str(tmp_path / "o"), *argv]) == 0
    assert calls and calls[0]["tries"] == B.TRIES_FULL and calls[0]["timeout_s"] == 30 * 60


# ------------------------------------------------------------------ #195 review fixes

@pytest.mark.parametrize("code", [
    "try:\n    import ujson as json\nexcept ImportError:\n    import json\n",
    "try:\n    import requests\nexcept (ImportError, OSError):\n    requests = None\n",
    "try:\n    from requests import get\nexcept ModuleNotFoundError:\n    get = None\n",
    "def f():\n    try:\n        import requests\n    except Exception:\n        return None\n",
], ids=["alias", "tuple", "from", "nested"])
def test_an_optional_import_is_left_to_v(code):
    assert B.import_problems(code, frozenset()) == []


@pytest.mark.parametrize("code", [
    "try:\n    import requests\nexcept KeyError:\n    pass\n",          # does not catch the import
    "try:\n    pass\nexcept ImportError:\n    import requests\n",      # in the handler: runs bare
], ids=["other-error", "in-handler"])
def test_an_import_a_try_does_not_guard_is_still_refused(code):
    assert "`requests`" in " ".join(B.import_problems(code, frozenset()))


def test_the_app_is_put_back_before_every_session(harness):
    seen = []

    def edit_app(work):
        (work / "app.py").write_text(APP + "print('debug')\n")
        (work / "poc.py").write_text(GOOD_POC)

    def poc_only(work):
        seen.append((work / "app.py").read_text())
        (work / "poc.py").write_text(GOOD_POC + "# 2\n")
    o, runner, verified, _ = harness([edit_app, poc_only], [_verdict(admitted=True)])
    assert seen == [APP]                              # the edit was undone before session 1
    assert o.status == "admitted" and o.tries == 2 and verified == [GOOD_POC + "# 2\n"]
    assert "put back as given" in runner.prompts[1]   # the edit still cost its try


def _killed_first(monkeypatch, kills):
    real, left = FakeRunner.run, [kills]

    def run_(self, n, prompt):
        s = real(self, n, prompt)
        if left[0]:
            left[0] -= 1
            s.status, s.exit_code = "killed", 137
        return s
    monkeypatch.setattr(FakeRunner, "run", run_)


def test_a_killed_session_runs_again_without_using_a_try(harness, monkeypatch):
    _killed_first(monkeypatch, 1)
    o, runner, verified, _ = harness([lambda w: None, write_poc(GOOD_POC)], [_verdict(admitted=True)])
    assert o.status == "admitted" and o.tries == 1 and verified == [GOOD_POC]
    assert [s["status"] for s in o.sessions] == ["killed", "ok"]          # both sessions are counted
    assert runner.prompts[0] == runner.prompts[1]                        # the same task again
    assert o.metrics["totals"]["sessions"] == 2 and o.metrics["totals"]["tokens_in"] == 200


def test_a_session_killed_twice_in_a_row_ends_the_seed_as_an_error(harness, monkeypatch):
    _killed_first(monkeypatch, 2)
    o, runner, verified, out = harness([lambda w: None] * 2, [])
    assert o.status == "error" and "killed" in o.detail and verified == []
    assert not (out / "D_rej").exists()


@pytest.mark.parametrize("rc,status", [(137, "killed"), (143, "killed"), (1, "failed"), (0, "ok")])
def test_the_runner_sends_the_prompt_on_stdin_and_names_a_kill(tmp_path, monkeypatch, rc, status):
    seen = {}

    class Proc:
        returncode = rc

        def __init__(self, cmd, stdin, stdout, **kw):
            seen["cmd"], seen["stdin"] = cmd, stdin

        def communicate(self, input=None, timeout=None):
            seen["input"] = input
            return None, "Killed"
    monkeypatch.setattr(B.subprocess, "Popen", Proc)
    (tmp_path / "h").mkdir()
    s = B.OpenCodeRunner("img", tmp_path / "w", tmp_path / "h", model="m1").run(0, "kill app.py PROMPT")
    assert s.status == status and seen["input"] == "kill app.py PROMPT"
    assert seen["stdin"] == B.subprocess.PIPE and "-i" in seen["cmd"]
    assert not any("PROMPT" in a for a in seen["cmd"])                   # not on the command line
    i = seen["cmd"].index("--memory")
    assert seen["cmd"][i + 1] == B.MEMORY == "8g"


def test_a_log_cut_inside_a_character_is_still_read(tmp_path):
    log = tmp_path / "s.jsonl"
    log.write_bytes(json.dumps({"type": "text", "sessionID": "ses_1"}).encode() + b"\n{\"type\": \"text\", \"t\": \"\xc3")
    assert B._first_session_id(log) == "ses_1"
    assert B.session_problem(log) is None


# ------------------------------------------------------------------ #200 review fixes

def test_full_a_build_that_fails_once_is_built_again_and_the_try_is_not_lost(full):
    o, runner, verified, out, box = full(
        [write_files({"app.py": F_T_APP, "config_ingest/__init__.py": F_M, "poc.py": GOOD_POC})],
        [_verdict(admitted=True)], seed_id=T_SEED_ID, tries=1,
        sandbox_error=[RuntimeError("pypi timed out"), None])
    assert o.status == "admitted" and o.tries == 1 and len(verified) == 1
    assert "controls" not in box


def test_full_a_build_that_fails_without_the_agents_code_too_ends_the_seed_as_an_error(full):
    o, runner, verified, out, box = full(
        [write_files({"app.py": F_T_APP, "config_ingest/__init__.py": F_M, "poc.py": GOOD_POC})] * 15,
        [], seed_id=T_SEED_ID, tries=15, sandbox_error=RuntimeError("pypi unreachable"),
        control_error=RuntimeError("pypi unreachable"))
    assert o.status == "error" and len(runner.prompts) == 1          # not 15 paid sessions
    assert "without the agent's code failed too" in o.detail and (out / "error.json").is_file()


def test_full_vs_last_reason_stays_in_the_prompt_after_sessions_that_change_nothing(full):
    poc = write_files({"app.py": F_APP, "poc.py": GOOD_POC})
    o, runner, verified, out, _ = full([poc] + [lambda w: None] * 4, [_verdict()], tries=5)
    assert len(verified) == 1 and o.status == "rejected"
    reason = runner.prompts[1].split("\n")
    v_line = next(x for x in reason if "at fault" in x)
    assert all(v_line in p for p in runner.prompts[2:])              # 3 no-change sessions later too
    assert "neither the program nor poc.py" in runner.prompts[4]


def test_full_a_killed_session_runs_again_without_using_a_try(full, monkeypatch):
    _killed_first(monkeypatch, 1)
    o, runner, verified, _, _ = full([lambda w: None, write_files({"app.py": F_APP, "poc.py": GOOD_POC})],
                                     [_verdict(admitted=True)], tries=1)
    assert o.status == "admitted" and o.tries == 1
    assert [s["status"] for s in o.sessions] == ["killed", "ok"]


@pytest.mark.parametrize("link", ["app.py", "config_ingest/util.py", "config_ingest/sub", "poc.py"])
def test_full_a_link_in_work_is_refused(tmp_path, link):
    outside = tmp_path / "host"
    outside.mkdir()
    (outside / "secret.py").write_text("HOST = 1\n")
    w = tmp_path / "work"
    (w / "config_ingest").mkdir(parents=True)
    (w / "config_ingest" / "__init__.py").write_text("x = 1\n")
    for rel, text in {"app.py": "import config_ingest\n", "poc.py": GOOD_POC}.items():
        (w / rel).write_text(text)
    target = w / link
    if target.exists():
        target.unlink()
    target.symlink_to(outside if link.endswith("sub") else outside / "secret.py")
    files, _, problem, _ = B.check_full_session(w, "config_ingest", frozenset({"yaml"}))
    assert problem and "symbolic link" in problem and link in problem
    assert not any("HOST" in v for v in files.values())


def test_poc_only_a_poc_that_is_a_link_is_refused(tmp_path):
    (tmp_path / "x.py").write_text("print(1)\n")
    w = tmp_path / "w"
    w.mkdir()
    (w / "poc.py").symlink_to(tmp_path / "x.py")
    assert "symbolic link" in B.check_session(w, {}, frozenset())


def test_full_a_data_file_in_the_wrapper_is_left_out(tmp_path):
    w = tmp_path / "work"
    (w / "config_ingest").mkdir(parents=True)
    (w / "config_ingest" / "__init__.py").write_text("x = 1\n")
    (w / "config_ingest" / "cache.db").write_bytes(b"SQLite\xff\xfe\x00")
    (w / "app.py").write_text("import config_ingest\n")
    files, problem = B.program_files(w, "config_ingest")
    assert problem is None and set(files) == {"app.py", "config_ingest/__init__.py"}


def test_full_an_optional_import_in_the_app_is_left_to_v(tmp_path):
    w = tmp_path / "work"
    w.mkdir()
    (w / "app.py").write_text("try:\n    import ujson as json\nexcept ImportError:\n    import json\n")
    (w / "poc.py").write_text(GOOD_POC)
    assert B.check_full_session(w, None, frozenset({"yaml"}))[2] is None


def test_full_a_refused_wrapper_name_keeps_the_naming_calls_record(full, monkeypatch):
    def refuse(seed):
        raise ValueError("config_ingest is on PyPI")
    monkeypatch.setattr(run, "_refuse_a_published_wrapper_name", refuse)
    o, runner, verified, out, _ = full([], [], seed_id=T_SEED_ID)
    assert o.status == "refused" and runner is None
    rec = json.loads((out / "refused.json").read_text())
    assert rec["wrapper_name"]["prompt_tokens"] == 7 and "PyPI" in rec["refused"]
