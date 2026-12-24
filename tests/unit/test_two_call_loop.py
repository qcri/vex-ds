"""The two-call synthesis loop (build/run.py::two_call_loop) and the rule that
decides which target to regenerate (blame).

Everything is stubbed -- the model call (`synthesize`) and the verifier -- so
these run offline. They pin what the design promises: a PoC-side rejection costs
a PoC regeneration, not an app regeneration, and the budgets bound each target.
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from vexds.build import run
from vexds.build.synth import SynthResult, TargetProvenance
from vdyn_fakes import run_obs, v_dyn as fake_v_dyn


def _breakdown(*, spec=True, stat=True, stat_required=True, runnable=True,
               effect=False, admitted=False, poc_client=None, failed=()):
    """`poc_client`: None = no reading, "clean", "violated" (the script acted itself) or
    "unmeasured"; `failed`: the row's failed predicates, [(run, predicate)]."""
    client = {None: None, "clean": True, "violated": False, "unmeasured": None}[poc_client]
    actions = [{"event": "open", "target": "/tmp/vexds_watch/x"}] if poc_client == "violated" else []
    x_a = run_obs("x_a", started=runnable, eff=["fs_region"] if effect else [], client=client,
                  poc_actions=actions)
    return SimpleNamespace(
        v_spec=SimpleNamespace(ok=spec), v_stat=SimpleNamespace(ok=stat),
        v_stat_required=stat_required,
        v_dyn=fake_v_dyn(ok=admitted, failed=failed, x_a=x_a),
        admitted=admitted)


# --------------------------------------------------------------------------
# blame
# --------------------------------------------------------------------------


@pytest.mark.parametrize("kwargs,expected", [
    (dict(), "poc"),                                  # app sound, nothing happened
    (dict(spec=False), "app"),                        # no call to the sink
    (dict(stat=False), "app"),                        # static analysis never saw it
    (dict(stat=False, stat_required=False), "poc"),   # ...unless V_stat is advisory
    (dict(runnable=False), "app"),                    # never started
    (dict(effect=True, failed=[("x_a", "Pass_eps_order")]), "app"),  # effect without the sink before it
    (dict(poc_client="violated", failed=[("x_a", "Client")]), "poc"),  # the script acted itself
    (dict(poc_client="violated", effect=True, failed=[("x_a", "Client")]), "poc"),  # ...an effect seen too
    (dict(poc_client="clean", effect=True, failed=[("x_a", "Pass_eps_order")]), "app"),  # not from the sink
    (dict(poc_client="unmeasured"), "poc"),           # no reading: falls through
    (dict(poc_client="violated", runnable=False), "app"),  # an app that never ran comes first
    (dict(failed=[("x_h", "notEff")]), "poc"),        # the harmless input was an exploit
    (dict(failed=[("x_h", "Ok")]), "app"),            # the app fails the harmless input
    (dict(failed=[("x_h", "notEff")], effect=True), "poc"),
    # the chain stopped inside a sound P with no effect: the PoC's input fell short (Jawed,
    # 12-23); with an effect, P made it without the chain: the app's
    (dict(failed=[("x_a", "Pass_H_c")]), "poc"),
    (dict(failed=[("x_a", "Pass_c_P_order")]), "poc"),
    (dict(failed=[("x_a", "Pass_H_c")], effect=True), "app"),
    (dict(failed=[("x_a", "Pass_F_c")], effect=True), "app"),
    # the app fails the harmless input: before any PoC fallback, not before the PoC's own faults
    (dict(failed=[("x_a", "Pass_eps"), ("x_h", "Ok")]), "app"),
    (dict(failed=[("x_a", "Pass_F_c"), ("x_h", "Ok")]), "app"),
    (dict(failed=[("x_a", "Pass_recv"), ("x_h", "Ok")]), "app"),
    (dict(poc_client="violated", failed=[("x_a", "Client"), ("x_h", "Ok")]), "poc"),
    (dict(failed=[("x_h", "Ok"), ("x_h", "notEff")]), "poc"),
    # Client not measured with an effect: nothing shows the library made it, the PoC's
    (dict(poc_client="unmeasured", effect=True, failed=[("x_a", "Client")]), "poc"),
    # the harmless input never arrived: the PoC's; P skipped c_P / api_c for it: the app's
    (dict(failed=[("x_h", "Pass_recv")], effect=True), "poc"),
    (dict(failed=[("x_h", "Pass_api_c")], effect=True), "app"),
])
def test_blame(kwargs, expected):
    assert run.blame(_breakdown(**kwargs)) == expected


def test_a_pocs_failure_to_deliver_does_not_blame_a_running_app():
    """PR #33 review: the app started (`runnable` is the APP's liveness, Recv's delivery is
    not part of it) and the PoC delivered nothing, so no effect: the PoC's fault, and
    the app is kept while only the PoC is regenerated."""
    v = _breakdown(runnable=True, failed=[("x_a", "Pass_recv"), ("x_a", "Pass_eps")])
    assert run.blame(v) == "poc"


# --------------------------------------------------------------------------
# the loop
# --------------------------------------------------------------------------


class Script:
    """Canned model + verifier: records every call, returns scripted verdicts."""

    def __init__(self, verdicts, app_fails=0, poc_fails=0):
        self.verdicts = list(verdicts)
        self.app_fails, self.poc_fails = app_fails, poc_fails
        self.calls: list[str] = []
        self.staged: list[str] = []

    def synthesize(self, seed, target, given=None, **_):
        self.calls.append(target)
        if target == "app":
            if self.app_fails:
                self.app_fails -= 1
                raise ValueError("unusable app")
            n = self.calls.count("app")
            return SynthResult(app_files={"app.py": f"app{n}\n"},
                               per_target={"app": TargetProvenance("rho_app_v1", "m", "b", 10, 5)})
        if self.poc_fails:
            self.poc_fails -= 1
            raise ValueError("unusable poc")
        n = self.calls.count("poc")
        return SynthResult(poc_py=f"poc{n}\n",
                           per_target={"poc": TargetProvenance("rho_poc_v1", "m", "b", 20, 8)})

    @contextmanager
    def candidate(self, app):
        def attempt(pair):
            self.staged.append(f"{app.app_py.strip()}+{pair.poc_py.strip()}")
            return self.verdicts.pop(0)
        yield attempt, "state-of-" + app.app_py.strip()


@pytest.fixture
def script(monkeypatch):
    def make(verdicts, **kw):
        s = Script(verdicts, **kw)
        monkeypatch.setattr(run, "synthesize", s.synthesize)
        # The canned PoCs are not Python; the --benign check has its own tests below.
        monkeypatch.setattr(run, "knows_benign_source", lambda src: True)
        return s
    return make


SEED = SimpleNamespace(seed_id="x", cve=SimpleNamespace(location=SimpleNamespace(fq_call="yaml.full_load")))


def _loop(s, retry_app, retry_poc):
    return run.two_call_loop(SEED, retry_app, retry_poc, candidate=s.candidate)


def test_first_pair_admitted(script):
    s = script([_breakdown(admitted=True)])
    out = _loop(s, 5, 3)
    assert s.calls == ["app", "poc"]
    assert out["synth"].app_py == "app1\n" and out["synth"].poc_py == "poc1\n"
    assert out["state"] == "state-of-app1"
    rec = out["attempts"][0]
    assert rec["admitted"] and rec["attempt"] == 0 and rec["poc_kind"] == "script"
    assert rec["app_tokens"] == [10, 5] and rec["poc_tokens"] == [20, 8]
    assert (rec["prompt_tokens"], rec["completion_tokens"]) == (30, 13)


def test_a_poc_failure_regenerates_only_the_poc(script):
    s = script([_breakdown(), _breakdown(admitted=True)])      # blame -> poc, then admitted
    out = _loop(s, 5, 3)
    assert s.calls == ["app", "poc", "poc"]                    # ONE app, TWO pocs
    assert s.staged == ["app1+poc1", "app1+poc2"]              # same app, new script
    assert out["synth"].poc_py == "poc2\n"
    # the app's cost is charged once, to the first pair
    assert out["attempts"][0]["app_tokens"] == [10, 5]
    assert out["attempts"][1]["app_tokens"] == [0, 0]


def test_an_app_failure_regenerates_the_app(script):
    s = script([_breakdown(runnable=False), _breakdown(admitted=True)])
    out = _loop(s, 5, 3)
    assert s.calls == ["app", "poc", "app", "poc"]
    assert s.staged == ["app1+poc1", "app2+poc2"]
    assert out["synth"].app_py == "app2\n"


def test_the_poc_budget_is_per_app(script):
    s = script([_breakdown()] * 6)
    out = _loop(s, 2, 3)
    assert s.calls.count("app") == 2 and s.calls.count("poc") == 6
    assert out["synth"] is None and len(out["attempts"]) == 6


def test_the_app_budget_bounds_app_generations(script):
    s = script([_breakdown(spec=False)] * 4)
    out = _loop(s, 4, 3)
    assert s.calls.count("app") == 4 and s.calls.count("poc") == 4   # an app fault breaks the poc loop
    assert out["synth"] is None


def test_an_unusable_app_response_is_an_attempt_and_uses_an_app_try(script):
    s = script([_breakdown(admitted=True)], app_fails=2)
    out = _loop(s, 3, 3)
    assert s.calls == ["app", "app", "app", "poc"]
    assert [a["ok_synth"] for a in out["attempts"]] == [False, False, True]
    assert out["attempts"][0]["target"] == "app" and "app:" in out["attempts"][0]["error"]


def test_an_unusable_poc_response_is_an_attempt_and_uses_a_poc_try(script):
    s = script([_breakdown(admitted=True)], poc_fails=2)
    out = _loop(s, 3, 3)
    assert s.calls == ["app", "poc", "poc", "poc"]
    assert [a["ok_synth"] for a in out["attempts"]] == [False, False, True]
    # the app was generated once and not charged again
    assert out["attempts"][0]["app_tokens"] == [10, 5]


def test_record_indexes_are_unique_and_ordered(script):
    s = script([_breakdown(), _breakdown(runnable=False), _breakdown(admitted=True)])
    out = _loop(s, 3, 3)
    assert [a["attempt"] for a in out["attempts"]] == list(range(len(out["attempts"])))


def test_a_verifier_error_twice_stops_the_seed_without_new_model_calls(script):
    """PR #33 review: an infra error says nothing about the app or the PoC, so it
    must not buy a regeneration. The same pair is tried once more, then the seed stops."""
    s = script([])
    tries = []
    @contextmanager
    def exploding(app):
        def attempt(pair):
            tries.append(pair.poc_py)
            raise RuntimeError("docker build failed")
        yield attempt, None
    out = run.two_call_loop(SimpleNamespace(seed_id="x"), 2, 3, candidate=exploding)
    assert s.calls == ["app", "poc"]
    assert tries == ["poc1\n", "poc1\n"]                 # the same pair, twice
    assert out["synth"] is None and len(out["attempts"]) == 1
    assert out["attempts"][0]["error"].startswith("verify: RuntimeError")


def test_a_transient_verifier_error_retries_the_same_pair(script):
    s = script([])
    calls = []
    @contextmanager
    def flaky(app):
        def attempt(pair):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("port still bound")
            return _breakdown(admitted=True)
        yield attempt, "st"
    out = run.two_call_loop(SimpleNamespace(seed_id="x"), 2, 3, candidate=flaky)
    assert s.calls == ["app", "poc"] and out["synth"] is not None


def test_an_exception_in_the_loop_reaches_the_candidate_context(script, monkeypatch):
    """PR #33 review: the context is entered with `with`, not by hand."""
    script([_breakdown()])
    seen = []
    @contextmanager
    def watching(app):
        def attempt(pair):
            return _breakdown()
        try:
            yield attempt, None
        except Exception as exc:
            seen.append(type(exc).__name__)
            raise
    def boom(v):
        raise KeyError("blame failed")
    monkeypatch.setattr(run, "blame", boom)
    with pytest.raises(KeyError):
        run.two_call_loop(SimpleNamespace(seed_id="x"), 1, 1, candidate=watching)
    assert seen == ["KeyError"]


def test_a_candidate_that_cannot_be_staged_is_an_app_attempt(script):
    s = script([])
    @contextmanager
    def cannot_stage(app):
        raise RuntimeError("image build failed")
        yield
    out = run.two_call_loop(SimpleNamespace(seed_id="x"), 2, 3, candidate=cannot_stage)
    assert s.calls == ["app", "app"]
    assert all("stage:" in a["error"] for a in out["attempts"])


def test_rejected_pairs_are_archived_with_their_script(script, tmp_path, monkeypatch):
    monkeypatch.setattr(run.dbmod, "verdict_summary", lambda v: {"admitted": v.admitted})
    s = script([_breakdown(), _breakdown(admitted=True)])
    run.two_call_loop(SEED, 2, 2, candidate=s.candidate,
                      seed_dir=tmp_path)
    rejected = tmp_path / "D_rej" / "synth.attempt-0"
    assert (rejected / "poc.py").read_text() == "poc1\n"
    assert (rejected / "code" / "app.py").read_text() == "app1\n"


# --------------------------------------------------------------------------
# metrics
# --------------------------------------------------------------------------


def test_the_synth_block_splits_cost_by_target(script):
    s = script([_breakdown(), _breakdown(admitted=True)])
    out = _loop(s, 5, 3)
    block = run._synth_block(out["attempts"], out["synth"], 5.0, 25.0)
    assert block["n_attempts"] == 2 and block["admitted"] and block["retries_to_first_affected"] == 1
    assert block["poc_kind"] == "script"
    assert block["by_target"]["app"]["prompt_tokens"] == 10 and block["by_target"]["app"]["calls"] == 1
    assert block["by_target"]["poc"]["prompt_tokens"] == 40 and block["by_target"]["poc"]["calls"] == 2
    assert block["prompt_tokens"] == 50 and block["completion_tokens"] == 21
    assert block["cost_usd"] == pytest.approx(
        (block["by_target"]["app"]["cost_usd"] + block["by_target"]["poc"]["cost_usd"]))


def test_the_synth_block_of_a_failed_seed(script):
    block = run._synth_block([], None, 5.0, 25.0)
    assert block["admitted"] is False and block["n_attempts"] == 0
    assert block["retries_to_first_affected"] is None and block["poc_kind"] is None


# ---- PR #33 review, round 2: a Docker failure is infrastructure, not the app's -----


def _docker_gate_verdict(monkeypatch, tmp_path, container_result):
    """The real gate.verify on the docker backend, the container call faked."""
    from vexds.sandbox import docker as dockersandbox
    from vexds.verify import gate
    import yaml
    seed = __import__("vexds.spec.models", fromlist=["Seed"]).Seed.model_validate(yaml.safe_load(
        (Path(__file__).resolve().parents[2] / "tests/fixtures/seeds/pyyaml_cve_2020_14343.yaml").read_text()))
    monkeypatch.setattr(dockersandbox, "run_verify_container", lambda image, wd, **k: container_result)
    sb = SimpleNamespace(workdir=tmp_path, backend="docker", docker_image="img")
    return seed, gate.verify(sb, seed, "x = 1\n", expect_affected=True)


@pytest.mark.parametrize("result", [
    {"docker_error": "run timed out"},
    {"docker_error": "empty output"},
    {"docker_error": "no JSON verdict on stdout"},
])
def test_a_docker_failure_is_marked_as_infrastructure(monkeypatch, tmp_path, result):
    _, v = _docker_gate_verdict(monkeypatch, tmp_path, result)
    assert v.admitted is False and v.infra_error and result["docker_error"] in v.infra_error


def test_a_memory_kill_stays_the_programs_fault(monkeypatch, tmp_path):
    _, v = _docker_gate_verdict(monkeypatch, tmp_path, {"docker_error": "empty output", "exit_code": 137})
    assert v.admitted is False and v.infra_error is None


def test_a_docker_timeout_stops_the_seed_without_paying_for_a_new_app(monkeypatch, tmp_path, script):
    """The reviewer's repro: every container run times out. Before the fix this
    regenerated the app 5 times (10 model calls) and blamed each on the app."""
    from vexds.verify import gate
    s = script([])
    seed, _ = _docker_gate_verdict(monkeypatch, tmp_path, {"docker_error": "run timed out"})
    sb = SimpleNamespace(workdir=tmp_path, backend="docker", docker_image="img")
    launches = []

    @contextmanager
    def candidate(app):
        def attempt(pair):
            launches.append(pair.poc_py)
            return gate.verify(sb, seed, app.app_py, expect_affected=True)
        yield attempt, None

    out = run.two_call_loop(seed, 5, 3, candidate=candidate)
    assert s.calls == ["app", "poc"]            # one app, one PoC: no regeneration
    assert launches == ["poc1\n", "poc1\n"]     # the same pair, twice
    assert out["synth"] is None and len(out["attempts"]) == 1
    assert "infrastructure" in out["attempts"][0]["error"]
    assert out["attempts"][0].get("blame") is None


def test_a_memory_kill_is_blamed_on_the_app_and_regenerates_it(monkeypatch, tmp_path, script):
    from vexds.verify import gate
    s = script([])
    seed, _ = _docker_gate_verdict(monkeypatch, tmp_path,
                                   {"docker_error": "empty output", "exit_code": 137})
    sb = SimpleNamespace(workdir=tmp_path, backend="docker", docker_image="img")

    @contextmanager
    def candidate(app):
        yield (lambda pair: gate.verify(sb, seed, app.app_py, expect_affected=True)), None

    run.two_call_loop(seed, 2, 3, candidate=candidate)
    assert s.calls == ["app", "poc", "app", "poc"]   # blamed on the app: the app is redone


# --------------------------------------------------------------------------
# a staged app (given_app) and the PoC context (2026-11-03-poc-context)
# --------------------------------------------------------------------------


STAGED = SynthResult(app_files={"app.py": "staged\n", "pkg/main.py": "x\n"},
                     per_target={"app": TargetProvenance.staged()})


def _with_contexts(s):
    seen = []
    inner = s.synthesize

    def synthesize(seed, target, given=None, **kw):
        seen.append(kw.get("context"))
        return inner(seed, target, given=given, **kw)
    return synthesize, seen


def test_a_staged_app_is_never_generated_and_each_poc_learns_why(script, monkeypatch):
    s = script([_breakdown(), _breakdown(admitted=True)])
    feedback = []
    inner = s.synthesize
    monkeypatch.setattr(run, "synthesize", lambda seed, target, given=None, **kw: (
        feedback.append(kw.get("feedback")), inner(seed, target, given=given, **kw))[1])
    out = run.two_call_loop(SEED, 5, 3, candidate=s.candidate, given_app=STAGED)
    assert s.calls == ["poc", "poc"]                       # no app call at all
    assert s.staged == ["staged+poc1", "staged+poc2"]
    assert feedback[0] is None and feedback[1] and "did not appear" in feedback[1][0]
    assert out["synth"].app_files == STAGED.app_files and out["synth"].poc_py == "poc2\n"
    assert out["attempts"][0]["app_tokens"] == [0, 0]       # the staged app costs nothing


def test_a_staged_app_at_fault_stops_the_loop(script):
    s = script([_breakdown(spec=False)])                    # blame -> app
    out = run.two_call_loop(SEED, 5, 3, candidate=s.candidate, given_app=STAGED)
    assert s.calls == ["poc"] and out["synth"] is None and len(out["attempts"]) == 1


def test_the_poc_context_is_read_once_and_given_to_every_poc(script, monkeypatch):
    s = script([_breakdown(), _breakdown(), _breakdown(admitted=True)])
    synthesize, seen = _with_contexts(s)
    monkeypatch.setattr(run, "synthesize", synthesize)
    reads = []
    ctx = object()
    run.two_call_loop(SEED, 5, 3, candidate=s.candidate,
                      poc_context=lambda: reads.append(1) or ctx)
    assert reads == [1]                                     # read once, after staging
    assert seen == [None, ctx, ctx, ctx]                    # the app call gets none


def test_a_poc_context_value_is_passed_as_is(script, monkeypatch):
    s = script([_breakdown(admitted=True)])
    synthesize, seen = _with_contexts(s)
    monkeypatch.setattr(run, "synthesize", synthesize)
    ctx = SimpleNamespace(library_source="src")
    run.two_call_loop(SEED, 5, 3, candidate=s.candidate, poc_context=ctx)
    assert seen[1] is ctx


# --------------------------------------------------------------------------
# a verdict V_dyn refused before any run
# --------------------------------------------------------------------------


@pytest.mark.parametrize("refusal", ["chain_incomplete", "no_row"])
def test_a_refused_verdict_blames_the_seed(refusal):
    """Nothing ran (runs=[], so `runnable` is False): not "the app did not start", and
    not V_spec either; the table's blame for the refusal, the seed."""
    from vexds.store import rejection
    v = SimpleNamespace(v_spec=SimpleNamespace(ok=False), v_stat=SimpleNamespace(ok=False),
                        v_stat_required=True, admitted=False, v_dyn=fake_v_dyn(refused=refusal))
    assert not v.v_dyn.runnable
    assert run.blame(v) == run.TARGET_SEED
    assert rejection.blamed(run.blame(v)) == rejection.BLAMED_BY_CAUSE[refusal] == "seed"


@pytest.mark.parametrize("failed", [
    [("x_a", "Pass_F_c_unlocated")],
    [("x_a", "Client"), ("x_h", "Pass_api_c_unlocated")],       # the PoC's own fault too
    [("x_a", "Pass_c_P_unlocated"), ("x_h", "Ok"), ("x_h", "Pass_api_c_unlocated")],   # and the app's
])
@pytest.mark.parametrize("spec", [True, False])
def test_a_chain_point_lib_lacks_stops_the_seed(script, tmp_path, monkeypatch, failed, spec):
    """No app and no PoC can reach a point the seed names and Lib does not have, whatever
    else failed: the first attempt stops the seed's SYNTH, blamed on it (Mohannad's #189
    review)."""
    import json
    from vexds.store import rejection
    monkeypatch.setattr(run.dbmod, "verdict_summary", lambda v: {
        "v_spec_ok": v.v_spec.ok, "v_stat_ok": v.v_stat.ok, "v_dyn_ok": v.v_dyn.ok,
        "admitted": v.admitted, "evidence": {"v_dyn": v.v_dyn.to_dict()}})
    verdict = SimpleNamespace(v_spec=SimpleNamespace(ok=spec), v_stat=SimpleNamespace(ok=True),
                              v_stat_required=True, admitted=False,
                              v_dyn=fake_v_dyn(ok=False, failed=failed))
    s = script([verdict, _breakdown(admitted=True)])
    out = run.two_call_loop(SEED, 3, 3, candidate=s.candidate, seed_dir=tmp_path)
    assert s.staged == ["app1+poc1"] and out["synth"] is None
    assert [a["blame"] for a in out["attempts"]] == ["seed"]
    rec = json.loads((tmp_path / "D_rej" / "synth.attempt-0" / rejection.FILE).read_text())
    want = next(f"{r}:{n}" for r, n in failed if n.endswith("_unlocated") and "c_P" not in n)
    assert (rec["rej_cause"], rec["rej_blamed"]) == (want, "seed")


@pytest.mark.parametrize("failed, cause, target", [
    ([("x_a", "Pass_c_P_unlocated"), ("x_h", "Pass_c_P_unlocated")], "x_a:Pass_c_P_unlocated", "app"),
    ([("x_a", "Pass_c_P_unlocated"), ("x_h", "Ok")], "x_a:Pass_c_P_unlocated", "app"),
    ([("x_a", "Client"), ("x_h", "Pass_c_P_unlocated")], "x_a:Client", "poc"),
    ([("x_a", "Pass_eps"), ("x_h", "Ok"), ("x_h", "Pass_c_P_unlocated")], "x_h:Ok", "app"),
])
def test_a_wrapper_function_the_tracer_cannot_trace_is_the_apps(failed, cause, target):
    """c_P of a transitive seed is M.f, and SYNTH writes M: with no Python code to trace (a C
    callable, a partial) the app is regenerated, the seed goes on. It decides where the
    app's other c_P causes do (Jawed, 2026-12-24)."""
    from vexds.store import rejection
    causes = [f"{r}:{n}" for r, n in failed]
    assert rejection.seed_cause(causes) is None
    assert rejection.deciding_cause(causes) == cause
    assert run.blame(_breakdown(failed=failed)) == target
    ordinary = [c.replace("_unlocated", "") for c in causes]
    assert rejection.deciding_cause(ordinary, effect=True) == cause.replace("_unlocated", "")


@pytest.mark.parametrize("refusal", ["chain_incomplete", "no_row"])
def test_a_refused_verdict_stops_the_seed_and_is_recorded_with_its_cause(script, tmp_path,
                                                                         monkeypatch, refusal):
    """A refusal before any run cannot be fixed by a new app or PoC: the first one stops
    the seed's SYNTH (no further model call), and the attempt goes to D_rej with the
    refusal as its cause, blamed on the seed."""
    import json
    from vexds.store import rejection
    monkeypatch.setattr(run.dbmod, "verdict_summary", lambda v: {
        "v_spec_ok": v.v_spec.ok, "v_stat_ok": v.v_stat.ok, "v_dyn_ok": v.v_dyn.ok,
        "admitted": v.admitted, "evidence": {"v_dyn": v.v_dyn.to_dict()}})
    refused = SimpleNamespace(v_spec=SimpleNamespace(ok=True), v_stat=SimpleNamespace(ok=True),
                              v_stat_required=True, admitted=False,
                              v_dyn=fake_v_dyn(refused=refusal))
    s = script([refused, _breakdown(admitted=True)])
    out = run.two_call_loop(SEED, 3, 3, candidate=s.candidate, seed_dir=tmp_path)
    assert s.calls == ["app", "poc"] and s.staged == ["app1+poc1"]
    assert out["synth"] is None and len(out["attempts"]) == 1
    assert out["attempts"][0]["blame"] == "seed"
    rec = json.loads((tmp_path / "D_rej" / "synth.attempt-0" / rejection.FILE).read_text())
    assert (rec["rej_cause"], rec["rej_blamed"]) == (refusal, "seed")
