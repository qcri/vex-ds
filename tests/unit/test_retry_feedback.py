"""SYNTH's retry feedback (#80, build/feedback.py): a rejected attempt tells the next
attempt at the blamed target why, without saying how any check works (decision 8).

The model and the verifier are stubbed; the feedback builder, the prompt section,
the loop and the container hop run for real.
"""

from __future__ import annotations

import re
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from vexds.build import feedback as fb
from vexds.build import run
from vexds.build.prompt import build_messages, feedback_section
from vexds.build.synth import SynthResult, TargetProvenance
from vexds.spec.models import load_seed
from vexds.paths import REPO_ROOT
from vexds.verify import dyn
from vexds.verify.gate import breakdown_from_container
from vexds.store.progstore import RUN_HARNESS
from vdyn_fakes import run_obs, v_dyn as fake_v_dyn

SEED = SimpleNamespace(seed_id="x", cve=SimpleNamespace(location=SimpleNamespace(
    fq_call="yaml.full_load", reach_via=["cfg.parse"])))
#: What PyYAML 5.3.1 printed for every PoC of the 2026-10-20 pyyaml run (#63): 8 rejected, the 9th admitted.
CONSTRUCTOR_ERROR = (
    "Traceback (most recent call last):\n"
    '  File "app.py", line 9, in do_POST\n'
    "    result = yaml.full_load(body)\n"
    "yaml.constructor.ConstructorError: could not determine a constructor for the tag "
    "'tag:yaml.org,2002:python/object/apply:builtins.open'\n"
    "----------------------------------------")
#: The names of the checks: the predicates of Table 2's rows and the effect channels.
CHECKS = ["Exploit", "Pass_", "Blocked_", "noSite", "Lib_absent", "Args_eq_x_a", "notEff",
          "fs_region", "ssrf_canary", "file_read_canary", "x_a", "x_h"]


def _v(*, spec=True, stat=True, stat_required=True, runnable=True, effect=False,
       admitted=False, failed=(), acted=None, output=None,
       detail="rejected by affected x_a:Pass_eps (no effect event)"):
    """`failed`: the row's failed predicates [(run, predicate)]; `acted`: the PoC's own
    actions on the attack run (Client(PoC) then fails)."""
    x_a = run_obs("x_a", started=runnable, eff=["fs_region"] if effect else [],
                  client=False if acted is not None else True, poc_actions=acted or [])
    failed = list(failed) or [("x_a", "Pass_eps")]
    return SimpleNamespace(
        v_spec=SimpleNamespace(ok=spec), v_stat=SimpleNamespace(ok=stat),
        v_stat_required=stat_required, admitted=admitted,
        v_dyn=fake_v_dyn(ok=False, failed=failed, x_a=x_a, app_output=output, detail=detail))


# --------------------------------------------------------------------------
# The sentences
# --------------------------------------------------------------------------


def test_the_pyyaml_case_tells_the_next_poc_what_the_app_said():
    v = _v(output={"stderr": CONSTRUCTOR_ERROR, "answer": "Exception: HTTP Error 500"})
    assert run.blame(v) == "poc"
    text = fb.retry_feedback(v, "poc", SEED)
    assert text.startswith(fb.EFFECT_DID_NOT_APPEAR)
    assert "python/object/apply" in text and "HTTP Error 500" in text


@pytest.mark.parametrize("kwargs,target,sentence", [
    (dict(spec=False), "app", "did not call `yaml.full_load`"),
    (dict(stat=False), "app", "could not follow"),
    (dict(runnable=False, output={"stderr": "ImportError: no module named x"}), "app",
     fb.APP_DID_NOT_RUN),
    (dict(failed=[("x_h", "Ok")],
          output={"benign_stderr": "NameError: name 'result' is not defined"}), "app",
     fb.APP_FAILED_HARMLESS),
    (dict(effect=True, failed=[("x_a", "Pass_eps_order")]), "app", "did not cause it"),
    (dict(effect=True, failed=[("x_a", "Pass_api_c")]), "app", "did not call `yaml.full_load`"),
    (dict(effect=True, failed=[("x_a", "Pass_H_c")]), "app", fb.LIBRARY_PART_NOT_REACHED.split("`")[0]),
    # the attack stopped inside a sound app with no effect: the PoC, told the step it missed
    (dict(failed=[("x_a", "Pass_c_P")]), "poc", fb.POC_CALL_NOT_REACHED.split("`")[0]),
    (dict(failed=[("x_a", "Pass_api_c_order")]), "poc", fb.POC_CALL_NOT_REACHED.split("`")[0]),
    (dict(failed=[("x_a", "Pass_F_c")]), "poc", fb.POC_ROOT_CAUSE_NOT_REACHED.split("`")[0]),
    (dict(failed=[("x_a", "Pass_H_c_order")]), "poc", fb.POC_SINK_NOT_REACHED),
    (dict(failed=[("x_h", "Pass_c_P")]), "app", "on the harmless input"),
    # M.f has no Python code of its own (SYNTH writes M): the app's, effect or not
    (dict(failed=[("x_a", "Pass_c_P_unlocated")]), "app", "`cfg.parse` must be an ordinary Python function"),
    (dict(effect=True, failed=[("x_a", "Pass_c_P_unlocated")]), "app", "`cfg.parse` must be an ordinary"),
    (dict(failed=[("x_h", "Pass_c_P_unlocated")]), "app", "`cfg.parse` must be an ordinary"),
    (dict(failed=[("x_a", "Pass_eps"), ("x_h", "Ok")]), "app", fb.APP_FAILED_HARMLESS),
    (dict(failed=[("x_h", "Pass_recv")]), "poc", fb.POC_BENIGN_NOT_DELIVERED),
    (dict(acted=[{"event": "open", "target": "/x"}]), "poc", fb.POC_CAUSED_EFFECT),
    (dict(failed=[("x_h", "notEff")]), "poc", fb.POC_BENIGN_HAD_EFFECT),
    (dict(failed=[("x_a", "Pass_recv"), ("x_a", "Pass_eps")]), "poc", fb.POC_NOT_DELIVERED),
    (dict(), "poc", fb.EFFECT_DID_NOT_APPEAR),
])
def test_each_failure_gets_its_sentence(kwargs, target, sentence):
    v = _v(**kwargs)
    assert run.blame(v) == target
    assert sentence in fb.retry_feedback(v, target, SEED)


@pytest.mark.parametrize("cause,kwargs,target,sentence", [
    ("Pass_eps", dict(), "poc", fb.EFFECT_DID_NOT_APPEAR),
    ("Client", dict(effect=True, acted=[{"event": "open", "target": "/x"}]), "poc",
     fb.POC_CAUSED_EFFECT),
    ("Pass_eps_order", dict(effect=True), "app", "did not cause it"),
])
def test_each_reason_exploit_fails_blames_its_target(cause, kwargs, target, sentence):
    """Jawed, 2026-12-22: no effect at all and a PoC that acted itself retry the PoC; an
    effect with no sink hit before it regenerates the app, as BLAMED_BY_CAUSE says."""
    from vexds.store import rejection
    v = _v(failed=[("x_a", cause)], **kwargs)
    assert run.blame(v) == target
    assert rejection.BLAMED_BY_CAUSE[f"x_a:{cause}"] == rejection.BLAMED[target]
    assert sentence in fb.retry_feedback(v, target, SEED)


def test_the_app_failing_a_harmless_input_shows_its_benign_output():
    v = _v(failed=[("x_h", "Ok")],
           output={"stderr": "exploit-run text", "benign_stderr": "NameError: x",
                   "benign_answer": "500 boom"})
    text = fb.retry_feedback(v, "app", SEED)
    assert "NameError: x" in text and "500 boom" in text and "exploit-run text" not in text


# --------------------------------------------------------------------------
# Every key of the blame table: blame(), the feedback and the table agree
# --------------------------------------------------------------------------


#: The feedback's sentences by the target they address (a paragraph's first line is one).
APP_SENTENCES = (fb.SINK_NOT_CALLED, fb.FLOW_NOT_SEEN, fb.APP_DID_NOT_RUN, fb.APP_FAILED_HARMLESS,
                 fb.APP_SKIPPED_CALL_HARMLESS, fb.EFFECT_NOT_FROM_LIBRARY, fb.LIBRARY_PART_NOT_REACHED,
                 fb.WRAPPER_NOT_A_FUNCTION)
POC_SENTENCES = (fb.POC_CAUSED_EFFECT, fb.POC_BENIGN_HAD_EFFECT, fb.POC_NOT_DELIVERED,
                 fb.POC_BENIGN_NOT_DELIVERED, fb.EFFECT_DID_NOT_APPEAR,
                 fb.POC_CALL_NOT_REACHED, fb.POC_ROOT_CAUSE_NOT_REACHED, fb.POC_SINK_NOT_REACHED,
                 fb.POC_NO_BENIGN)
#: Keys a SYNTH verdict cannot carry: set where the attempt is rejected outside V (a PoC
#: without --benign or refused by the baseline's check, two_call_loop; the comment strip,
#: build/run.py), or read only (a pre-#186 fixed run).
_NOT_FROM_A_VERDICT = {"unverified", "baseline_check", "comment_strip", "fixed_run"}


def _table_keys():
    from vexds.store import rejection
    return sorted(k for k in rejection.BLAMED_BY_CAUSE if k not in _NOT_FROM_A_VERDICT)


def _verdict_of(key: str):
    """A minimal rejected verdict whose deciding cause is `key`'s (`<cause>[+effect]`):
    the attack run has the effect when the key says so, when the cause is an effect
    (`Pass_eps_order`), and when the attack passed (an x_h cause)."""
    from vexds.store import rejection
    cause, _, plus = key.partition("+")
    effect = bool(plus) or cause == "x_a:Pass_eps_order" or cause.startswith("x_h:")
    ns = SimpleNamespace
    spec, stat, refused, failed = True, True, None, []
    x_a = dict(eff=["fs_region"] if effect else [])
    if cause == "v_spec":
        spec, failed = False, [("x_a", "Pass_c_P")]
    elif cause == "v_stat":
        stat = False
    elif cause in (rejection.CHAIN_INCOMPLETE, rejection.NO_ROW):
        refused = cause
    else:
        run_name, _, name = cause.partition(":")
        failed = [(run_name, name)]
        if cause == "x_a:Client":       # the PoC acted itself
            x_a.update(client=False, poc_actions=[{"event": "open", "target": "/w/x"}])
        if cause == "x_a:Pass_recv":
            x_a.update(delivered=False)
    return ns(v_spec=ns(ok=spec), v_stat=ns(ok=stat), v_stat_required=True, admitted=False,
              v_dyn=fake_v_dyn(ok=False, failed=failed, refused=refused, x_a=run_obs("x_a", **x_a),
                               app_output={"stderr": "Traceback: boom"})), effect


def test_every_cause_a_verdict_can_carry_is_a_key_here():
    from vexds.store import rejection
    base = {k.partition("+")[0] for k in _table_keys()}
    assert set(rejection.SYNTH_CHECKS) | {rejection.NO_ROW} == base
    assert _NOT_FROM_A_VERDICT < set(rejection.BLAMED_BY_CAUSE)


@pytest.mark.parametrize("key", _table_keys())
def test_blame_and_feedback_follow_the_table(key):
    """For each key of BLAMED_BY_CAUSE: blame() picks the target the table names; the
    feedback for that target speaks to it (an app sentence for the app, a PoC sentence for
    the PoC); and only a missing effect (x_a:Pass_eps) gets the bare "The effect did not
    appear." A refusal stops the seed: no feedback is written (two_call_loop)."""
    from vexds.store import rejection
    v, effect = _verdict_of(key)
    cause = key.partition("+")[0]
    target = run.blame(v)
    assert rejection.blamed(target) == rejection.blamed_by(cause, effect) == rejection.BLAMED_BY_CAUSE[key]
    if target == run.TARGET_SEED:
        return
    first = fb.retry_feedback(v, target, SEED).split("\n")[0]
    sentences = APP_SENTENCES if target == "app" else POC_SENTENCES
    assert first in {s.format(fq_call="yaml.full_load", wrapper="cfg.parse") for s in sentences}, (key, target, first)
    assert (first == fb.EFFECT_DID_NOT_APPEAR) == (key == "x_a:Pass_eps"), (key, first)


def test_client_not_measured_with_an_effect_is_the_scripts():
    """The PoC tracer left no record (poc_actions None, Client not measured) and the effect
    appeared: nothing shows the library made it, so the PoC is retried and told to only
    deliver input; not "the effect did not appear", not the app's "did not cause it"."""
    v = _v(effect=True, failed=[("x_a", "Client")])
    v.v_dyn.runs[0].update(client=None, poc_actions=None)
    assert run.blame(v) == "poc"
    text = fb.retry_feedback(v, "poc", SEED)
    assert text.startswith(fb.POC_CAUSED_EFFECT)
    assert fb.EFFECT_DID_NOT_APPEAR not in text and "did not cause it" not in text


# --------------------------------------------------------------------------
# Decision 8: nothing about the checks
# --------------------------------------------------------------------------


LEAKY = ("x_a:Exploit x_a:Pass_eps (no effect) x_a:Pass_eps_order Blocked_halt_H_c Pass_H_c_order "
         "x_h:notEff noSite_H_c fs_region Blocked_or_noSite")


@pytest.mark.parametrize("kwargs,target", [
    (dict(spec=False), "app"), (dict(stat=False), "app"), (dict(runnable=False), "app"),
    (dict(failed=[("x_h", "Ok")]), "app"), (dict(effect=True), "app"),
    (dict(acted=[{"event": "open", "target": "/x"}]), "poc"),
    (dict(failed=[("x_h", "notEff")]), "poc"),
    (dict(failed=[("x_a", "Pass_recv")]), "poc"), (dict(), "poc"),
])
def test_no_feedback_names_a_check(kwargs, target):
    """Not even when the app's own output contains them, and never the verdict's
    `detail` (which holds every failed predicate's name)."""
    out = {k: f"{LEAKY}\nreal error" for k in ("stderr", "answer", "benign_stderr", "benign_answer")}
    text = fb.retry_feedback(_v(output=out, **kwargs), target, SEED)
    for name in CHECKS:
        assert name not in text, name


def test_every_fixed_sentence_is_free_of_check_words():
    sentences = [getattr(fb, n) for n in dir(fb) if n.isupper() and isinstance(getattr(fb, n), str)]
    assert len(sentences) >= 10
    for s in sentences:
        low = s.lower()
        for word in ["probe", "canary", "nonce", "coverage", "watch", "verif", "tracer"]:
            assert word not in low, (word, s)
        for word in CHECKS:
            assert word not in s, (word, s)


def _client_failed(*actions):
    """A verdict whose script acted itself; `actions` is what `dyn.reported_output` passes on."""
    return _v(acted=list(actions) or [{"event": "brand.new", "target": "x"}],
              output={"poc_actions": list(actions)} if actions else None)


CLI_SEED = SimpleNamespace(**vars(SEED), synth=SimpleNamespace(poc=SimpleNamespace(transport="stdin")))
#: Every event the PoC audit runner can record, read off its source, so an event added there
#: without a sentence here fails `test_every_event_the_runner_records_has_a_plain_sentence`.
RUNNER_EVENTS = sorted(set(re.findall(
    r'"((?:os|shutil|subprocess|ctypes|sqlite3|socket)\.[\w./]+|read_\w+|open)"',
    dyn._POC_AUDIT_RUNNER)))


def test_a_poc_that_wrote_the_payload_is_told_which_file_and_where_it_must_come_from():
    """Studlyf_v2 (2026-11-12): 8 PoCs wrote the pickle to /tmp themselves; the bare sentence
    never said what to change."""
    text = fb.retry_feedback(_client_failed({"event": "open", "target": "/tmp/evil.pickle.gz"}), "poc", SEED)
    assert text.startswith(fb.POC_CAUSED_EFFECT)
    assert "`/tmp/evil.pickle.gz`" in text and "through the app's own requests" in text


@pytest.mark.parametrize("event", ["shutil.copyfile", "shutil.move", "os.rename", "os.symlink",
                                   "os.link", "sqlite3.connect"])
def test_every_way_of_planting_a_file_gets_the_same_advice(event):
    """Jawed on #129: a PoC that plants the pickle with shutil.copyfile must hear the same thing."""
    text = fb.retry_feedback(_client_failed({"event": event, "target": "/tmp/x"}), "poc", SEED)
    assert fb.POC_WROTE_FILE.format(target="/tmp/x") in text


def test_a_cli_payload_builder_is_told_to_print_the_payload():
    """For stdin/argv/file/env the script runs before the app exists and prints the payload
    (dyn._run_poc_payload): "through the app's requests" would be wrong advice there."""
    text = fb.retry_feedback(_client_failed({"event": "open", "target": "/tmp/x"}), "poc", CLI_SEED)
    assert fb.POC_WROTE_FILE_CLI.format(target="/tmp/x") in text and "requests" not in text


@pytest.mark.parametrize("event", RUNNER_EVENTS)
def test_every_event_the_runner_records_has_a_plain_sentence(event):
    """No event name reaches the prompt (`read_canary` names a check: Jawed on #129), and each
    event the runner records says something."""
    assert len(RUNNER_EVENTS) >= 20
    text = fb.retry_feedback(_client_failed({"event": event, "target": "/srv/t"}), "poc", SEED)
    extra = text[len(fb.POC_CAUSED_EFFECT):].strip()
    assert extra, event
    assert event not in text
    for word in ["probe", "canary", "coverage", "watch", "verif", "audit"]:
        assert word not in text.lower(), (word, event)
    for word in CHECKS:
        assert word not in text, (word, event)


def test_an_unknown_event_adds_nothing():
    assert fb.retry_feedback(_client_failed({"event": "brand.new", "target": "/x"}), "poc", SEED) \
        == fb.POC_CAUSED_EFFECT


def test_actions_are_named_once_each_and_at_most_three():
    v = _client_failed(*([{"event": "open", "target": "/tmp/a"}] * 4),
                       {"event": "subprocess.Popen", "target": "touch"},
                       {"event": "os.system", "target": "id"}, {"event": "open", "target": "/tmp/b"})
    lines = fb.retry_feedback(v, "poc", SEED).splitlines()
    assert lines[0] == fb.POC_CAUSED_EFFECT and len(lines) == 4
    assert lines.count(fb.POC_WROTE_FILE.format(target="/tmp/a")) == 1
    assert fb.POC_STARTED.format(target="touch") in lines


def test_without_recorded_actions_the_sentence_is_unchanged():
    assert fb.retry_feedback(_client_failed(), "poc", SEED) == fb.POC_CAUSED_EFFECT


def test_poc_actions_drop_the_workdir_and_the_run_record_keeps_the_raw_targets(tmp_path):
    """Copilot on #129: a write to `<workdir>/payload.pickle` must not show the workdir."""
    raw = [{"event": "open", "target": f"{tmp_path}/payload.pickle"},
           {"event": "os.mkdir", "target": str(tmp_path)},
           {"allowed_native": "libarrow.so", "library": "pyarrow"}]
    out = dyn.reported_output(tmp_path, "", "", raw)
    assert out["poc_actions"] == [{"event": "open", "target": "payload.pickle"},
                                  {"event": "os.mkdir", "target": "."}]
    assert raw[0]["target"] == f"{tmp_path}/payload.pickle"
    text = fb.retry_feedback(_client_failed(*out["poc_actions"]), "poc", SEED)
    assert str(tmp_path) not in text


def test_no_poc_actions_when_the_script_did_not_act(tmp_path):
    assert "poc_actions" not in dyn.reported_output(tmp_path, "", "", [])
    assert "poc_actions" not in dyn.reported_output(tmp_path, "", "", None)


def test_scrub_keeps_plain_words_and_caps_the_text():
    assert fb.scrub("TypeError: missing 1 required positional argument") == \
        "TypeError: missing 1 required positional argument"
    long = "x" * (fb.TEXT_CAP * 3) + "END"
    assert len(fb.scrub(long)) == fb.TEXT_CAP and fb.scrub(long).endswith("END")


def test_keep_holds_the_last_three():
    h: list[str] = []
    for i in range(5):
        h = fb.keep(h, str(i))
    assert h == ["2", "3", "4"]


def test_the_output_tail_drops_the_workdir(tmp_path):
    text = "\n".join(f"line {i} {tmp_path}/app.py" for i in range(40))
    tail = dyn.output_tail(text, workdir=tmp_path)
    lines = tail.splitlines()
    assert len(lines) == dyn.OUTPUT_TAIL_LINES and lines[-1].startswith("line 39")
    assert str(tmp_path) not in tail
    assert len(dyn.output_tail("y" * 9000)) == dyn.OUTPUT_TAIL_CHARS


def test_the_workdir_is_removed_only_as_a_whole_path():
    """The container's workdir is /app: `python/object/apply` must survive (#80 live run,
    where it came out as `python/object.ly`)."""
    text = ('File "/app/app.py", line 9\n'
            "ConstructorError: tag 'tag:yaml.org,2002:python/object/apply:os.system'\n"
            "cwd /app")
    tail = dyn.output_tail(text, workdir="/app")
    assert 'File "app.py"' in tail and "python/object/apply:os.system" in tail
    assert tail.endswith("cwd .")


def test_reported_output_is_the_tail_of_stderr_and_answer(tmp_path):
    assert dyn.reported_output(tmp_path, "Err\n", "500 boom\n", []) == {"stderr": "Err", "answer": "500 boom"}


# --------------------------------------------------------------------------
# The prompt
# --------------------------------------------------------------------------


FIXTURE = REPO_ROOT / "tests" / "fixtures" / "seeds" / "pyyaml_cve_2020_14343.yaml"


def test_a_first_attempt_has_no_feedback_section():
    assert feedback_section(None) == "" and feedback_section([]) == ""
    seed = load_seed(FIXTURE)
    assert build_messages(seed, "app") == build_messages(seed, "app", feedback=[])


@pytest.mark.parametrize("target", ["app", "poc"])
def test_a_retry_carries_the_feedback_before_the_output_rule(target):
    seed = load_seed(FIXTURE)
    kw = {"app_files": {"app.py": "x"}} if target == "poc" else {}
    user = build_messages(seed, target, feedback=["first why", "second why"], **kw)[1]["content"]
    assert "YOUR PREVIOUS ATTEMPTS WERE REJECTED" in user
    assert user.index("Attempt 1:\nfirst why") < user.index("Attempt 2:\nsecond why") \
        < user.index("OUTPUT --")


# --------------------------------------------------------------------------
# The loop
# --------------------------------------------------------------------------


class Model:
    """Canned model + verifier recording the feedback each call was given."""

    def __init__(self, verdicts, pocs=None):
        self.verdicts, self.pocs = list(verdicts), list(pocs or [])
        self.calls: list[tuple[str, list[str]]] = []
        self.verified = 0

    def synthesize(self, seed, target, given=None, feedback=None, **_):
        self.calls.append((target, list(feedback or [])))
        n = sum(1 for t, _ in self.calls if t == target)
        if target == "app":
            return SynthResult(app_files={"app.py": f"app{n}\n"},
                               per_target={"app": TargetProvenance("rho_app_v1", "m", "b", 1, 1)})
        src = self.pocs.pop(0) if self.pocs else f"import sys\nB = '--benign' in sys.argv  # {n}\n"
        return SynthResult(poc_py=src, per_target={"poc": TargetProvenance("rho_poc_v1", "m", "b", 1, 1)})

    @contextmanager
    def candidate(self, app):
        def attempt(pair):
            self.verified += 1
            return self.verdicts.pop(0)
        yield attempt, None


@pytest.fixture
def model(monkeypatch):
    def make(verdicts, **kw):
        m = Model(verdicts, **kw)
        monkeypatch.setattr(run, "synthesize", m.synthesize)
        return m
    return make


def test_a_rejected_poc_tells_the_next_poc_why(model):
    m = model([_v(output={"stderr": CONSTRUCTOR_ERROR}), _v(admitted=True)])
    out = run.two_call_loop(SEED, 2, 3, candidate=m.candidate)
    assert [t for t, _ in m.calls] == ["app", "poc", "poc"]
    assert m.calls[1][1] == [] and "python/object/apply" in m.calls[2][1][0]
    assert out["attempts"][1]["feedback"]["poc"] == m.calls[2][1]


def test_an_app_failure_tells_the_next_app_and_the_poc_starts_over(model):
    m = model([_v(output={"stderr": "e1"}),           # poc's fault: poc feedback
               _v(spec=False),                        # app's fault: new app
               _v(admitted=True)])
    run.two_call_loop(SEED, 3, 3, candidate=m.candidate)
    assert [t for t, _ in m.calls] == ["app", "poc", "poc", "app", "poc"]
    app2, poc3 = m.calls[3][1], m.calls[4][1]
    assert len(app2) == 1 and "did not call `yaml.full_load`" in app2[0]
    assert poc3 == []                                 # the old app's PoC failures do not carry over


def test_a_prompt_carries_at_most_three_failures(model):
    m = model([_v(output={"stderr": f"err{i}"}) for i in range(4)] + [_v(admitted=True)])
    run.two_call_loop(SEED, 1, 5, candidate=m.candidate)
    last = m.calls[-1][1]
    assert len(last) == fb.KEEP and "err1" in last[0] and "err3" in last[-1]


def test_a_poc_without_benign_is_retried_before_any_verify(model):
    """#49 point 4: no verify run is paid, and the next PoC is told."""
    m = model([_v(admitted=True)], pocs=["print('exploit')\n"])
    out = run.two_call_loop(SEED, 1, 3, candidate=m.candidate)
    assert m.verified == 1 and out["synth"] is not None
    first = out["attempts"][0]
    assert first["error"] == "poc: does not handle --benign" and first["blame"] == "poc"
    assert m.calls[2][1] == [fb.POC_NO_BENIGN]


def test_a_poc_retry_shows_the_last_rejected_script(monkeypatch):
    """Jawed, 2026-12-23 (a bug): a PoC retry was told why its script was rejected but not
    shown the script. The PoC prompt now carries the last rejected poc.py under its
    feedback: the first prompt none, the second the first script, the third the second
    script only."""
    seed = load_seed(FIXTURE)
    prompts: list[str] = []

    def synthesize(seed, target, given=None, feedback=None, previous_poc=None, **_):
        if target == "app":
            return SynthResult(app_files={"app.py": "APP SOURCE\n"},
                               per_target={"app": TargetProvenance("rho_app_v1", "m", "b", 1, 1)})
        prompts.append(build_messages(seed, "poc", app_files=given.app_files, feedback=feedback,
                                      previous_poc=previous_poc)[1]["content"])
        n = len(prompts)
        return SynthResult(poc_py=f"import sys\nB = '--benign' in sys.argv\nSCRIPT_{n} = {n}\n",
                           per_target={"poc": TargetProvenance("rho_poc_v1", "m", "b", 1, 1)})

    monkeypatch.setattr(run, "synthesize", synthesize)
    m = Model([_v(output={"stderr": "e1"}), _v(output={"stderr": "e2"}), _v(admitted=True)])
    out = run.two_call_loop(seed, 1, 3, candidate=m.candidate)
    assert out["synth"] is not None and len(prompts) == 3
    assert "SCRIPT_" not in prompts[0] and "rejected:" not in prompts[0]
    assert "SCRIPT_1 = 1" in prompts[1] and "SCRIPT_2" not in prompts[1]
    assert "SCRIPT_2 = 2" in prompts[2] and "SCRIPT_1" not in prompts[2]
    # under the feedback it belongs to, before the output rule
    assert prompts[1].index("e1") < prompts[1].index("SCRIPT_1") < prompts[1].index("OUTPUT --")


def test_a_new_app_starts_its_pocs_without_a_rejected_script(monkeypatch):
    """The script shown is the last one rejected against the same app; a new app starts
    over, as its PoC feedback does."""
    seed = load_seed(FIXTURE)
    seen: list = []

    def synthesize(seed, target, given=None, feedback=None, previous_poc=None, **_):
        if target == "app":
            return SynthResult(app_files={"app.py": "A\n"},
                               per_target={"app": TargetProvenance("rho_app_v1", "m", "b", 1, 1)})
        seen.append(previous_poc)
        return SynthResult(poc_py=f"import sys\nB = '--benign' in sys.argv  # {len(seen)}\n",
                           per_target={"poc": TargetProvenance("rho_poc_v1", "m", "b", 1, 1)})

    monkeypatch.setattr(run, "synthesize", synthesize)
    m = Model([_v(), _v(spec=False), _v(admitted=True)])
    run.two_call_loop(seed, 2, 3, candidate=m.candidate)
    assert seen[0] is None and seen[1].endswith("# 1\n") and seen[2] is None


def test_a_poc_that_never_handles_benign_admits_nothing(model):
    m = model([], pocs=["print(1)\n"] * 3)
    out = run.two_call_loop(SEED, 1, 3, candidate=m.candidate)
    assert m.verified == 0 and out["synth"] is None and len(out["attempts"]) == 3


# --------------------------------------------------------------------------
# The container hop
# --------------------------------------------------------------------------


def test_app_output_crosses_the_container_hop():
    assert '"v_dyn": bd.v_dyn.to_dict()' in RUN_HARNESS
    out = {"stderr": "e", "answer": "a", "benign_stderr": "b"}
    sent = dyn.VDynResult(ok=False, detail="d", app_output=out).to_dict()
    bd = breakdown_from_container({"v_dyn": sent}, rule="r", v_stat_required=True)
    assert bd.v_dyn.app_output == out
    assert breakdown_from_container({}, rule="r", v_stat_required=True).v_dyn.app_output == {}


def test_the_harmless_runs_output_is_kept_beside_the_attack_runs(monkeypatch, tmp_path):
    from vexds.verify.chain.record import DriverRecord, RunRecord
    from vexds.verify.chain.seedchain import Chain

    def record(run):
        return RunRecord(run=run, image="vuln", driver=DriverRecord("http", True, True, (200,)),
                         chain=[{"ev": "start", "t": 0, "seq": 0, "lib_found": True}], effects=[],
                         poc_actions=[])

    monkeypatch.setattr(dyn, "refusal", lambda seed, cls: None)
    monkeypatch.setattr(dyn, "seed_chain", lambda seed: Chain("m.f", "m", (), ("x",), "filesystem"))
    monkeypatch.setattr(dyn, "site_files", lambda wd, stubs=(): [])
    monkeypatch.setattr(dyn, "run_program", lambda *a, run, **k: (record(run), {"stderr": "A", "answer": ""}))
    monkeypatch.setattr(dyn, "harmless_run", lambda *a, **k: (record("x_h"), {"stderr": "B", "answer": "h"}))
    res = dyn.v_dyn(SimpleNamespace(workdir=tmp_path), SimpleNamespace(), cls="affected")
    assert res.app_output["stderr"] == "A" and res.app_output["benign_stderr"] == "B"
    assert res.app_output["benign_answer"] == "h"
    assert [r["run"] for r in res.runs] == ["x_a", "x_h"]
