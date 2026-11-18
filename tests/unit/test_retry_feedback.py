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
from vexds.verify.probes.registry import load_catalogue
from vexds.store.progstore import RUN_HARNESS

SEED = SimpleNamespace(seed_id="x", cve=SimpleNamespace(location=SimpleNamespace(fq_call="yaml.full_load")))
#: What PyYAML 5.3.1 printed for every PoC of the 2026-10-20 pyyaml run (#63): 8 rejected, the 9th admitted.
CONSTRUCTOR_ERROR = (
    "Traceback (most recent call last):\n"
    '  File "app.py", line 9, in do_POST\n'
    "    result = yaml.full_load(body)\n"
    "yaml.constructor.ConstructorError: could not determine a constructor for the tag "
    "'tag:yaml.org,2002:python/object/apply:builtins.open'\n"
    "----------------------------------------")
PROBES = sorted((load_catalogue().get("probes") or {}).keys())


def _reading(state):
    return {None: None,
            "ok": SimpleNamespace(measured=True, triggered=True),
            "failed": SimpleNamespace(measured=True, triggered=False)}[state]


def _v(*, spec=True, stat=True, stat_required=True, runnable=True, effect=False,
       admitted=False, readings=None, output=None,
       detail="affected: not triggered: fs_region. probes: fs_region=False(decides_both)"):
    readings = readings or {}
    return SimpleNamespace(
        v_spec=SimpleNamespace(ok=spec), v_stat=SimpleNamespace(ok=stat),
        v_stat_required=stat_required, admitted=admitted,
        v_dyn=SimpleNamespace(runnable=runnable, side_effect_observed=effect, detail=detail,
                              app_output=dict(output or {}),
                              probe=lambda name: _reading(readings.get(name))))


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
    (dict(readings={"benign_handled": "failed"},
          output={"benign_stderr": "NameError: name 'result' is not defined"}), "app",
     fb.APP_FAILED_HARMLESS),
    (dict(effect=True), "app", "did not cause it"),
    (dict(readings={"poc_client": "failed"}), "poc", fb.POC_CAUSED_EFFECT),
    (dict(readings={"benign_no_effect": "failed"}), "poc", fb.POC_BENIGN_HAD_EFFECT),
    (dict(readings={"poc_delivered": "failed"}), "poc", fb.POC_NOT_DELIVERED),
    (dict(), "poc", fb.EFFECT_DID_NOT_APPEAR),
])
def test_each_failure_gets_its_sentence(kwargs, target, sentence):
    v = _v(**kwargs)
    assert run.blame(v) == target
    assert sentence in fb.retry_feedback(v, target, SEED)


def test_the_app_failing_a_harmless_input_shows_its_benign_output():
    v = _v(readings={"benign_handled": "failed"},
           output={"stderr": "exploit-run text", "benign_stderr": "NameError: x",
                   "benign_answer": "500 boom"})
    text = fb.retry_feedback(v, "app", SEED)
    assert "NameError: x" in text and "500 boom" in text and "exploit-run text" not in text


# --------------------------------------------------------------------------
# Decision 8: nothing about the checks
# --------------------------------------------------------------------------


LEAKY = "fs_region=False(decides_both) library_reach poc_delivered benign_handled decides_affected"


@pytest.mark.parametrize("kwargs,target", [
    (dict(spec=False), "app"), (dict(stat=False), "app"), (dict(runnable=False), "app"),
    (dict(readings={"benign_handled": "failed"}), "app"), (dict(effect=True), "app"),
    (dict(readings={"poc_client": "failed"}), "poc"),
    (dict(readings={"benign_no_effect": "failed"}), "poc"),
    (dict(readings={"poc_delivered": "failed"}), "poc"), (dict(), "poc"),
])
def test_no_feedback_names_a_probe_or_a_role(kwargs, target):
    """Not even when the app's own output contains them, and never the verdict's
    `detail` (which holds every probe name)."""
    out = {k: f"{LEAKY}\nreal error" for k in ("stderr", "answer", "benign_stderr", "benign_answer")}
    text = fb.retry_feedback(_v(output=out, **kwargs), target, SEED)
    for name in PROBES + ["decides_both", "decides_affected", "decides_not_affected"]:
        assert name not in text, name
    assert "(decides" not in text


def test_every_fixed_sentence_is_free_of_check_words():
    sentences = [getattr(fb, n) for n in dir(fb) if n.isupper() and isinstance(getattr(fb, n), str)]
    assert len(sentences) >= 10
    for s in sentences:
        low = s.lower()
        for word in PROBES + ["probe", "canary", "nonce", "coverage", "watch", "verif"]:
            assert word not in low, (word, s)


def _client_failed(*actions):
    """A verdict whose script was flagged; `actions` is what `dyn._app_output` passes on."""
    return _v(readings={"poc_client": "failed"},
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
    for word in PROBES + ["probe", "canary", "nonce", "coverage", "watch", "verif", "audit"]:
        assert word not in text.lower(), (word, event)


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


def test_poc_actions_drop_the_workdir_and_the_nonce_and_the_probe_keeps_the_raw_targets(tmp_path):
    """Copilot on #129: a write to `<workdir>/payload-<nonce>.pickle` must not show either."""
    nonce = "0123456789abcdef"
    raw = [{"event": "open", "target": f"{tmp_path}/payload-{nonce}.pickle"},
           {"event": "os.mkdir", "target": str(tmp_path)}]
    client = SimpleNamespace(name="poc_client", evidence={"violations": raw})
    out = dyn._app_output(tmp_path, True, False, "", nonce, [client])
    assert out["poc_actions"] == [{"event": "open", "target": "payload-.pickle"},
                                  {"event": "os.mkdir", "target": "."}]
    assert client.evidence["violations"] == raw
    text = fb.retry_feedback(_client_failed(*out["poc_actions"]), "poc", SEED)
    assert str(tmp_path) not in text and nonce not in text


def test_no_poc_actions_when_the_script_was_not_flagged(tmp_path):
    clean = SimpleNamespace(name="poc_client", evidence={"violations": []})
    assert "poc_actions" not in dyn._app_output(tmp_path, True, False, "", "", [clean])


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


def test_the_output_tail_drops_the_workdir_and_the_nonce(tmp_path):
    text = "\n".join(f"line {i} {tmp_path}/app.py abc123nonce" for i in range(40))
    tail = dyn.output_tail(text, workdir=tmp_path, nonce="abc123nonce")
    lines = tail.splitlines()
    assert len(lines) == dyn.OUTPUT_TAIL_LINES and lines[-1].startswith("line 39")
    assert str(tmp_path) not in tail and "abc123nonce" not in tail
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


def test_app_output_reads_the_runs_captures(tmp_path):
    (tmp_path / "poc.stdout").write_text("500 boom\n")
    (tmp_path / "poc.benign.stdout").write_text("200 ok\n")
    (tmp_path / "app.stdout").write_text("cli answer\n")
    assert dyn._app_output(tmp_path, True, False, "Err\n", "") == {"stderr": "Err", "answer": "500 boom"}
    assert dyn._app_output(tmp_path, True, True, "", "")["answer"] == "200 ok"
    assert dyn._app_output(tmp_path, False, False, "", "")["answer"] == "cli answer"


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


def test_a_poc_that_never_handles_benign_admits_nothing(model):
    m = model([], pocs=["print(1)\n"] * 3)
    out = run.two_call_loop(SEED, 1, 3, candidate=m.candidate)
    assert m.verified == 0 and out["synth"] is None and len(out["attempts"]) == 3


# --------------------------------------------------------------------------
# The container hop
# --------------------------------------------------------------------------


def test_app_output_crosses_the_container_hop():
    assert '"app_output": bd.v_dyn.app_output' in RUN_HARNESS
    out = {"stderr": "e", "answer": "a", "benign_stderr": "b"}
    bd = breakdown_from_container({"app_output": out, "probes": []}, rule="r", v_stat_required=True)
    assert bd.v_dyn.app_output == out
    assert breakdown_from_container({}, rule="r", v_stat_required=True).v_dyn.app_output == {}


def test_the_benign_runs_output_is_kept_beside_the_exploit_runs(monkeypatch, tmp_path):
    (tmp_path / "poc.py").write_text("import sys\nB = '--benign' in sys.argv\n")
    calls = []

    def fake_v_dyn(sandbox, seed, *, expect_reached, benign=False, followup=None, **_):
        calls.append(benign)
        return dyn.VDynResult(ok=True, location_reached=True, side_effect_observed=not benign,
                              runnable=True, server_exit_code=0, duration_s=0.0, detail="d",
                              probes=[], app_output={"stderr": "B" if benign else "A", "answer": ""})

    monkeypatch.setattr(dyn, "v_dyn", fake_v_dyn)
    res = dyn.v_dyn_baselined(SimpleNamespace(workdir=tmp_path), SimpleNamespace(),
                              expect_reached=True, baseline=True)
    assert calls == [False, True]
    assert res.app_output["stderr"] == "A" and res.app_output["benign_stderr"] == "B"
