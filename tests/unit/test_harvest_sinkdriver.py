"""The LLM driver loop's offline parts: reading the script and telling the model what happened."""
from vexds.harvest import sinkdriver as D
from vexds.harvest import sinkrun as SR


def test_the_script_is_read_from_any_python_fence():
    assert D._code("x\n```python\nprint(1)\n```\n") == "print(1)\n"
    assert D._code("```py\nprint(2)\n```") == "print(2)\n"
    assert D._code("```\nprint(3)\n```") == "print(3)\n"
    assert D._code("no code") is None


def _ev(path, sink="extract", rc="p.py: extract"):
    return {"event": "open", "args": [path, "write"], "sink": ["p.py", sink, 1, ""], "entry": ["p.py", sink, 1, ""],
            "root_cause": rc, "rc_via": "stack" if rc else None}


def test_a_marked_effect_no_root_cause_function_caused_is_not_the_sink():
    """Jawed's check of 28 found chains (#190, 2026-12-24): in 5 of 6 wrong sinks the driver did the
    harm and the library got the credit. Such an effect is not taken, and the model is told why."""
    aff = SR.Run("1.0", "ok", [_ev("$W/VEXMARK", rc=None)], "done")
    r = SR.compare("p", aff, SR.Run("1.1", "ok", [], ""))
    assert [e.marked for e in r.only_affected] == [True] and D.accepted(r) == []
    assert "no root-cause function" in D.feedback(r)
    r = SR.compare("p", SR.Run("1.0", "ok", [_ev("$W/VEXMARK")], ""), SR.Run("1.1", "ok", [], ""))
    assert [e.root_cause for e in D.accepted(r)] == ["p.py: extract"]


def test_feedback_says_which_marked_effects_the_fixed_release_has_too():
    aff = SR.Run("1.0", "ok", [_ev("$W/out/VEXMARK")], "done")
    fix = SR.Run("1.1", "ok", [_ev("$W/out/VEXMARK")], "done")
    text = D.feedback(SR.compare("p", aff, fix))
    assert "FIXED release too" in text and "$W/out/VEXMARK" in text


def test_feedback_without_effects_shows_both_runs():
    aff = SR.Run("1.0", "error: TypeError: x() missing 2 required positional arguments", [], "trace")
    fix = SR.Run("1.1", "ok", [], "")
    text = D.feedback(SR.compare("p", aff, fix))
    assert "missing 2 required" in text and "FIXED release too" not in text


class _Resp:
    def __init__(self, text, stop):
        self.content = [type("B", (), {"type": "text", "text": text})()] if text else []
        self.stop_reason = stop


class _Stream:
    def __init__(self, resp):
        self.resp = resp

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get_final_message(self):
        return self.resp


class _Client:
    """Replies in turn; records the last user message of every request."""
    def __init__(self, replies):
        self.replies, self.asked = list(replies), []
        self.messages = self

    def stream(self, *, messages, **kw):
        self.asked.append(messages[-1]["content"])
        return _Stream(self.replies.pop(0))


def test_a_reply_that_ran_out_of_room_is_asked_again_shorter(tmp_path, monkeypatch):
    from vexds.harvest import judge as J
    client = _Client([_Resp("", "max_tokens"), _Resp("```python\nprint(1)\n```", "end_turn")])
    monkeypatch.setattr(J, "_client", lambda: (client, "m"))
    monkeypatch.setattr(D, "context", lambda d, r: {"root_cause": [{"function": "p.py: f"}], "fixed": "1.1",
                                                    "dist": "p", "import_name": "p", "affected": "1.0",
                                                    "python": "3.11", "entries": [], "cwe": "", "advisory": "",
                                                    "report": ""})
    monkeypatch.setattr(D, "user_prompt", lambda ctx: "go")
    aff = SR.Run("1.0", "ok", [_ev("$W/VEXMARK")], "")
    monkeypatch.setattr(SR, "sinkrun", lambda *a, **k: SR.compare("p", aff, SR.Run("1.1", "ok", [], "")))
    res = D.find(tmp_path / "seed", tmp_path / "out", rounds=1)
    assert res.found and res.error is None
    assert client.asked == ["go", f"go\n\n{D.SHORTER}"]
    assert (tmp_path / "out" / "reply-1-retry.txt").exists()


def test_a_second_reply_without_a_script_still_ends_the_round(tmp_path, monkeypatch):
    from vexds.harvest import judge as J
    client = _Client([_Resp("", "max_tokens"), _Resp("", "max_tokens")])
    monkeypatch.setattr(J, "_client", lambda: (client, "m"))
    monkeypatch.setattr(D, "context", lambda d, r: {"root_cause": [{"function": "p.py: f"}], "fixed": "1.1"})
    monkeypatch.setattr(D, "user_prompt", lambda ctx: "go")
    res = D.find(tmp_path / "seed", tmp_path / "out", rounds=3)
    assert not res.found and "max_tokens" in res.error and len(client.asked) == 2


def test_replay_runs_the_earlier_drivers_again_with_no_model_call(tmp_path, monkeypatch):
    from vexds.harvest import judge as J
    monkeypatch.setattr(J, "_client", lambda: (_ for _ in ()).throw(AssertionError("no model call")))
    monkeypatch.setattr(D, "context", lambda d, report=False: {"root_cause": [{"function": "p.py: extract"}],
                                                                "roots": [["p.py", "extract"]], "fixed": "1.1",
                                                                "dist": "p", "affected": "1.0", "python": "3.11"})
    src = tmp_path / "old" / "seed"
    src.mkdir(parents=True)
    (src / "driver-1.py").write_text("print('one')\n")
    (src / "driver-2.py").write_text("print('two')\n")
    runs = iter([[_ev("$W/VEXMARK", rc=None)], [_ev("$W/VEXMARK")]])
    seen = []
    def fake(dist, tops, aff, fix, drv, py, roots=None):
        seen.append((drv.read_text(), roots))
        return SR.compare("p", SR.Run("1.0", "ok", next(runs), ""), SR.Run("1.1", "ok", [], ""))
    monkeypatch.setattr(SR, "sinkrun", fake)
    res = D.replay(tmp_path / "seed", src, tmp_path / "out" / "seed", rounds=1)
    assert not res.found and len(res.rounds) == 1 and res.replayed_from == str(src)   # round 1 only
    res = D.replay(tmp_path / "seed", src, tmp_path / "out2" / "seed", rounds=3)
    assert res.found and res.root_cause == "p.py: extract" and len(res.rounds) == 1
    assert seen[0] == ("print('one')\n", [["p.py", "extract"]])
    assert (tmp_path / "out" / "seed" / "found.json").is_file()


def test_a_repo_path_root_cause_is_read_from_the_installed_file():
    """#191 review: `src/pkg/a.py` (the fix's path) is `pkg/a.py` in the wheel."""
    files = {"pkg/a.py": "def f():\n    return 1\n", "other/pkg/a.py": "x = 1\n"}
    assert D.installed_path(files, "src/pkg/a.py") == "pkg/a.py"
    assert D.installed_path(files, "pkg/a.py") == "pkg/a.py"
    assert D.installed_path(files, "nowhere.py") == "nowhere.py"
