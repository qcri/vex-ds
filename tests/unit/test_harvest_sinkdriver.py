"""The LLM driver loop's offline parts: reading the script and telling the model what happened."""
from vexds.harvest import sinkdriver as D
from vexds.harvest import sinkrun as SR


def test_the_script_is_read_from_any_python_fence():
    assert D._code("x\n```python\nprint(1)\n```\n") == "print(1)\n"
    assert D._code("```py\nprint(2)\n```") == "print(2)\n"
    assert D._code("```\nprint(3)\n```") == "print(3)\n"
    assert D._code("no code") is None


def _ev(path, sink="extract"):
    return {"event": "open", "args": [path, "write"], "sink": ["p.py", sink, 1, ""], "entry": ["p.py", sink, 1, ""]}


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
